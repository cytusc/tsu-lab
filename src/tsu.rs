//! Tsubasa v2 client. Negotiates reliable streams and datagram targets.
//! TCP streams share bounded per-node sessions. UDP targets retain independent sessions.
mod mux;
use crate::nodes::Stream;
const CAP_STREAM: u64 = 1 << 3;
const CAP_DATAGRAM: u64 = 1 << 4;
const MAX_DATAGRAM: usize = 1350;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, AeadInPlace, Payload},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::{
    io::{self, ErrorKind},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::DuplexStream,
    net::UdpSocket,
    sync::OnceCell,
    time::{Instant, timeout},
};
use x25519_dalek::{EphemeralSecret, PublicKey};

// Stay below the 4 MiB socket queue even when repair work stalls the reader.
const RECEIVE_WINDOW: u64 = 2 << 20;

#[track_caller]
pub(crate) fn invalid() -> io::Error {
    let loc = std::panic::Location::caller();
    io::Error::new(
        ErrorKind::InvalidData,
        format!("invalid frame at {}:{}", loc.file(), loc.line()),
    )
}
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn key(k: &Hkdf<Sha256>, label: &[u8], ctx: &[u8]) -> Aes256Gcm {
    let mut buf = [0; 32];
    k.expand_multi_info(&[label, ctx], &mut buf).unwrap();
    Aes256Gcm::new((&buf).into())
}
pub struct Client {
    addr: String,
    secret: String,
    psk: OnceCell<[u8; 32]>,
    negotiated_udp: std::sync::Mutex<Option<bool>>,
    tcp: tokio::sync::Mutex<Vec<mux::Channel>>,
}
impl Client {
    pub fn new(addr: String, secret: String) -> Self {
        Self {
            addr,
            secret,
            psk: OnceCell::new(),
            negotiated_udp: Default::default(),
            tcp: Default::default(),
        }
    }
    async fn psk(&self) -> Result<&[u8; 32], &'static str> {
        self.psk
            .get_or_try_init(|| async {
                static BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
                let permit = BUDGET.acquire().await.unwrap();
                let secret = self.secret.clone();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let mut out = [0; 32];
                    let params = argon2::Params::new(65536, 3, 4, Some(32)).unwrap();
                    argon2::Argon2::new(
                        argon2::Algorithm::Argon2id,
                        argon2::Version::V0x13,
                        params,
                    )
                    .hash_password_into(secret.as_bytes(), b"tsubasa-psk-v1\0\0", &mut out)
                    .map_err(|_| "PSK error")?;
                    Ok::<_, &'static str>(out)
                })
                .await
                .map_err(|_| "derivation failed")?
            })
            .await
    }
    async fn connect(&self) -> Result<Session, &'static str> {
        let psk = self.psk().await?;
        let session =
            Session::connect(&self.addr, psk)
                .await
                .map_err(|error| match error.kind() {
                    ErrorKind::TimedOut => "handshake timeout",
                    ErrorKind::InvalidData => "invalid handshake response",
                    _ => crate::nodes::io_failure(&error),
                })?;
        *self.negotiated_udp.lock().unwrap() = Some(session.datagram);
        Ok(session)
    }
    /// Derives the Tsubasa PSK ahead of a timed probe.
    pub async fn warm(&self) -> Result<(), &'static str> {
        self.psk().await.map(|_| ())
    }
    /// Measures a fresh protocol handshake without touching the pooled session.
    pub async fn probe(&self) -> Result<(), &'static str> {
        let psk = self.psk().await?;
        Session::connect(&self.addr, psk)
            .await
            .map(|_| ())
            .map_err(|error| match error.kind() {
                ErrorKind::TimedOut => "handshake timeout",
                ErrorKind::InvalidData => "invalid handshake response",
                _ => crate::nodes::io_failure(&error),
            })
    }
    pub fn negotiated_udp(&self) -> Option<bool> {
        *self.negotiated_udp.lock().unwrap()
    }
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream, &'static str> {
        let mut addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if addr.len() > 255 {
            return Err("destination too long");
        }
        let (mut reply, opened) = tokio::sync::oneshot::channel();
        loop {
            let mut pool = self.tcp.lock().await;
            pool.retain(|channel| !channel.tx.is_closed());
            let available = pool
                .iter()
                .find_map(|channel| channel.reserve().map(|slot| (channel, slot)));
            let (channel, slot) = if let Some(pair) = available {
                pair
            } else {
                let mut session = self.connect().await?;
                let (channel, rx) = mux::Channel::new();
                let slot = channel.reserve().ok_or("session full")?;
                tokio::spawn(async move {
                    if let Err(error) = session.relay(rx).await {
                        eprintln!("Tsubasa session stopped: {}", error.kind());
                    }
                });
                pool.push(channel);
                (pool.last().unwrap(), slot)
            };
            // Every queued request holds one of the channel's stream slots.
            match channel.tx.try_send(mux::Request { slot, addr, reply }) {
                Ok(()) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(request)) => {
                    addr = request.addr;
                    reply = request.reply;
                }
                Err(_) => return Err("session full"),
            }
        }
        let stream = opened.await.map_err(|_| "open failed")?;
        Ok(Box::new(stream))
    }

    pub async fn dial_udp(&self, host: &str, port: u16) -> Result<DatagramStream, &'static str> {
        let mut session = self.connect().await?;
        if !session.datagram {
            return Err("node does not support UDP targets");
        }
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let addr = format!("udp:{target}");
        if addr.len() > 255 {
            return Err("destination too long");
        }
        let mut open = vec![1, 0, 14];
        put(&mut open, RECEIVE_WINDOW);
        put(&mut open, 4 * RECEIVE_WINDOW);
        open.extend([5, 1, addr.len() as u8]);
        open.extend(addr.as_bytes());
        session.send(&open).await.map_err(|_| "open failed")?;
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(64);
        let (in_tx, in_rx) = tokio::sync::mpsc::channel(64);
        let task = tokio::spawn(async move {
            if let Err(error) = session.datagram_loop(out_rx, in_tx).await {
                eprintln!("Tsubasa datagram stopped: {}", error.kind());
            }
        });
        Ok(DatagramStream {
            out: out_tx,
            inc: in_rx,
            task: task.abort_handle(),
        })
    }
}

#[derive(Clone)]
pub struct DatagramSender {
    out: tokio::sync::mpsc::Sender<Vec<u8>>,
}
impl DatagramSender {
    /// Takes ownership of an already-allocated datagram to avoid copying it
    /// again on the hot UDP forwarding path.
    pub async fn send_owned(&self, data: Vec<u8>) -> io::Result<()> {
        if data.len() > MAX_DATAGRAM {
            return Ok(());
        }
        self.out
            .send(data)
            .await
            .map_err(|_| io::Error::new(ErrorKind::BrokenPipe, "datagram flow closed"))
    }
}
pub struct DatagramStream {
    out: tokio::sync::mpsc::Sender<Vec<u8>>,
    inc: tokio::sync::mpsc::Receiver<Vec<u8>>,
    task: tokio::task::AbortHandle,
}
impl DatagramStream {
    pub fn sender(&self) -> DatagramSender {
        DatagramSender {
            out: self.out.clone(),
        }
    }
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.inc
            .recv()
            .await
            .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "datagram flow closed"))
    }
}
impl Drop for DatagramStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct RelayStream {
    pipe: DuplexStream,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    read_eof: bool,
    write_shutdown: bool,
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let has_space = buf.remaining() != 0;
        let result = Pin::new(&mut self.pipe).poll_read(cx, buf);
        if has_space && matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            self.read_eof = true;
        }
        result
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.pipe).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.write_shutdown = true;
        }
        result
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        // A clean half-close in each direction can still leave a FIN awaiting ACK.
        if !(self.read_eof && self.write_shutdown)
            && let Some(cancel) = self.cancel.take()
        {
            let _ = cancel.send(());
        }
    }
}

#[derive(Default)]
struct Arrival {
    top: u64,
    mask: u128,
    packets: u64,
    bytes: u64,
    micros: u64,
}
impl Arrival {
    fn record(&mut self, ctr: u64, len: usize, micros: u64) -> bool {
        if ctr > self.top {
            let shift = ctr - self.top;
            self.mask = if shift >= 128 { 0 } else { self.mask << shift };
            self.top = ctr;
        }
        let back = self.top - ctr;
        if back >= 128 || self.mask & (1 << back) != 0 {
            return false;
        }
        self.mask |= 1 << back;
        if back == 0 {
            self.micros = micros
        }
        self.packets += 1;
        self.bytes += len as u64;
        true
    }
    fn append(&self, frame: &mut Vec<u8>, body_start: usize, now: u64) {
        if self.packets == 0 {
            return;
        }
        frame[body_start] |= 128;
        frame.extend([1, 37, 0]);
        for value in [self.top, self.packets, self.bytes, self.micros] {
            frame.extend(value.to_be_bytes());
        }
        frame.extend((now.saturating_sub(self.micros).min(u32::MAX as u64) as u32).to_be_bytes());
        frame.extend(39u16.to_be_bytes());
    }
}
struct Session {
    socket: UdpSocket,
    id: [u8; 4],
    send_key: Aes256Gcm,
    recv_key: Aes256Gcm,
    counter: u64,
    arrivals: Arrival,
    start: Instant,
    send_buffer: Vec<u8>,
    datagram: bool,
}
impl Session {
    async fn connect(addr: &str, psk: &[u8; 32]) -> io::Result<Self> {
        let remote = match addr.parse::<std::net::SocketAddr>() {
            Ok(remote) => remote,
            Err(_) => tokio::net::lookup_host(addr)
                .await?
                .next()
                .ok_or_else(invalid)?,
        };
        let socket = UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        let sock_ref = socket2::SockRef::from(&socket);
        sock_ref.set_recv_buffer_size(4 << 20)?;
        let _ = sock_ref.set_send_buffer_size(4 << 20);
        let root = Hkdf::from_prk(psk).unwrap();
        let hs = |bind: &[u8]| key(&root, b"tsubasa-handshake-v1|", bind);
        let mut buf = [0; 2048];
        for _ in 0..3 {
            let sk = EphemeralSecret::random_from_rng(OsRng);
            let pk = PublicKey::from(&sk);
            let mut n = [0; 12];
            OsRng.fill_bytes(&mut n);
            let mut pt = [0; 64];
            pt[..8].copy_from_slice(&clock().to_be_bytes());
            pt[8..15].copy_from_slice(&[1, 2, 2, 2, 2, 8, (CAP_STREAM | CAP_DATAGRAM) as u8]);
            let ct = hs(pk.as_bytes())
                .encrypt(
                    (&n).into(),
                    Payload {
                        aad: pk.as_bytes(),
                        msg: &pt,
                    },
                )
                .map_err(|_| invalid())?;
            let hello = [&[0u8; 4][..], pk.as_bytes(), &n, &ct].concat();
            socket.send(&hello).await?;
            let Ok(size) = timeout(Duration::from_secs(2), socket.recv(&mut buf)).await else {
                continue;
            };
            let resp = &buf[..size?];
            if resp.len() < 72 {
                continue;
            }
            let peer = PublicKey::from(<[u8; 32]>::try_from(&resp[..32]).unwrap());
            let mut ctx = [pk.as_bytes().as_slice(), peer.as_bytes()].concat();
            let Ok(plain) = hs(&ctx).decrypt(
                resp[32..44].into(),
                Payload {
                    aad: &resp[..32],
                    msg: &resp[44..],
                },
            ) else {
                continue;
            };
            let ts = u64::from_be_bytes(plain[..8].try_into().unwrap());
            let id = plain[8..12].try_into().unwrap();
            if ts.abs_diff(clock()) > 120 || id == [0; 4] {
                return Err(invalid());
            }
            let mut fields = &plain[12..];
            let (mut version, mut caps) = (false, 0u64);
            while fields.len() >= 2 && fields[0] != 0 {
                let len = fields[1] as usize;
                let val = fields.get(2..2 + len).ok_or_else(invalid)?;
                match fields[0] {
                    1 => version = val == [2],
                    2 => {
                        let mut bytes = [0u8; 8];
                        let n = val.len().min(8);
                        bytes[..n].copy_from_slice(&val[..n]);
                        caps = u64::from_le_bytes(bytes);
                    }
                    _ => {}
                }
                fields = &fields[2 + len..];
            }
            if !version || caps & CAP_STREAM == 0 {
                return Err(invalid());
            }
            let shared = sk.diffie_hellman(&peer);
            if !shared.was_contributory() {
                return Err(invalid());
            }
            let prk = Hkdf::new(Some(psk), shared.as_bytes());
            ctx.push(2);
            return Ok(Self {
                socket,
                id,
                counter: 0,
                arrivals: Arrival::default(),
                start: Instant::now(),
                send_key: key(&prk, b"tsubasa key c2s v0|", &ctx),
                recv_key: key(&prk, b"tsubasa key s2c v0|", &ctx),
                send_buffer: Vec::with_capacity(1452),
                datagram: caps & CAP_DATAGRAM != 0,
            });
        }
        Err(ErrorKind::TimedOut.into())
    }
    async fn send(&mut self, p: &[u8]) -> io::Result<()> {
        let wire = &mut self.send_buffer;
        wire.clear();
        wire.extend(self.id);
        wire.extend(self.counter.to_be_bytes());
        self.counter += 1;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&wire[4..]);
        // Stream connections are indexed by peer identity and token across sessions.
        let body_start = wire.len();
        wire.push(15);
        wire.extend((p.len() as u16).to_be_bytes());
        wire.extend(self.id);
        wire.extend_from_slice(p);
        self.arrivals
            .append(wire, body_start, self.start.elapsed().as_micros() as u64);
        let (header, body) = wire.split_at_mut(body_start);
        let tag = self
            .send_key
            .encrypt_in_place_detached((&nonce).into(), header, body)
            .map_err(|_| invalid())?;
        wire.extend_from_slice(&tag);
        self.socket.send(wire).await?;
        Ok(())
    }
    fn open<'a>(&mut self, w: &'a mut [u8]) -> Option<&'a [u8]> {
        if w.len() < 29 || w[..4] != self.id || w[4] != 0 {
            return None;
        }
        let mut n = [0; 12];
        n[4..].copy_from_slice(&w[4..12]);
        let ctr = u64::from_be_bytes(w[4..12].try_into().ok()?);
        let len = w.len();
        let (header, rest) = w.split_at_mut(12);
        let tag_start = rest.len().checked_sub(16)?;
        let (payload, tag) = rest.split_at_mut(tag_start);
        let tag = aes_gcm::Tag::from_slice(tag);
        self.recv_key
            .decrypt_in_place_detached((&n).into(), header, payload, tag)
            .ok()?;
        if !self
            .arrivals
            .record(ctr, len, self.start.elapsed().as_micros() as u64)
        {
            return None;
        }
        let mut p: &[u8] = payload;
        if p.first()? & 128 != 0 {
            let tail =
                u16::from_be_bytes(p.get(p.len().checked_sub(2)?..)?.try_into().ok()?) as usize;
            p = &p[..p.len().checked_sub(tail + 2)?];
        }
        let frame = match p.first()? & 63 {
            15 if p.get(3..7)? == self.id => {
                let end = 7 + u16::from_be_bytes([p[1], p[2]]) as usize;
                p.get(7..end)?;
                7..end
            }
            19 if u32::from(*p.get(1)?) == u32::from_be_bytes(self.id) => 2..p.len(),
            _ => return None,
        };
        Some(&p[frame])
    }
    async fn datagram_loop(
        &mut self,
        mut out: tokio::sync::mpsc::Receiver<Vec<u8>>,
        inc: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let mut report = Vec::with_capacity(16);
        let mut ack = Vec::with_capacity(18);
        let mut packet = Vec::with_capacity(1452);
        let mut pn = 1u64;
        let mut buf = vec![0u8; 65535];
        let mut seen = std::collections::BTreeSet::new();
        let mut largest = 0u64;
        loop {
            tokio::select! {
                result = self.socket.recv(&mut buf) => {
                    let size = result?;
                    let Some(mut p) = self.open(&mut buf[..size]) else { continue; };
                    // Reports go ahead of the packet's own content.
                    if p.first() == Some(&0) {
                        p = &p[1..];
                        let len = uv(&mut p)?;
                        take(&mut p, len)?;
                    }
                    if p.is_empty() {
                        continue;
                    }
                    let seq = uv(&mut p)?;
                    let _below = uv(&mut p)?;
                    let fresh = !seen.contains(&seq);
                    let mut delivered = Vec::new();
                    let mut reset = false;
                    let result: io::Result<()> = (|| {
                        while !p.is_empty() {
                            match take(&mut p, 1)?[0] {
                                1 => {
                                    take(&mut p, 1)?;
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                    let len = uv(&mut p)?;
                                    take(&mut p, len)?;
                                }
                                3 => {
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                }
                                4 => {
                                    let id = uv(&mut p)?;
                                    take(&mut p, 1)?;
                                    if id == 1 {
                                        reset = true;
                                        break;
                                    }
                                }
                                5 => {
                                    uv(&mut p)?;
                                    let len = take(&mut p, 1)?[0] as u64;
                                    take(&mut p, len)?;
                                }
                                6 => {}
                                7 | 17 | 20 => {
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                    take(&mut p, 4)?;
                                    let len = uv(&mut p)?;
                                    take(&mut p, len)?;
                                }
                                9 => {
                                    for _ in 0..3 {
                                        uv(&mut p)?;
                                    }
                                }
                                10 => {
                                    let id = uv(&mut p)?;
                                    let len = uv(&mut p)?;
                                    let data = take(&mut p, len)?;
                                    if id == 1 && fresh {
                                        delivered.push(data);
                                    }
                                }
                                11 | 16 => {
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                }
                                14 => {
                                    uv(&mut p)?;
                                    uv(&mut p)?;
                                }
                                // Last stream/repair frames run to the end of the packet.
                                24..=31 => break,
                                _ => break,
                            }
                        }
                        Ok(())
                    })();
                    if result.is_err() {
                        continue;
                    }
                    seen.insert(seq);
                    largest = largest.max(seq);
                    if seen.len() > 4096 {
                        let cutoff = largest.saturating_sub(2048);
                        while seen.first().is_some_and(|seq| *seq < cutoff) {
                            seen.pop_first();
                        }
                    }
                    for datagram in delivered {
                        let _ = inc.try_send(datagram.to_vec());
                    }
                    if reset {
                        return Ok(());
                    }
                    report.clear();
                    report.push(13);
                    put(&mut report, largest);
                    put(&mut report, 0);
                    put(&mut report, 0);
                    report.push(0);
                    ack.clear();
                    ack.push(0);
                    put(&mut ack, report.len() as u64);
                    ack.extend_from_slice(&report);
                    self.send(&ack).await?;
                }
                item = out.recv(), if pn < u64::MAX => {
                    let Some(data) = item else { return Ok(()); };
                    pn += 1;
                    packet.clear();
                    packet.reserve(data.len() + 16);
                    put(&mut packet, pn);
                    put(&mut packet, 0);
                    packet.push(10);
                    put(&mut packet, 1);
                    put(&mut packet, data.len() as u64);
                    packet.extend_from_slice(&data);
                    self.send(&packet).await?;
                }
            }
        }
    }
}
pub(crate) fn take<'a>(p: &mut &'a [u8], n: u64) -> io::Result<&'a [u8]> {
    let (a, b) = p
        .split_at_checked(n.try_into().map_err(|_| invalid())?)
        .ok_or_else(invalid)?;
    *p = b;
    Ok(a)
}
pub(crate) fn put(buf: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        buf.push(n as u8 | 128);
        n >>= 7
    }
    buf.push(n as u8)
}
pub(crate) fn uv(p: &mut &[u8]) -> io::Result<u64> {
    let mut n = 0;
    for i in 0..10 {
        let b = take(p, 1)?[0];
        if i == 9 && b > 1 {
            return Err(invalid());
        }
        n |= ((b & 127) as u64) << (7 * i);
        if b < 128 {
            return Ok(n);
        }
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn relay_drop_cancels_only_an_incomplete_stream() {
        for graceful in [false, true] {
            let (pipe, mut peer) = tokio::io::duplex(64);
            let (cancel, wait) = tokio::sync::oneshot::channel();
            let mut stream = RelayStream {
                pipe,
                cancel: Some(cancel),
                read_eof: false,
                write_shutdown: false,
            };
            if graceful {
                stream.shutdown().await.unwrap();
                peer.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
            drop(stream);
            assert_eq!(wait.await.is_err(), graceful);
        }
    }

    async fn local_session() -> Session {
        Session {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            id: [0, 0, 0, 7],
            send_key: Aes256Gcm::new((&[1; 32]).into()),
            recv_key: Aes256Gcm::new((&[2; 32]).into()),
            counter: 0,
            arrivals: Arrival::default(),
            start: Instant::now(),
            send_buffer: Vec::new(),
            datagram: true,
        }
    }

    fn incoming(session: &Session, counter: u64, payload: &[u8]) -> Vec<u8> {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let mut wire = session.id.to_vec();
        wire.extend(counter.to_be_bytes());
        wire.extend(
            session
                .recv_key
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        aad: &wire,
                        msg: payload,
                    },
                )
                .unwrap(),
        );
        wire
    }

    #[tokio::test]
    async fn datagram_flow_rejects_partial_frames_and_reuses_buffers() {
        let mut session = local_session().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.connect(session.socket.local_addr().unwrap())
            .await
            .unwrap();
        session
            .socket
            .connect(peer.local_addr().unwrap())
            .await
            .unwrap();
        let bad = incoming(&session, 0, &[19, 7, 1, 0, 10, 1, 1, 9, 10, 1, 3]);
        let good = incoming(&session, 1, &[19, 7, 1, 0, 10, 1, 1, 7]);
        let next = incoming(&session, 2, &[19, 7, 2, 0, 10, 1, 1, 8]);
        let (tx, out) = tokio::sync::mpsc::channel(4);
        let (inc, mut rx) = tokio::sync::mpsc::channel(4);
        let exchange = async move {
            let mut wire = [0; 2048];
            peer.send(&bad).await.unwrap();
            for (frame, expected) in [(good, 7), (next, 8)] {
                peer.send(&frame).await.unwrap();
                assert_eq!(rx.recv().await.unwrap(), [expected]);
                peer.recv(&mut wire).await.unwrap();
                tx.send(vec![expected]).await.unwrap();
                peer.recv(&mut wire).await.unwrap();
            }
            drop(tx);
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(session.datagram_loop(out, inc), exchange)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[tokio::test]
    async fn open_delivers_only_the_authenticated_inner_frame() {
        let mut session = local_session().await;
        let cases: &[(&[u8], Option<&[u8]>)] = &[
            (&[15, 0, 2, 0, 0, 0, 7, 1, 2, 99], Some(&[1, 2])),
            (&[15, 0, 0, 0, 0, 0, 7], Some(&[])),
            (&[143, 0, 1, 0, 0, 0, 7, 3, 99, 98, 0, 2], Some(&[3])),
            (&[15, 0, 0, 0, 0, 0], None),
            (&[15, 0, 2, 0, 0, 0, 7, 1], None),
            (&[143, 0, 5], None),
            (&[19], None),
            (&[19, 7], Some(&[])),
            (&[147, 7, 4, 99, 0, 1], Some(&[4])),
            (&[19, 7, 5], Some(&[5])),
        ];
        for (counter, &(payload, expected)) in cases.iter().enumerate() {
            let mut wire = incoming(&session, counter as u64, payload);
            let mut tampered = wire.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(session.open(&mut tampered).is_none());
            let mut replay = wire.clone();
            assert_eq!(session.open(&mut wire), expected);
            assert!(session.open(&mut replay).is_none());
        }
    }

    #[tokio::test]
    async fn remote_fin_keeps_upload_open_until_its_fin_is_acknowledged() {
        let mut session = local_session().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.connect(session.socket.local_addr().unwrap())
            .await
            .unwrap();
        session
            .socket
            .connect(peer.local_addr().unwrap())
            .await
            .unwrap();
        let fin = incoming(&session, 0, &[19, 7, 1, 0, 1, 1, 1, 0, 0]);
        let ack = incoming(&session, 1, &[19, 7, 0, 4, 13, 3, 0, 0]);
        let (channel, rx) = mux::Channel::new();
        let exchange = async {
            let (reply, opened) = tokio::sync::oneshot::channel();
            channel
                .tx
                .send(mux::Request {
                    slot: channel.reserve().unwrap(),
                    addr: "localhost:1".into(),
                    reply,
                })
                .await
                .unwrap();
            drop(channel);
            let mut client = opened.await.unwrap();
            let mut wire = [0; 4096];
            peer.recv(&mut wire).await.unwrap();
            peer.send(&fin).await.unwrap();
            assert_eq!(
                client.read_u8().await.unwrap_err().kind(),
                ErrorKind::UnexpectedEof
            );
            peer.recv(&mut wire).await.unwrap();
            client.write_all(b"upload").await.unwrap();
            client.shutdown().await.unwrap();
            peer.recv(&mut wire).await.unwrap();
            peer.recv(&mut wire).await.unwrap();
            peer.send(&ack).await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(session.relay(rx), exchange)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[test]
    fn replay_and_path_feedback() {
        let mut a = Arrival::default();
        assert!(a.record(0, 40, 1));
        assert!(a.record(2, 100, 4));
        assert!(a.record(1, 50, 8));
        assert!(!a.record(1, 50, 9));
        let mut frame = vec![15];
        a.append(&mut frame, 0, 10);
        assert_eq!(&frame[..4], &[143, 1, 37, 0]);
        assert_eq!(&frame[4..12], &2u64.to_be_bytes());
        assert_eq!(&frame[12..20], &3u64.to_be_bytes());
        assert_eq!(&frame[20..28], &190u64.to_be_bytes());
        assert_eq!(&frame[28..36], &4u64.to_be_bytes());
        assert_eq!(&frame[36..], &[0, 0, 0, 6, 0, 39]);
        assert!(a.record(132, 100, 11));
        assert!(!a.record(2, 100, 13));
    }
    #[test]
    fn varints() {
        for n in [0, 1, 127, 128, 16384, u64::MAX] {
            let mut buf = vec![];
            put(&mut buf, n);
            let mut input = &buf[..];
            assert_eq!(uv(&mut input).unwrap(), n);
            assert!(input.is_empty());
        }
        assert!(uv(&mut &[128][..]).is_err());
        assert!(uv(&mut &[255; 10][..]).is_err());
    }
}
