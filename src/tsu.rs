//! Tsubasa v2 client. Negotiate only the baseline reliable-stream capability.
//! Each connection owns one UDP session, one path and stream 1.
use crate::nodes::Stream;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    io::{self, ErrorKind},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::OnceCell,
    time::{Instant, timeout},
};
use x25519_dalek::{EphemeralSecret, PublicKey};

// Stay below the socket queue even when repair work stalls the reader.
const RECEIVE_WINDOW: u64 = 512 << 10;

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
}
impl Client {
    pub fn new(addr: String, secret: String) -> Self {
        Self {
            addr,
            secret,
            psk: OnceCell::new(),
        }
    }
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream, &'static str> {
        let addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if addr.len() > 255 {
            return Err("destination too long");
        }
        let psk = self
            .psk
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
            .await?;
        let mut session = Session::connect(&self.addr, psk)
            .await
            .map_err(|_| "handshake failed")?;
        let mut open = vec![1, 0, 14];
        put(&mut open, RECEIVE_WINDOW);
        // Go's Stream.sendLimit reserves three quarters of connection credit for peers.
        put(&mut open, 4 * RECEIVE_WINDOW);
        open.extend([5, 1, addr.len() as u8]);
        open.extend(addr.as_bytes());
        session.send(&open).await.map_err(|_| "open failed")?;
        let (a, b) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            if let Err(e) = session.relay(b, open).await {
                #[cfg(debug_assertions)]
                eprintln!("stream stopped: {e}");
                let _ = e;
            }
        });
        Ok(Box::new(a))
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
    fn append(&self, frame: &mut Vec<u8>, now: u64) {
        if self.packets == 0 {
            return;
        }
        frame[0] |= 128;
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
}
impl Session {
    async fn connect(addr: &str, psk: &[u8; 32]) -> io::Result<Self> {
        let remote = tokio::net::lookup_host(addr)
            .await?
            .next()
            .ok_or_else(invalid)?;
        let socket = UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        socket2::SockRef::from(&socket).set_recv_buffer_size(4 << 20)?;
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
            pt[8..15].copy_from_slice(&[1, 2, 2, 2, 2, 8, 8]);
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
            let (mut version, mut streams) = (false, false);
            while fields.len() >= 2 && fields[0] != 0 {
                let len = fields[1] as usize;
                let val = fields.get(2..2 + len).ok_or_else(invalid)?;
                match fields[0] {
                    1 => version = val == [2],
                    2 => streams = val.first().is_some_and(|c| c & 8 != 0),
                    _ => {}
                }
                fields = &fields[2 + len..];
            }
            if !version || !streams {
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
            });
        }
        Err(ErrorKind::TimedOut.into())
    }
    async fn send(&mut self, p: &[u8]) -> io::Result<()> {
        let mut wire = self.id.to_vec();
        wire.extend(self.counter.to_be_bytes());
        self.counter += 1;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&wire[4..]);
        // Stream connections are indexed by peer identity and token across sessions.
        let mut body = vec![15];
        body.extend((p.len() as u16).to_be_bytes());
        body.extend(self.id);
        body.extend(p);
        self.arrivals
            .append(&mut body, self.start.elapsed().as_micros() as u64);
        let ct = self
            .send_key
            .encrypt(
                (&nonce).into(),
                Payload {
                    aad: &wire,
                    msg: &body,
                },
            )
            .map_err(|_| invalid())?;
        wire.extend(ct);
        self.socket.send(&wire).await?;
        Ok(())
    }
    fn open(&mut self, w: &[u8]) -> Option<Vec<u8>> {
        if w.len() < 29 || w[..4] != self.id || w[4] != 0 {
            return None;
        }
        let mut n = [0; 12];
        n[4..].copy_from_slice(&w[4..12]);
        let mut p = self
            .recv_key
            .decrypt(
                (&n).into(),
                Payload {
                    aad: &w[..12],
                    msg: &w[12..],
                },
            )
            .ok()?;
        if !self.arrivals.record(
            u64::from_be_bytes(w[4..12].try_into().ok()?),
            w.len(),
            self.start.elapsed().as_micros() as u64,
        ) {
            return None;
        }
        if p[0] & 128 != 0 {
            let len =
                u16::from_be_bytes(p.get(p.len().checked_sub(2)?..)?.try_into().ok()?) as usize;
            p.truncate(p.len().checked_sub(len + 2)?)
        }
        match p.first()? & 63 {
            15 if p.get(3..7)? == self.id => Some(
                p.get(7..7 + u16::from_be_bytes([p[1], p[2]]) as usize)?
                    .to_vec(),
            ),
            19 if u32::from(*p.get(1)?) == u32::from_be_bytes(self.id) => Some(p[2..].to_vec()),
            _ => None,
        }
    }
    async fn relay(&mut self, mut pipe: DuplexStream, open: Vec<u8>) -> io::Result<()> {
        let mut pending = BTreeMap::from([(1u64, open)]);
        let mut input = [0; 1024];
        let mut wire = [0; 4096];
        let (mut pn, mut sent, mut received, mut next) = (1u64, 0u64, 0u64, 1u64);
        let mut parts = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut stripes = crate::fec::Stripes::default();
        let mut largest = 0u64;
        let mut base = 1u64;
        let mut eof = false;
        let mut timer = Instant::now() + Duration::from_millis(600);
        let mut retries = 0;
        let mut credit = 8 << 20;
        let mut window = RECEIVE_WINDOW;
        loop {
            tokio::select! {
                r = pipe.read(&mut input), if !eof && pending.len() < 16 && sent + 1024 <= credit => {
                    let size = r?;
                    eof = size == 0;
                    pn += 1;
                    let mut p = vec![];
                    put(&mut p, pn);
                    put(&mut p, pn - pending.keys().next().copied().unwrap_or(pn));
                    p.extend([1, eof as u8, 1]);
                    put(&mut p, sent);
                    put(&mut p, size as u64);
                    p.extend(&input[..size]);
                    sent += size as u64;
                    if pending.is_empty() {
                        timer = Instant::now() + Duration::from_millis(600)
                    }
                    self.send(&p).await?;
                    pending.insert(pn, p);
                }
                _ = tokio::time::sleep_until(timer), if !pending.is_empty() => {
                    if retries >= 8 {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    for p in pending.values() {
                        self.send(p).await?
                    }
                    retries += 1;
                    timer = Instant::now() + Duration::from_millis(600);
                }
                _ = tokio::time::sleep(Duration::from_secs(120)) => return Err(ErrorKind::TimedOut.into()),
                size = self.socket.recv(&mut wire) => {
                    let Some(raw) = self.open(&wire[..size?]) else {
                        continue;
                    };
                    let mut p = &raw[..];
                    if p.first() == Some(&0) {
                        p = &p[1..];
                        let len = uv(&mut p)?;
                        let mut report = take(&mut p, len)?;
                        if report.first() == Some(&15) {
                            return Err(invalid());
                        }
                        if report.first() == Some(&13) {
                            report = &report[1..];
                            let top = uv(&mut report)?;
                            uv(&mut report)?;
                            let gap = uv(&mut report)?;
                            if top > pn || gap > top + 1 {
                                return Err(invalid());
                            }
                            let before = pending.len();
                            pending.retain(|k, _| *k >= top + 1 - gap);
                            if pending.len() < before {
                                retries = 0;
                                timer = Instant::now() + Duration::from_millis(600)
                            }
                        }
                    }
                    if p.is_empty() {
                        continue;
                    }
                    let mut queue = vec![p.to_vec()];
                    while let Some(packet) = queue.pop() {
                        let mut p = &packet[..];
                        let seq = uv(&mut p)?;
                        let below = uv(&mut p)?;
                        if seq == 0 || seq > next + 8192 || below > seq {
                            continue;
                        }
                        largest = largest.max(seq);
                        base = base.max(seq - below);
                        stripes.advance(base);
                        next = next.max(base);
                        if seq < next || !seen.insert(seq) {
                            continue;
                        }
                        while !p.is_empty() {
                            match take(&mut p, 1)?[0] {
                                1 => {
                                    let fin = take(&mut p, 1)?[0] & 1 != 0;
                                    if uv(&mut p)? != 1 {
                                        return Err(invalid());
                                    }
                                    let off = uv(&mut p)?;
                                    let len = uv(&mut p)?;
                                    let data = take(&mut p, len)?;
                                    if off.saturating_add(len) > window || parts.len() > 8192 {
                                        return Err(invalid());
                                    }
                                    if off >= received {
                                        parts.entry(off).or_insert((data.to_vec(), fin));
                                    }
                                }
                                3 => {
                                    let id = uv(&mut p)?;
                                    let max = uv(&mut p)?;
                                    if id == 1 {
                                        credit = credit.max(max)
                                    }
                                }
                                4 => return Err(ErrorKind::ConnectionReset.into()),
                                6 => {}
                                9 => {
                                    for _ in 0..3 {
                                        uv(&mut p)?;
                                    }
                                }
                                14 => {
                                    credit = uv(&mut p)?.min(uv(&mut p)?);
                                }
                                11 => {
                                    let index = uv(&mut p)?;
                                    let delta = uv(&mut p)?;
                                    let first = seq.checked_sub(delta).ok_or_else(invalid)?;
                                    if first >= base {
                                        queue.extend(stripes.member(first, index, &packet)?);
                                    }
                                }
                                kind @ (7 | 20) => queue.extend(stripes.repair(&mut p, kind == 20, base, seq)?),
                                _ => return Err(invalid()),
                            }
                        }
                    }
                    seen.retain(|n| *n >= next);
                    while seen.remove(&next) {
                        next += 1
                    }
                    let mut report = vec![13];
                    put(&mut report, largest);
                    put(&mut report, 0);
                    put(&mut report, largest + 1 - next);
                    if next <= largest {
                        stripes.report(&mut report, largest, next)
                    } else {
                        report.push(0)
                    }
                    let mut ack = vec![0];
                    put(&mut ack, report.len() as u64);
                    ack.extend(report);
                    self.send(&ack).await?;
                    while let Some((data, fin)) = parts.remove(&received) {
                        pipe.write_all(&data).await?;
                        received += data.len() as u64;
                        if fin {
                            return pipe.shutdown().await;
                        }
                    }
                    if received + RECEIVE_WINDOW / 2 > window && pending.len() < 18 {
                        if pending.is_empty() {
                            timer = Instant::now() + Duration::from_millis(600)
                        }
                        window = received + RECEIVE_WINDOW;
                        pn += 1;
                        let mut update = vec![];
                        put(&mut update, pn);
                        put(
                            &mut update,
                            pn - pending.keys().next().copied().unwrap_or(pn),
                        );
                        update.extend([3, 1]);
                        put(&mut update, window);
                        update.extend([3, 0]);
                        put(&mut update, received + 4 * RECEIVE_WINDOW);
                        self.send(&update).await?;
                        pending.insert(pn, update);
                    }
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
    #[test]
    fn replay_and_path_feedback() {
        let mut a = Arrival::default();
        assert!(a.record(0, 40, 1));
        assert!(a.record(2, 100, 4));
        assert!(a.record(1, 50, 8));
        assert!(!a.record(1, 50, 9));
        let mut frame = vec![15];
        a.append(&mut frame, 10);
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
