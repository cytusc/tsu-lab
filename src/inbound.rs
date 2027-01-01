use crate::{App, Connection, nodes::Outbound};
use bytes::{BufMut, BytesMut};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}
fn valid_target(host: &str, port: u16) -> bool {
    port != 0
        && !host.is_empty()
        && host.len() <= 253
        && !host.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '[' | ']' | '/' | '\\' | '@' | '?' | '#')
        })
        && (!host.contains(':') || host.parse::<Ipv6Addr>().is_ok())
}

fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

#[derive(Debug, PartialEq)]
enum Command {
    Http,
    Connect,
    Associate,
}

async fn request(
    c: &mut (impl AsyncBufReadExt + Unpin),
    reply: &mut (impl AsyncWriteExt + Unpin),
) -> io::Result<(String, u16, Command)> {
    let first = c.read_u8().await?;
    if first == 5 {
        let count = c.read_u8().await? as usize;
        let mut methods = [0; u8::MAX as usize];
        let methods = &mut methods[..count];
        c.read_exact(methods).await?;
        if !methods.contains(&0) {
            reply.write_all(&[5, 255]).await?;
            return Err(invalid());
        }
        reply.write_all(&[5, 0]).await?;
        let mut h = [0; 4];
        c.read_exact(&mut h).await?;
        if h[0] != 5 || h[2] != 0 || !matches!(h[1], 1 | 3) {
            reply
                .write_all(&socks_reply(if h[0] == 5 && h[2] == 0 { 7 } else { 1 }))
                .await?;
            return Err(invalid());
        }
        let host = match h[3] {
            1 => Ipv4Addr::from(c.read_u32().await?).to_string(),
            4 => Ipv6Addr::from(c.read_u128().await?).to_string(),
            3 => {
                let mut b = vec![0; c.read_u8().await? as usize];
                c.read_exact(&mut b).await?;
                String::from_utf8(b).unwrap_or_default()
            }
            _ => {
                reply.write_all(&socks_reply(8)).await?;
                return Err(invalid());
            }
        };
        let port = c.read_u16().await?;
        if h[1] == 3 {
            return Ok((host, port, Command::Associate));
        }
        if !valid_target(&host, port) {
            reply.write_all(&socks_reply(1)).await?;
            return Err(invalid());
        }
        return Ok((host, port, Command::Connect));
    }
    if first != b'C' {
        return Err(invalid());
    }
    let mut b = vec![first];
    let mut header = c.take(16384 - 1);
    while !b.ends_with(b"\r\n\r\n") {
        if header.read_until(b'\n', &mut b).await? == 0 {
            return Err(invalid());
        }
    }
    let line = std::str::from_utf8(&b)
        .map_err(|_| invalid())?
        .lines()
        .next()
        .ok_or_else(invalid)?;
    let mut parts = line.split_whitespace();
    if parts.next() != Some("CONNECT") {
        return Err(invalid());
    }
    let (host, port) = parts
        .next()
        .and_then(|s| s.rsplit_once(':'))
        .ok_or_else(invalid)?;
    let port = port.parse().map_err(|_| invalid())?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        ip
    } else {
        if host.contains(':') {
            return Err(invalid());
        }
        host
    };
    if !valid_target(host, port)
        || !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || parts.next().is_some()
    {
        return Err(invalid());
    }
    Ok((host.to_owned(), port, Command::Http))
}
/// Initial relay scratch size. Small connections (handshakes, HTTP requests)
/// never touch a 64 KiB allocation; bulk flows grow on demand up to
/// `PUMP_MAX_CAP`. The `BytesMut` is reused with `clear()` so `read_buf` fills
/// spare capacity directly from the kernel without zeroing it first.
const PUMP_INITIAL_CAP: usize = 4 * 1024;
const PUMP_MAX_CAP: usize = 64 * 1024;

/// Recycle only the initial 4 KiB slabs used by short connections. Grown
/// slabs are discarded so cached payload capacity stays at most 128 KiB.
/// Contention falls back to the allocator instead of blocking a Tokio worker;
/// the pool is touched only when a pump starts and when its future is dropped.
const SLAB_POOL_LIMIT: usize = 32;

struct SlabPool {
    free: std::sync::Mutex<Vec<BytesMut>>,
}

impl SlabPool {
    const fn new() -> Self {
        Self {
            free: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> PooledSlab<'_> {
        let cached = self.free.try_lock().ok().and_then(|mut free| free.pop());
        PooledSlab {
            buf: cached.unwrap_or_else(|| BytesMut::with_capacity(PUMP_INITIAL_CAP)),
            pool: self,
        }
    }

    fn give(&self, mut buf: BytesMut) {
        if buf.capacity() != PUMP_INITIAL_CAP {
            return;
        }
        buf.clear();
        if let Ok(mut free) = self.free.try_lock()
            && free.len() < SLAB_POOL_LIMIT
        {
            free.push(buf);
        }
    }
}

static SLAB_POOL: SlabPool = SlabPool::new();

/// Returns an eligible slab on completion, I/O errors and future cancellation.
struct PooledSlab<'a> {
    buf: BytesMut,
    pool: &'a SlabPool,
}

impl Drop for PooledSlab<'_> {
    fn drop(&mut self) {
        self.pool.give(std::mem::take(&mut self.buf));
    }
}

async fn pump(
    r: impl AsyncReadExt + Unpin,
    w: impl AsyncWriteExt + Unpin,
    n: &std::sync::atomic::AtomicU64,
) -> io::Result<()> {
    pump_with_pool(r, w, n, &SLAB_POOL).await
}

async fn pump_with_pool(
    mut r: impl AsyncReadExt + Unpin,
    mut w: impl AsyncWriteExt + Unpin,
    n: &std::sync::atomic::AtomicU64,
    pool: &SlabPool,
) -> io::Result<()> {
    let mut slab = pool.take();
    loop {
        let size = r.read_buf(&mut slab.buf).await?;
        if size == 0 {
            return w.shutdown().await;
        }
        let mut remaining = &slab.buf[..];
        while !remaining.is_empty() {
            let written = w.write(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            n.fetch_add(written as u64, Ordering::Relaxed);
            remaining = &remaining[written..];
        }
        // A single read filling at least half the spare capacity proves this
        // is a sustained flow: double the slab (up to `PUMP_MAX_CAP`) so bulk
        // transfers converge on full-sized reads in a few iterations. Short
        // handshakes stay on the small initial slab.
        let cap = slab.buf.capacity();
        let grow = size >= cap / 2 && cap < PUMP_MAX_CAP;
        slab.buf.clear();
        if grow {
            let target = (cap.saturating_mul(2)).min(PUMP_MAX_CAP);
            if target > cap {
                // `reserve` guarantees `capacity - len >= additional`; with
                // `len == 0` after `clear()`, pass the absolute target size.
                slab.buf.reserve(target);
            }
        }
    }
}
// Native proxy connections keep their capability interface through the
// split: lock-free halves when the transport supports it, and the
// owned-buffer `WriteBytes` slot path (headroom + slab recycling) when
// the protocol exposes it.
async fn pump_native_write(
    r: &mut (impl AsyncReadExt + Unpin),
    w: &mut dyn meow_common::ConnWriteHalf,
    n: &std::sync::atomic::AtomicU64,
) -> io::Result<()> {
    use std::future::poll_fn;
    use std::pin::Pin;

    if w.write_bytes().is_none() {
        return pump(r, &mut *w, n).await;
    }
    let headroom = w.write_bytes().map_or(0, |wb| wb.want_write_headroom());
    let preferred = w.preferred_bulk_write_size();
    let mut chunk = preferred.unwrap_or(64 * 1024).clamp(1, 64 * 1024);
    if preferred.is_none() && headroom > 0 && chunk + headroom > 64 * 1024 {
        chunk = (64 * 1024 - headroom).max(1);
    }
    let min_cap = headroom + chunk;
    loop {
        let mut slot = match w.write_bytes().and_then(|wb| wb.take_write_buf(min_cap)) {
            Some(mut buf) if buf.capacity() >= min_cap => {
                buf.clear();
                buf
            }
            _ => BytesMut::with_capacity(min_cap),
        };
        slot.resize(headroom, 0);
        let mut limited = (&mut slot).limit(chunk);
        let size = r.read_buf(&mut limited).await?;
        drop(limited);
        if size == 0 {
            return w.shutdown().await;
        }
        let mut pending = Some(slot);
        while pending.is_some() {
            let before = pending.as_ref().map_or(0, |b| b.len() - headroom);
            let result = poll_fn(|cx| {
                let wb = w.write_bytes().expect("WriteBytes capability vanished");
                Pin::new(wb).poll_write_bytes(cx, &mut pending)
            })
            .await;
            result?;
            let after = pending.as_ref().map_or(0, |b| b.len() - headroom);
            let sent = before.saturating_sub(after);
            if sent > 0 {
                n.fetch_add(sent as u64, Ordering::Relaxed);
            } else if pending.is_some() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
    }
}
async fn relay_native(
    conn: Box<dyn meow_common::ProxyConn>,
    read: &mut (impl AsyncReadExt + Unpin),
    write: &mut (impl AsyncWriteExt + Unpin),
    app: &App,
) -> io::Result<()> {
    if conn.can_split() {
        let Some((mut remote_read, mut remote_write)) = conn.into_split() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "proxy connection split failed",
            ));
        };
        tokio::try_join!(
            pump_native_write(read, &mut *remote_write, &app.up),
            pump(&mut remote_read, &mut *write, &app.down)
        )?;
        return Ok(());
    }
    let mut conn = conn;
    let (mut remote_read, mut remote_write) = tokio::io::split(&mut conn);
    tokio::try_join!(
        pump(read, &mut remote_write, &app.up),
        pump(&mut remote_read, &mut *write, &app.down)
    )?;
    Ok(())
}
async fn serve(mut c: TcpStream, app: App) -> io::Result<()> {
    let local = c.peer_addr()?;
    let (read, mut write) = c.split();
    let mut read = BufReader::with_capacity(1024, read);
    let (host, port, command) =
        tokio::time::timeout(Duration::from_secs(8), request(&mut read, &mut write)).await??;
    if command == Command::Associate {
        let node = app.state.read().await.current();
        let router = if app.policy.is_some() {
            crate::udp::UdpRouter::App(app.clone())
        } else if let Some(proxy) = node.as_ref().and_then(|n| n.udp()) {
            crate::udp::UdpRouter::Native(proxy.clone())
        } else {
            return write.write_all(&socks_reply(7)).await;
        };
        return crate::udp::associate(
            &mut read,
            &mut write,
            local,
            &host,
            port,
            router,
            app.listen.ip(),
            &app.stop,
        )
        .await;
    }
    let http = command == Command::Http;
    let mut lane: Option<String> = None;
    let opened: std::result::Result<(Outbound, Option<Arc<crate::nodes::Node>>), String> =
        match app.route(&host, port).await {
            crate::RouteDecision::Block => {
                let reply: &[u8] = if http {
                    b"HTTP/1.1 403 Forbidden\r\n\r\n"
                } else {
                    &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]
                };
                write.write_all(reply).await?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "blocked by policy",
                ));
            }
            crate::RouteDecision::Direct => crate::direct::tcp(&app, &host, port)
                .await
                .map(|stream| (Outbound::Tcp(stream), None))
                .map_err(|error| error.to_string()),
            crate::RouteDecision::Node {
                node,
                host,
                lane: used,
            } => {
                lane = used;
                node.dial_conn(&host, port)
                    .await
                    .map(|stream| (stream, Some(node)))
                    .map_err(|reason| reason.to_owned())
            }
        };
    let (remote, node) = match opened {
        Ok(pair) => pair,
        Err(reason) => {
            let reply: &[u8] = if http {
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
            } else {
                &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]
            };
            write.write_all(reply).await?;
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason));
        }
    };
    let reply: &[u8] = if http {
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    } else {
        &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    };
    write.write_all(reply).await?;
    // Only proxied connections are tracked in `connections`; direct ones skip
    // the remote label allocation and the global lock on both insert and drop.
    struct Entry(App, std::net::SocketAddr);
    impl Drop for Entry {
        fn drop(&mut self) {
            self.0.connections.lock().unwrap().remove(&self.1);
        }
    }
    let _entry = if let Some(node) = &node {
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let domain = if host.parse::<std::net::IpAddr>().is_ok() {
            None
        } else {
            Some(host.clone())
        };
        let entry = Connection {
            proto: "tcp",
            local,
            remote: target,
            domain,
            app: "",
            pid: None,
            exit: node.name.clone(),
            lane,
        };
        let mut connections = app.connections.lock().unwrap();
        connections.insert(local, (node.clone(), entry));
        app.total_connections.fetch_add(1, Ordering::Relaxed);
        Some(Entry(app.clone(), local))
    } else {
        None
    };
    match remote {
        Outbound::Stream(mut stream) => {
            let (mut x, mut y) = tokio::io::split(&mut stream);
            tokio::try_join!(
                pump(&mut read, &mut y, &app.up),
                pump(&mut x, &mut write, &app.down)
            )?;
        }
        Outbound::Tcp(stream) => {
            let (mut x, mut y) = stream.into_split();
            tokio::try_join!(
                pump(&mut read, &mut y, &app.up),
                pump(&mut x, &mut write, &app.down)
            )?;
        }
        Outbound::Native(conn) => {
            relay_native(conn, &mut read, &mut write, &app).await?;
        }
    }
    Ok(())
}
pub async fn run(listener: TcpListener, app: App) -> io::Result<()> {
    let limit = Arc::new(Semaphore::new(256));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (c, _) = listener.accept().await?;
        let _ = c.set_nodelay(true);
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = serve(c, app).await {
                match error.kind() {
                    io::ErrorKind::ConnectionRefused => {
                        eprintln!("proxy connection failed: {error}")
                    }
                    io::ErrorKind::TimedOut => eprintln!("proxy connection timed out"),
                    _ => {}
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_direct_forwards_http_connect_without_proxy_node() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = target.local_addr().unwrap();
            let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut app = crate::tests::direct_kernel();
            app.policy = None;
            app.state =
                tokio::sync::RwLock::new(crate::State::new(vec![], "direct".into(), String::new()));
            let app = Arc::new(app);
            let mut client = TcpStream::connect(inbound.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = inbound.accept().await.unwrap();
            let worker = tokio::spawn(serve(socket, app.clone()));
            client
                .write_all(format!("CONNECT {address} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let (mut peer, _) = target.accept().await.unwrap();
            let mut response = [0; 39];
            let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            client
                .read_exact(&mut response[..expected.len()])
                .await
                .unwrap();
            assert_eq!(&response[..expected.len()], expected);
            client.write_all(b"outbound").await.unwrap();
            let mut payload = [0; 8];
            peer.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"outbound");
            client.shutdown().await.unwrap();
            let mut tail = Vec::new();
            peer.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty(), "client FIN must reach the target");
            // The reverse half stays usable after the client closes its write half.
            peer.write_all(b"response").await.unwrap();
            peer.shutdown().await.unwrap();
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"response");
            assert_eq!(client.read(&mut payload).await.unwrap(), 0);
            worker.await.unwrap().unwrap();
            assert_eq!(app.up.load(Ordering::Relaxed), 8);
            assert_eq!(app.down.load(Ordering::Relaxed), 8);
            assert!(app.connections.lock().unwrap().is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn managed_udp_handshake() {
        let mut input = &b"\x05\x01\x00\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"[..];
        let mut reply = Vec::new();
        assert_eq!(
            request(&mut input, &mut reply).await.unwrap(),
            ("0.0.0.0".into(), 0, Command::Associate)
        );
        assert_eq!(reply, [5, 0]);
    }

    #[tokio::test]
    async fn rejects_invalid_targets_and_reports_socks_errors() {
        for authority in ["[::1:443", "::1]:443", "[example.org]:443", "example.org:0"] {
            let bytes = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert!(
                request(&mut bytes.as_bytes(), &mut tokio::io::sink())
                    .await
                    .is_err()
            );
        }
        let mut bytes = &b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n"[..];
        assert_eq!(
            request(&mut bytes, &mut tokio::io::sink()).await.unwrap(),
            ("::1".into(), 443, Command::Http)
        );
        for (cmd, atyp, code) in [(2, 1, 7), (1, 99, 8)] {
            let bytes = [5, 1, 0, 5, cmd, 0, atyp];
            let mut reply = Vec::new();
            assert!(request(&mut &bytes[..], &mut reply).await.is_err());
            assert_eq!(&reply[..2], &[5, 0]);
            assert_eq!(&reply[2..], &socks_reply(code));
        }
        let mut reply = Vec::new();
        assert!(request(&mut &b"\x05\x00"[..], &mut reply).await.is_err());
        assert_eq!(reply, [5, 255]);
    }

    #[tokio::test]
    async fn connect_preserves_buffered_payload_and_header_limit() {
        let start = "CONNECT example.org:443 HTTP/1.1\r\nX-Padding: ";
        let end = "\r\n\r\n";
        for len in [16384, 16385] {
            let padding = "x".repeat(len - start.len() - end.len());
            let bytes = format!("{start}{padding}{end}payload");
            let mut read = BufReader::with_capacity(1024, bytes.as_bytes());
            let result = request(&mut read, &mut tokio::io::sink()).await;
            if len == 16384 {
                assert_eq!(result.unwrap(), ("example.org".into(), 443, Command::Http));
                let mut payload = Vec::new();
                read.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload, b"payload");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }

    #[derive(Default)]
    struct FakeWriteState {
        accepted: Vec<u8>,
        pool: Vec<bytes::BytesMut>,
        pool_hits: usize,
        shutdown: bool,
        pending_once: bool,
    }

    struct FakeRead {
        data: Vec<u8>,
        pos: usize,
    }

    impl tokio::io::AsyncRead for FakeRead {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let take = (self.data.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct FakeWrite {
        state: Arc<std::sync::Mutex<FakeWriteState>>,
        headroom: usize,
        limit: usize,
        chunk: usize,
    }

    impl tokio::io::AsyncWrite for FakeWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.state.lock().unwrap().accepted.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.state.lock().unwrap().shutdown = true;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl meow_common::WriteBytes for FakeWrite {
        fn poll_write_bytes(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bytes: &mut Option<bytes::BytesMut>,
        ) -> std::task::Poll<io::Result<()>> {
            use bytes::BufMut;
            let this = self.get_mut();
            {
                let mut state = this.state.lock().unwrap();
                if state.pending_once {
                    state.pending_once = false;
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
            }
            let Some(slot) = bytes.take() else {
                return std::task::Poll::Ready(Ok(()));
            };
            assert!(slot.len() >= this.headroom);
            assert!(
                slot[..this.headroom].iter().all(|&b| b == 0),
                "slot must keep reserved headroom"
            );
            let payload = &slot[this.headroom..];
            let take = payload.len().min(this.limit);
            let mut state = this.state.lock().unwrap();
            state.accepted.extend_from_slice(&payload[..take]);
            if take == payload.len() {
                let mut slab = slot;
                slab.clear();
                state.pool.push(slab);
            } else {
                let mut rest = bytes::BytesMut::with_capacity(this.headroom + this.chunk);
                rest.put_bytes(0, this.headroom);
                rest.extend_from_slice(&payload[take..]);
                *bytes = Some(rest);
            }
            std::task::Poll::Ready(Ok(()))
        }
        fn want_write_headroom(&self) -> usize {
            self.headroom
        }
        fn take_write_buf(&mut self, min_cap: usize) -> Option<bytes::BytesMut> {
            let mut state = self.state.lock().unwrap();
            let index = state
                .pool
                .iter()
                .rposition(|buf| buf.capacity() >= min_cap)?;
            state.pool_hits += 1;
            Some(state.pool.swap_remove(index))
        }
        fn recycles_write_bufs(&self) -> bool {
            true
        }
    }

    impl meow_common::ConnWriteHalf for FakeWrite {
        fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
            Some(self)
        }
        fn preferred_bulk_write_size(&self) -> Option<usize> {
            Some(self.chunk)
        }
    }

    struct FakeConn {
        read: FakeRead,
        state: Arc<std::sync::Mutex<FakeWriteState>>,
        headroom: usize,
        limit: usize,
        chunk: usize,
    }

    impl tokio::io::AsyncRead for FakeConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for FakeConn {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let state = self.state.clone();
            let headroom = self.headroom;
            let limit = self.limit;
            let chunk = self.chunk;
            let mut w = FakeWrite {
                state,
                headroom,
                limit,
                chunk,
            };
            std::pin::Pin::new(&mut w).poll_write(cx, buf)
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.state.lock().unwrap().shutdown = true;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl meow_common::ProxyConn for FakeConn {
        fn can_split(&self) -> bool {
            true
        }
        fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
            let this = *self;
            Some((
                Box::new(this.read),
                Box::new(FakeWrite {
                    state: this.state,
                    headroom: this.headroom,
                    limit: this.limit,
                    chunk: this.chunk,
                }),
            ))
        }
    }

    #[tokio::test]
    async fn native_relay_uses_split_and_write_bytes_slots() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (mut local_read, mut local_write) = tokio::io::split(server);
        let response = b"server-response-payload".to_vec();
        let state = Arc::new(std::sync::Mutex::new(FakeWriteState::default()));
        state.lock().unwrap().pending_once = true;
        let conn = Box::new(FakeConn {
            read: FakeRead {
                data: response.clone(),
                pos: 0,
            },
            state: state.clone(),
            headroom: 7,
            limit: 300,
            chunk: 1024,
        });
        let app = Arc::new(crate::tests::direct_kernel());
        let relay_app = app.clone();
        let relay = tokio::spawn(async move {
            relay_native(conn, &mut local_read, &mut local_write, &relay_app).await
        });
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let upload = (0..5000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        client_write.write_all(&upload).await.unwrap();
        client_write.shutdown().await.unwrap();
        let mut got = Vec::new();
        client_read.read_to_end(&mut got).await.unwrap();
        relay.await.unwrap().unwrap();
        assert_eq!(got, response);
        let state = state.lock().unwrap();
        assert_eq!(state.accepted, upload);
        assert!(state.shutdown);
        assert!(state.pool_hits > 0, "recycled slabs should be reused");
        assert_eq!(app.up.load(Ordering::Relaxed), upload.len() as u64);
        assert_eq!(app.down.load(Ordering::Relaxed), response.len() as u64);
    }

    #[tokio::test]
    async fn pump_reuses_growing_slab_and_counts_bytes() {
        let (mut src_write, src_read) = tokio::io::duplex(64 * 1024);
        let (mut dst_read, dst_write) = tokio::io::duplex(64 * 1024);
        let counter = std::sync::atomic::AtomicU64::new(0);
        let payload = (0..300_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let expected = payload.clone();
        let src = tokio::spawn(async move {
            src_write.write_all(&payload).await.unwrap();
            src_write.shutdown().await.unwrap();
        });
        let sink = tokio::spawn(async move {
            let mut got = Vec::new();
            dst_read.read_to_end(&mut got).await.unwrap();
            got
        });
        pump(src_read, dst_write, &counter).await.unwrap();
        src.await.unwrap();
        let got = sink.await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(counter.load(Ordering::Relaxed), expected.len() as u64);
    }

    #[test]
    fn slab_pool_reuses_cleared_initial_capacity_and_bounds_retention() {
        let pool = SlabPool::new();
        let mut slab = pool.take();
        slab.buf.extend_from_slice(b"previous connection");
        let ptr = slab.buf.as_ptr();
        drop(slab);
        let reused = pool.take();
        assert_eq!(reused.buf.capacity(), PUMP_INITIAL_CAP);
        assert_eq!(reused.buf.as_ptr(), ptr);
        assert!(reused.buf.is_empty());
        drop(reused);
        for _ in 0..SLAB_POOL_LIMIT + 5 {
            pool.give(BytesMut::with_capacity(PUMP_INITIAL_CAP));
        }
        let free = pool.free.lock().unwrap();
        assert_eq!(free.len(), SLAB_POOL_LIMIT);
        assert_eq!(
            free.iter().map(BytesMut::capacity).sum::<usize>(),
            PUMP_INITIAL_CAP * SLAB_POOL_LIMIT
        );
    }

    #[test]
    fn slab_pool_drops_non_initial_capacities_and_skips_contention() {
        let pool = SlabPool::new();
        for cap in [0, PUMP_INITIAL_CAP / 2, 8 * 1024, 16 * 1024, PUMP_MAX_CAP] {
            pool.give(BytesMut::with_capacity(cap));
        }
        assert!(pool.free.lock().unwrap().is_empty());
        let free = pool.free.lock().unwrap();
        // Neither operation waits for the held lock.
        let slab = pool.take();
        assert_eq!(slab.buf.capacity(), PUMP_INITIAL_CAP);
        drop(slab);
        assert!(free.is_empty());
    }

    struct ShortWrite {
        accepted: Vec<u8>,
        limit: usize,
        shutdown: bool,
    }

    impl tokio::io::AsyncWrite for ShortWrite {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let n = self.limit.min(buf.len());
            self.accepted.extend_from_slice(&buf[..n]);
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shutdown = true;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn pooled_pump_handles_partial_writes_and_write_zero() {
        let pool = SlabPool::new();
        for limit in [3, 0] {
            let counter = std::sync::atomic::AtomicU64::new(0);
            let mut writer = ShortWrite {
                accepted: Vec::new(),
                limit,
                shutdown: false,
            };
            let result =
                pump_with_pool(&b"partial write payload"[..], &mut writer, &counter, &pool).await;
            if limit == 0 {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero);
                assert_eq!(counter.load(Ordering::Relaxed), 0);
                assert!(!writer.shutdown);
            } else {
                result.unwrap();
                assert_eq!(writer.accepted, b"partial write payload");
                assert_eq!(
                    counter.load(Ordering::Relaxed),
                    writer.accepted.len() as u64
                );
                assert!(writer.shutdown);
            }
            let free = pool.free.lock().unwrap();
            assert_eq!(free.len(), 1);
            assert!(free[0].is_empty());
        }
    }

    #[tokio::test]
    async fn pooled_pump_returns_slab_when_cancelled_during_read() {
        let pool = SlabPool::new();
        let counter = std::sync::atomic::AtomicU64::new(0);
        let (_writer, reader) = tokio::io::duplex(64);
        let mut future = Box::pin(pump_with_pool(reader, tokio::io::sink(), &counter, &pool));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(future.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(pool.free.lock().unwrap().is_empty());
        drop(future);
        let free = pool.free.lock().unwrap();
        assert_eq!(free.len(), 1);
        assert!(free[0].is_empty());
    }
}
