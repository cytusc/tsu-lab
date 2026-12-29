use crate::{App, nodes::Stream};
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
async fn serve(mut c: TcpStream, app: App) -> io::Result<()> {
    let local = c.peer_addr()?;
    let (read, mut write) = c.split();
    let mut read = BufReader::with_capacity(1024, read);
    let (host, port, command) =
        tokio::time::timeout(Duration::from_secs(8), request(&mut read, &mut write)).await??;
    let node = app.state.read().await.current();
    if command == Command::Associate {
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
    let opened: std::result::Result<(Stream, Option<Arc<crate::nodes::Node>>), String> =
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
            crate::RouteDecision::Direct => {
                let egress = *app.egress.read().unwrap();
                match (app.policy.clone(), egress) {
                    (Some(policy), Some(egress)) => match policy.resolve_domestic(&host).await {
                        Some(ips) => {
                            let mut stream = None;
                            let mut last = String::from("no address");
                            for ip in ips {
                                match crate::direct::tcp(egress, ip, port).await {
                                    Ok(s) => {
                                        stream = Some(s);
                                        break;
                                    }
                                    Err(error) => last = error.to_string(),
                                }
                            }
                            match stream {
                                Some(s) => Ok((Box::new(s) as Stream, None)),
                                None => Err(last),
                            }
                        }
                        None => Err("domestic resolution failed".into()),
                    },
                    _ => Err("direct egress unavailable".into()),
                }
            }
            crate::RouteDecision::Node { node, host } => node
                .dial(&host, port)
                .await
                .map(|stream| (stream, Some(node)))
                .map_err(|reason| reason.to_owned()),
        };
    let (mut remote, node) = match opened {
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
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    if let Some(node) = &node {
        let entry = serde_json::json!({"proto":"tcp","local":local,"remote":target,"app":"","pid":null,"exit":node.name});
        let mut connections = app.connections.lock().unwrap();
        connections.insert(local, (node.clone(), entry));
        app.total_connections.fetch_add(1, Ordering::Relaxed);
    }
    struct Entry(App, std::net::SocketAddr);
    impl Drop for Entry {
        fn drop(&mut self) {
            self.0.connections.lock().unwrap().remove(&self.1);
        }
    }
    let _entry = Entry(app.clone(), local);
    let (mut x, mut y) = tokio::io::split(&mut remote);
    async fn pump(
        mut r: impl AsyncReadExt + Unpin,
        mut w: impl AsyncWriteExt + Unpin,
        n: &std::sync::atomic::AtomicU64,
    ) -> io::Result<()> {
        let mut buf = vec![0; 32768];
        loop {
            let size = r.read(&mut buf).await?;
            if size == 0 {
                return w.shutdown().await;
            }
            let mut remaining = &buf[..size];
            while !remaining.is_empty() {
                let written = w.write(remaining).await?;
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                n.fetch_add(written as u64, Ordering::Relaxed);
                remaining = &remaining[written..];
            }
        }
    }
    tokio::try_join!(
        pump(&mut read, &mut y, &app.up),
        pump(&mut x, &mut write, &app.down)
    )?;
    Ok(())
}
pub async fn run(listener: TcpListener, app: App) -> io::Result<()> {
    let limit = Arc::new(Semaphore::new(256));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (c, _) = listener.accept().await?;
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
}
