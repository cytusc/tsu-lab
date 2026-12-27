use crate::{App, nodes::Stream};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}
async fn request(c: &mut TcpStream) -> io::Result<(String, u16, bool)> {
    let first = c.read_u8().await?;
    if first == 5 {
        let mut methods = vec![0; c.read_u8().await? as usize];
        c.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            c.write_all(&[5, 255]).await?;
            return Err(invalid());
        }
        c.write_all(&[5, 0]).await?;
        let mut h = [0; 4];
        c.read_exact(&mut h).await?;
        if h[..3] != [5, 1, 0] {
            c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(invalid());
        }
        let host = match h[3] {
            1 => Ipv4Addr::from(c.read_u32().await?).to_string(),
            4 => Ipv6Addr::from(c.read_u128().await?).to_string(),
            3 => {
                let mut b = vec![0; c.read_u8().await? as usize];
                c.read_exact(&mut b).await?;
                String::from_utf8(b).map_err(|_| invalid())?
            }
            _ => return Err(invalid()),
        };
        return Ok((host, c.read_u16().await?, false));
    }
    if first != b'C' {
        return Err(invalid());
    }
    let mut b = vec![first];
    while !b.ends_with(b"\r\n\r\n") {
        if b.len() >= 16384 {
            return Err(invalid());
        }
        b.push(c.read_u8().await?);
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
    Ok((
        host.trim_matches(['[', ']']).to_owned(),
        port.parse().map_err(|_| invalid())?,
        true,
    ))
}
async fn serve(mut c: TcpStream, app: App) -> io::Result<()> {
    let (host, port, http) =
        tokio::time::timeout(Duration::from_secs(8), request(&mut c)).await??;
    if host.is_empty()
        || host.len() > 253
        || port == 0
        || host.chars().any(|v| v.is_control() || v.is_whitespace())
    {
        return Err(invalid());
    }
    let node = app.state.read().await.current();
    let opened = match &node {
        Some(node) => node.dial(&host, port).await,
        None => Err("no node"),
    };
    let mut remote: Stream = match opened {
        Ok(s) => s,
        Err(_) => {
            let reply: &[u8] = if http {
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
            } else {
                &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]
            };
            c.write_all(reply).await?;
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
    };
    let reply: &[u8] = if http {
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    } else {
        &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    };
    c.write_all(reply).await?;
    let local = c.peer_addr()?;
    app.connections.lock().unwrap().insert(local,serde_json::json!({"proto":"tcp","local":local,"remote":format!("{host}:{port}"),"app":"","pid":null,"exit":node.map(|n|n.name.clone())}));
    struct Entry(App, std::net::SocketAddr);
    impl Drop for Entry {
        fn drop(&mut self) {
            self.0.connections.lock().unwrap().remove(&self.1);
        }
    }
    let _entry = Entry(app.clone(), local);
    let (mut a, mut b) = c.split();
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
            w.write_all(&buf[..size]).await?;
            n.fetch_add(size as u64, Ordering::Relaxed);
        }
    }
    tokio::try_join!(
        pump(&mut a, &mut y, &app.up),
        pump(&mut x, &mut b, &app.down)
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
            let _ = serve(c, app).await;
        });
    }
}
