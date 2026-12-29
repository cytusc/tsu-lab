use meow_common::{Network, adapter::Proxy, conn::ProxyPacketConn, metadata::Metadata};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

const IDLE: Duration = Duration::from_secs(90);
struct Packet(Box<dyn ProxyPacketConn>);
impl Drop for Packet {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

fn address(addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend(ip.octets());
        }
    }
    out.extend(addr.port().to_be_bytes());
    out
}

fn decode(data: &[u8]) -> Option<(Metadata, usize)> {
    if data.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut m = Metadata {
        network: Network::Udp,
        ..Default::default()
    };
    let end = match data[3..].first()? {
        1 => {
            m.dst_ip = Some(IpAddr::from(<[u8; 4]>::try_from(data.get(4..8)?).ok()?));
            8
        }
        4 => {
            m.dst_ip = Some(IpAddr::from(<[u8; 16]>::try_from(data.get(4..20)?).ok()?));
            20
        }
        3 => {
            let end = 5 + *data.get(4)? as usize;
            let host = std::str::from_utf8(data.get(5..end)?).ok()?;
            if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return None;
            }
            m.host = host.into();
            end
        }
        _ => return None,
    };
    m.dst_port = u16::from_be_bytes(data.get(end..end + 2)?.try_into().ok()?);
    (m.dst_port != 0).then_some((m, end + 2))
}

async fn flow(
    proxy: Arc<dyn Proxy>,
    m: Metadata,
    header: Vec<u8>,
    socket: Arc<UdpSocket>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let Ok(Ok(conn)) = timeout(Duration::from_secs(18), proxy.dial_udp(&m)).await else {
        eprintln!("UDP outbound rejected target or timed out");
        return;
    };
    let conn = Packet(conn);
    // Domain associations are bound by dial_udp. Never resolve them via system DNS.
    let target = SocketAddr::new(m.dst_ip.unwrap_or([0, 0, 0, 0].into()), m.dst_port);
    let mut buf = vec![0; 65535];
    let send = async {
        while let Ok(Some(payload)) = timeout(IDLE, rx.recv()).await {
            if !matches!(timeout(Duration::from_secs(15),conn.0.write_packet(&payload,&target)).await,Ok(Ok(n)) if n==payload.len())
            {
                break;
            }
        }
    };
    let receive = async {
        while let Ok((n, src)) = conn.0.read_packet(&mut buf).await {
            let mut out = if src.ip().is_unspecified() || src.port() == 0 {
                header.clone()
            } else {
                address(src)
            };
            out.extend_from_slice(&buf[..n]);
            if socket.send(&out).await.is_err() {
                break;
            }
        }
    };
    tokio::select! { _ = send => {}, _ = receive => {}, _ = conn.0.controller_closed() => {} }
}

pub async fn associate(
    read: &mut (impl AsyncReadExt + Unpin),
    write: &mut (impl AsyncWriteExt + Unpin),
    peer: SocketAddr,
    host: &str,
    port: u16,
    proxy: &Arc<dyn Proxy>,
    listen: IpAddr,
    stop: &tun2proxy::CancellationToken,
) -> io::Result<()> {
    if !matches!(host.parse::<IpAddr>(),Ok(ip) if ip.is_unspecified() || ip==peer.ip()) {
        return write.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
    let socket = Arc::new(UdpSocket::bind((listen, 0)).await?);
    let mut reply = address(socket.local_addr()?);
    reply[0] = 5;
    write.write_all(&reply).await?;
    let mut flows = HashMap::<Vec<u8>, mpsc::Sender<Vec<u8>>>::new();
    let mut tasks = JoinSet::new();
    let mut buf = vec![0; 65535];
    let mut client = None;
    let idle = tokio::time::sleep(IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = read.read_u8() => break,
            _ = stop.cancelled() => break,
            _ = &mut idle => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => flows.retain(|_,tx| !tx.is_closed()),
            result = socket.recv_from(&mut buf) => {
                let (n,src) = result?;
                if peer.ip()!=src.ip() || (port!=0 && src.port()!=port) || client.is_some_and(|addr|addr!=src) {continue;}
                let Some((m,end)) = decode(&buf[..n]) else {continue;};
                if client.is_none() {socket.connect(src).await?; client=Some(src);}
                idle.as_mut().reset(tokio::time::Instant::now()+IDLE);
                let key = &buf[..end];
                if flows.get(key).is_some_and(|tx| tx.is_closed()) {
                    flows.remove(key);
                }
                if !flows.contains_key(key) {
                    if flows.len()>=32 {continue;}
                    let (tx,rx)=mpsc::channel(8);
                    flows.insert(key.to_vec(),tx);
                    tasks.spawn(flow(proxy.clone(),m,key.to_vec(),socket.clone(),rx));
                }
                let _ = flows[key].try_send(buf[end..n].to_vec());
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn managed_udp_loopback() {
    timeout(Duration::from_secs(5), async {
        for truncated in 0..10 {
            assert!(decode(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53][..truncated]).is_none());
        }
        assert!(decode(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_none());
        let (domain, _) = decode(b"\0\0\0\x03\x03abc\0\x35").unwrap();
        assert_eq!(domain.host, "abc");
        assert_eq!(domain.dst_port, 53);
        let config =
            serde_json::from_value(serde_json::json!({"name":"fixture","type":"direct"})).unwrap();
        let proxy = meow_config::proxy_parser::parse_proxy(&config, false).unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let (mut tcp, server) = tokio::io::duplex(64);
        let (mut read, mut write) = tokio::io::split(server);
        let task = tokio::spawn(async move {
            associate(
                &mut read,
                &mut write,
                peer,
                "0.0.0.0",
                0,
                &proxy,
                peer.ip(),
                &Default::default(),
            )
            .await
            .unwrap();
        });
        let mut reply = [0; 10];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::new(peer.ip(), u16::from_be_bytes([reply[8], reply[9]]));
        let mut frame = address(echo.local_addr().unwrap());
        frame.extend(b"probe");
        let mut buf = [0; 128];
        frame[2] = 1;
        client.send_to(&frame, relay).await.unwrap();
        frame[2] = 0;
        client.send_to(&frame, relay).await.unwrap();
        let (n, src) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"probe");
        echo.send_to(&buf[..n], src).await.unwrap();
        let (n, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, relay);
        assert_eq!(&buf[..n], frame);
        drop(tcp);
        task.await.unwrap();
        UdpSocket::bind(relay).await.unwrap();
    })
    .await
    .unwrap();
}
