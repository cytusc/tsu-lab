use crate::{Kernel, RouteDecision, direct};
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

#[derive(Clone)]
pub enum UdpRouter {
    Native(Arc<dyn Proxy>),
    App(Arc<Kernel>),
}

fn write_address(addr: SocketAddr, out: &mut [u8]) {
    out[..3].fill(0);
    match addr.ip() {
        IpAddr::V4(ip) => {
            out[3] = 1;
            out[4..8].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out[3] = 4;
            out[4..20].copy_from_slice(&ip.octets());
        }
    }
    let end = out.len();
    out[end - 2..].copy_from_slice(&addr.port().to_be_bytes());
}

fn address(addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![0; if addr.is_ipv4() { 10 } else { 22 }];
    write_address(addr, &mut out);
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

fn host_of(m: &Metadata) -> String {
    if !m.host.is_empty() {
        m.host.to_string()
    } else {
        m.dst_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "0.0.0.0".into())
    }
}

async fn flow_native(
    proxy: Arc<dyn Proxy>,
    m: Metadata,
    header: Vec<u8>,
    socket: Arc<UdpSocket>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let conn = match timeout(Duration::from_secs(18), proxy.dial_udp(&m)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(error)) => {
            eprintln!(
                "UDP outbound rejected: {}",
                crate::nodes::dial_failure(error)
            );
            return;
        }
        Err(_) => {
            eprintln!("UDP outbound dial timeout");
            return;
        }
    };
    let conn = Packet(conn);
    // Domain associations are bound by dial_udp. Never resolve them via system DNS.
    let target = SocketAddr::new(m.dst_ip.unwrap_or([0, 0, 0, 0].into()), m.dst_port);
    // Reserve enough headroom for either source family or the original domain.
    let offset = header.len().max(22);
    let mut buf = vec![0; offset + 65535];
    let send = async {
        while let Ok(Some(payload)) = timeout(IDLE, rx.recv()).await {
            if !matches!(timeout(Duration::from_secs(15),conn.0.write_packet(&payload,&target)).await,Ok(Ok(n)) if n==payload.len())
            {
                break;
            }
        }
    };
    let receive = async {
        while let Ok((n, src)) = conn.0.read_packet(&mut buf[offset..]).await {
            let start = if src.ip().is_unspecified() || src.port() == 0 {
                let start = offset - header.len();
                buf[start..offset].copy_from_slice(&header);
                start
            } else {
                let start = offset - if src.is_ipv4() { 10 } else { 22 };
                write_address(src, &mut buf[start..offset]);
                start
            };
            if socket.send(&buf[start..offset + n]).await.is_err() {
                break;
            }
        }
    };
    tokio::select! { _ = send => {}, _ = receive => {}, _ = conn.0.controller_closed() => {} }
}

fn apply_target(m: &mut Metadata, target: &str) {
    if let Ok(ip) = target.parse() {
        m.host = Default::default();
        m.dst_ip = Some(ip);
    }
}

async fn flow_app(
    app: Arc<Kernel>,
    mut m: Metadata,
    header: Vec<u8>,
    socket: Arc<UdpSocket>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let host = host_of(&m);
    let decision = app.route(&host, m.dst_port).await;
    let (node, target) = match decision {
        RouteDecision::Block => return,
        RouteDecision::Direct => {
            let Ok(sock) = direct::udp(&app, &host, m.dst_port).await else {
                eprintln!("direct UDP connection failed");
                return;
            };
            let offset = header.len();
            let mut buf = header;
            buf.resize(offset + 65535, 0);
            let send = async {
                while let Ok(Some(payload)) = timeout(IDLE, rx.recv()).await {
                    if sock.send(&payload).await.is_err() {
                        break;
                    }
                }
            };
            let receive = async {
                while let Ok(n) = sock.recv(&mut buf[offset..]).await {
                    if socket.send(&buf[..offset + n]).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! { _ = send => {}, _ = receive => {} }
            return;
        }
        RouteDecision::Node { node, host, .. } => (node, host),
    };
    match node.dial_udp(&target, m.dst_port).await {
        Ok(crate::nodes::UdpTarget::Native(proxy)) => {
            apply_target(&mut m, &target);
            flow_native(proxy, m, header, socket, rx).await
        }
        Ok(crate::nodes::UdpTarget::Tsu(mut flow)) => {
            let sender = flow.sender();
            let send = async move {
                while let Ok(Some(payload)) = timeout(IDLE, rx.recv()).await {
                    if sender.send_owned(payload).await.is_err() {
                        break;
                    }
                }
            };
            let receive = async {
                let offset = header.len();
                let mut out = header;
                loop {
                    match flow.recv().await {
                        Ok(data) => {
                            out.truncate(offset);
                            out.extend_from_slice(&data);
                            if socket.send(&out).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };
            tokio::select! { _ = send => {}, _ = receive => {} }
            eprintln!("Tsubasa UDP flow stopped");
        }
        Err(reason) => eprintln!("UDP outbound rejected: {reason}"),
    }
}

async fn route_flow(
    router: UdpRouter,
    m: Metadata,
    header: Vec<u8>,
    socket: Arc<UdpSocket>,
    rx: mpsc::Receiver<Vec<u8>>,
) {
    match router {
        UdpRouter::Native(proxy) => flow_native(proxy, m, header, socket, rx).await,
        UdpRouter::App(app) => flow_app(app, m, header, socket, rx).await,
    }
}

pub async fn associate(
    read: &mut (impl AsyncReadExt + Unpin),
    write: &mut (impl AsyncWriteExt + Unpin),
    peer: SocketAddr,
    host: &str,
    port: u16,
    router: UdpRouter,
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
                if let Some(tx) = flows.get_mut(key) {
                    if let Ok(permit) = tx.try_reserve() {
                        permit.send(buf[end..n].to_vec());
                    }
                } else if flows.len() < 32 {
                    let (tx, rx) = mpsc::channel(64);
                    if let Ok(permit) = tx.try_reserve() {
                        permit.send(buf[end..n].to_vec());
                    }
                    flows.insert(key.to_vec(), tx);
                    tasks.spawn(route_flow(router.clone(), m, key.to_vec(), socket.clone(), rx));
                }
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

#[test]
fn native_udp_uses_policy_target() {
    let (mut m, _) = decode(b"\0\0\0\x03\x03abc\0\x35").unwrap();
    apply_target(&mut m, "abc");
    assert_eq!(m.host, "abc");
    apply_target(&mut m, "192.0.2.7");
    assert!(m.host.is_empty());
    assert_eq!(m.dst_ip, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(m.dst_port, 53);
}

#[tokio::test]
async fn managed_udp_loopback() {
    let config =
        serde_json::from_value(serde_json::json!({"name":"fixture","type":"direct"})).unwrap();
    let proxy = meow_config::proxy_parser::parse_proxy(&config, false).unwrap();
    udp_loopback(UdpRouter::Native(proxy)).await;
    udp_loopback(UdpRouter::App(Arc::new(crate::tests::direct_kernel()))).await;
}

#[cfg(test)]
async fn udp_loopback(router: UdpRouter) {
    timeout(Duration::from_secs(5), async {
        for truncated in 0..10 {
            assert!(decode(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53][..truncated]).is_none());
        }
        assert!(decode(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_none());
        let (domain, _) = decode(b"\0\0\0\x03\x03abc\0\x35").unwrap();
        assert_eq!(domain.host, "abc");
        assert_eq!(domain.dst_port, 53);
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
                router,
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
        // Exercise a shrinking payload and a family switch on the same association.
        let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        for (endpoint, size) in [(&echo, 1200), (&echo, 1), (&v6, 512), (&v6, 3)] {
            let mut packet = address(endpoint.local_addr().unwrap());
            let offset = packet.len();
            packet.resize(offset + size, size as u8);
            let mut receive = [0u8; 1500];
            client.send_to(&packet, relay).await.unwrap();
            let (n, src) = endpoint.recv_from(&mut receive).await.unwrap();
            assert_eq!(&receive[..n], &packet[offset..]);
            endpoint.send_to(&receive[..n], src).await.unwrap();
            let (n, from) = client.recv_from(&mut receive).await.unwrap();
            assert_eq!(from, relay);
            assert_eq!(&receive[..n], packet);
        }
        drop(tcp);
        task.await.unwrap();
        UdpSocket::bind(relay).await.unwrap();
    })
    .await
    .unwrap();
}
