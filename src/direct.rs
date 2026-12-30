//! Direct (non-tunnel) egress sockets bound to the physical default interface.
//! On Windows the managed TUN owns the default route, so direct traffic must
//! bypass it explicitly with IP_UNICAST_IF instead of following the route table.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Egress {
    pub if_index: u32,
    pub local_ip: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

impl Egress {
    /// Parses the "ready <ifindex> <local-ip> <gateway>" line printed by managed.ps1.
    pub fn parse_ready(line: &str) -> Option<Self> {
        let mut parts = line.split_whitespace();
        if parts.next()? != "ready" {
            return None;
        }
        let if_index = parts.next()?.parse().ok()?;
        let local_ip = parts.next()?.parse().ok()?;
        let gateway = parts.next()?.parse().ok()?;
        Some(Self {
            if_index,
            local_ip,
            gateway,
        })
    }
}

#[cfg(windows)]
fn bind_interface(socket: std::os::windows::io::RawSocket, if_index: u32) -> io::Result<()> {
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            socket: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    let value = if_index.to_be();
    let code = unsafe {
        setsockopt(
            socket as usize,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&value as *const u32).cast(),
            4,
        )
    };
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub fn before_tun() -> Option<Egress> {
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterface(dest: u32, index: *mut u32) -> u32;
    }
    let mut if_index = 0;
    // Query the route before tun2proxy changes it. No packet is sent.
    let dest = u32::from_ne_bytes(crate::policy::DOMESTIC_DNS[0].octets());
    (unsafe { GetBestInterface(dest, &mut if_index) } == 0 && if_index != 0).then_some(Egress {
        if_index,
        local_ip: Ipv4Addr::UNSPECIFIED,
        gateway: Ipv4Addr::UNSPECIFIED,
    })
}

#[cfg(not(windows))]
pub fn before_tun() -> Option<Egress> {
    None
}

async fn targets(app: &crate::Kernel, host: &str) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let policy = app.policy.as_ref().ok_or(io::ErrorKind::NotConnected)?;
    let ips = policy
        .resolve_domestic(host)
        .await
        .filter(|ips| !ips.is_empty())
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
    Ok(ips)
}

fn egress(app: &crate::Kernel) -> io::Result<Egress> {
    app.egress
        .read()
        .unwrap()
        .ok_or_else(|| io::Error::other("direct egress unavailable"))
}

pub async fn tcp(app: &crate::Kernel, host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    let ips = targets(app, host).await?;
    let primary = connect_all(app, ips.iter().copied(), port);
    let Some(policy) = app.policy.as_ref().filter(|policy| {
        !app.tun
            && host.parse::<IpAddr>().is_err()
            && ips.iter().all(IpAddr::is_ipv4)
            && matches!(policy.ipv6, None | Some(crate::policy::Way::Direct))
    }) else {
        return primary.await;
    };
    race_direct(primary, async {
        let v6 = policy.resolve_direct_v6(host).await.unwrap_or_default();
        connect_all(app, v6.into_iter(), port).await
    })
    .await
}

async fn race_direct<T>(
    primary: impl Future<Output = io::Result<T>>,
    alternate: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::pin!(primary, alternate);
    tokio::select! {
        biased;
        result = &mut primary => return match result {
            Ok(stream) => Ok(stream),
            Err(error) => alternate.await.map_err(|_| error),
        },
        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
    }
    tokio::select! {
        result = &mut primary => match result {
            Ok(stream) => Ok(stream),
            Err(error) => alternate.await.map_err(|_| error),
        },
        result = &mut alternate => match result {
            Ok(stream) => Ok(stream),
            Err(_) => primary.await,
        },
    }
}

async fn connect_all(
    app: &crate::Kernel,
    ips: impl Iterator<Item = IpAddr>,
    port: u16,
) -> io::Result<tokio::net::TcpStream> {
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    for ip in ips {
        let result = match ip {
            IpAddr::V4(ip) if app.tun => bound_tcp(egress(app)?, ip, port).await,
            _ => tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
            )
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub async fn udp(app: &crate::Kernel, host: &str, port: u16) -> io::Result<tokio::net::UdpSocket> {
    let ip = targets(app, host).await?[0];
    let local = match ip {
        IpAddr::V4(ip) if app.tun => return bound_udp(egress(app)?, ip, port).await,
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = tokio::net::UdpSocket::bind(SocketAddr::new(local, 0)).await?;
    socket.connect(SocketAddr::new(ip, port)).await?;
    Ok(socket)
}

#[cfg(windows)]
pub(crate) async fn bound_tcp(
    egress: Egress,
    ip: Ipv4Addr,
    port: u16,
) -> io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::AsRawSocket;
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(egress.local_ip.into(), 0))?;
    bind_interface(socket.as_raw_socket(), egress.if_index)?;
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        socket.connect(SocketAddr::new(ip.into(), port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct connect timed out"))??;
    Ok(stream)
}

#[cfg(not(windows))]
pub(crate) async fn bound_tcp(
    _egress: Egress,
    _ip: Ipv4Addr,
    _port: u16,
) -> io::Result<tokio::net::TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface-bound direct egress requires Windows",
    ))
}

#[cfg(windows)]
async fn bound_udp(egress: Egress, ip: Ipv4Addr, port: u16) -> io::Result<tokio::net::UdpSocket> {
    use std::os::windows::io::AsRawSocket;
    let socket = tokio::net::UdpSocket::bind(SocketAddr::new(egress.local_ip.into(), 0)).await?;
    bind_interface(socket.as_raw_socket(), egress.if_index)?;
    socket.connect(SocketAddr::new(ip.into(), port)).await?;
    Ok(socket)
}

#[cfg(not(windows))]
async fn bound_udp(
    _egress: Egress,
    _ip: Ipv4Addr,
    _port: u16,
) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface-bound direct egress requires Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_race_skips_unneeded_dns_and_handles_a_stalled_family() {
        let fast = race_direct(async { Ok(4) }, async { panic!("unexpected AAAA lookup") });
        assert_eq!(fast.await.unwrap(), 4);
        let failed = async { Err(io::ErrorKind::ConnectionRefused.into()) };
        assert_eq!(race_direct(failed, async { Ok(6) }).await.unwrap(), 6);
        let stalled = race_direct(std::future::pending(), async { Ok(6) });
        let result = tokio::time::timeout(Duration::from_secs(2), stalled).await;
        assert_eq!(result.unwrap().unwrap(), 6);
    }

    #[test]
    fn parses_managed_ready_line() {
        let egress = Egress::parse_ready("ready 7 192.168.1.20 192.168.1.1").unwrap();
        assert_eq!(egress.if_index, 7);
        assert_eq!(egress.local_ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(egress.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert!(Egress::parse_ready("ready").is_none());
    }
}
