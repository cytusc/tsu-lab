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

async fn targets(app: &crate::Kernel, host: &str) -> io::Result<std::sync::Arc<[IpAddr]>> {
    if let Ok(ip) = host.parse() {
        return Ok(std::sync::Arc::from([ip]));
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
    // IP literals already skip DNS; connect without the intermediate Arc/Vec.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect_one(app, ip, port).await;
    }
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
        connect_all(app, v6.iter().copied(), port).await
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
    let ips = ips.collect::<Vec<_>>();
    if ips.is_empty() {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    if ips.len() == 1 {
        return connect_one(app, ips[0], port).await;
    }
    // Multiple addresses are raced instead of waiting for a dead first
    // address to time out before trying the next one.
    let tun_egress = if app.tun { Some(egress(app)?) } else { None };
    let mut tasks = tokio::task::JoinSet::new();
    for ip in ips {
        tasks.spawn(async move {
            match (ip, tun_egress) {
                (IpAddr::V4(ip), Some(egress)) => bound_tcp(egress, ip, port).await,
                _ => tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
                )
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
            }
        });
    }
    let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(stream)) => {
                tasks.abort_all();
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) => last = error,
            Err(_) => {}
        }
    }
    Err(last)
}

async fn connect_one(
    app: &crate::Kernel,
    ip: IpAddr,
    port: u16,
) -> io::Result<tokio::net::TcpStream> {
    let result = match ip {
        IpAddr::V4(ip) if app.tun => bound_tcp(egress(app)?, ip, port).await,
        _ => tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
    };
    let stream = result?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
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

/// Sends ICMP echo requests to a node endpoint without TCP termination or protocol traffic.
/// TCP connect latency can be answered by an upstream transparent proxy and is not a real RTT.
#[cfg(windows)]
fn icmp_ping_blocking(ip: Ipv4Addr) -> Result<(), &'static str> {
    use std::ffi::c_void;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            handle: *mut c_void,
            destination: u32,
            request: *const c_void,
            request_size: u16,
            options: *const c_void,
            reply: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
    const IP_REQ_TIMED_OUT: i32 = 11010;
    const ICMP_TIMEOUT_MS: u32 = 1500;
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err("ICMP 句柄创建失败");
        }
        let payload = [0u8; 32];
        let destination = u32::from_ne_bytes(ip.octets());
        let mut reply = [0u64; 16];
        let count = IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            (reply.len() * std::mem::size_of::<u64>()) as u32,
            ICMP_TIMEOUT_MS,
        );
        let last_error = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let status = if count > 0 {
            let bytes = std::slice::from_raw_parts(reply.as_ptr().cast::<u8>(), 12);
            u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        } else {
            last_error as u32
        };
        let _ = IcmpCloseHandle(handle);
        if count == 0 || status != 0 {
            return Err(if status == IP_REQ_TIMED_OUT as u32 {
                "ICMP 探测超时"
            } else {
                "ICMP 无响应"
            });
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) async fn icmp_ping(ip: Ipv4Addr) -> Result<(), &'static str> {
    tokio::task::spawn_blocking(move || icmp_ping_blocking(ip))
        .await
        .map_err(|_| "ICMP 探测失败")?
}

#[cfg(not(windows))]
pub(crate) async fn icmp_ping(_ip: Ipv4Addr) -> Result<(), &'static str> {
    Err("ICMP 探测仅支持 Windows")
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
    async fn connect_all_races_multiple_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = crate::tests::direct_kernel();
        let ips = [
            "192.0.2.1".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let stream = tokio::time::timeout(
            Duration::from_secs(2),
            connect_all(&app, ips.into_iter(), port),
        )
        .await
        .expect("multi-address connect must not wait for a stalled address")
        .unwrap();
        drop(stream);
    }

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

    #[cfg(windows)]
    #[tokio::test]
    async fn icmp_ping_replies_from_loopback() {
        assert!(icmp_ping(Ipv4Addr::LOCALHOST).await.is_ok());
    }
}
