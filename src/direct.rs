//! Direct (non-tunnel) egress sockets bound to the physical default interface.
//! On Windows the managed TUN owns the default route, so direct traffic must
//! bypass it explicitly with IP_UNICAST_IF instead of following the route table.
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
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

#[cfg(not(windows))]
fn bind_interface(_socket: u32, _if_index: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface-bound direct egress requires Windows",
    ))
}

#[cfg(windows)]
pub async fn tcp(egress: Egress, ip: Ipv4Addr, port: u16) -> io::Result<tokio::net::TcpStream> {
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
pub async fn tcp(_egress: Egress, _ip: Ipv4Addr, _port: u16) -> io::Result<tokio::net::TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface-bound direct egress requires Windows",
    ))
}

#[cfg(windows)]
pub async fn udp(egress: Egress, ip: Ipv4Addr, port: u16) -> io::Result<tokio::net::UdpSocket> {
    use std::os::windows::io::AsRawSocket;
    let socket = tokio::net::UdpSocket::bind(SocketAddr::new(egress.local_ip.into(), 0)).await?;
    bind_interface(socket.as_raw_socket(), egress.if_index)?;
    socket.connect(SocketAddr::new(ip.into(), port)).await?;
    Ok(socket)
}

#[cfg(not(windows))]
pub async fn udp(_egress: Egress, _ip: Ipv4Addr, _port: u16) -> io::Result<tokio::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface-bound direct egress requires Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_managed_ready_line() {
        let egress = Egress::parse_ready("ready 7 192.168.1.20 192.168.1.1").unwrap();
        assert_eq!(egress.if_index, 7);
        assert_eq!(egress.local_ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(egress.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert!(Egress::parse_ready("ready").is_none());
    }
}
