use crate::{Result, State};
use std::net::{Ipv4Addr, SocketAddrV4};

// Split only the prefixes containing an exception. All routes belong to the
// transient Wintun interface, so a process kill needs no physical NIC rollback.
fn split(base: u32, bits: u32, skip: &[(u32, u32)], out: &mut Vec<String>) {
    let last = base | u32::MAX.checked_shr(bits).unwrap_or(0);
    if skip.iter().any(|&(a, b)| a <= base && last <= b) {
        return;
    }
    if bits > 0 && !skip.iter().any(|&(a, b)| a <= last && base <= b) {
        out.push(format!("{}/{bits}", Ipv4Addr::from(base)));
        return;
    }
    split(base, bits + 1, skip, out);
    split(base | (1 << (31 - bits)), bits + 1, skip, out);
}

fn range(s: &str) -> Result<(u32, u32)> {
    let (ip, bits) = s.split_once('/').unwrap_or((s, "32"));
    let ip = u32::from(ip.parse::<Ipv4Addr>().map_err(|_| "invalid direct IPv4")?);
    let bits = bits
        .parse::<u32>()
        .ok()
        .filter(|b| (1..=32).contains(b))
        .ok_or("invalid direct prefix")?;
    let mask = u32::MAX << (32 - bits);
    Ok((ip & mask, ip | !mask))
}

#[cfg(windows)]
fn verify_wintun() -> Result<()> {
    use std::{
        ffi::{c_char, c_void},
        os::windows::ffi::OsStrExt,
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(path: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }
    let dll = std::env::current_exe()
        .map_err(|_| "cannot locate executable")?
        .with_file_name("wintun.dll");
    if !dll.is_file() {
        return Err("missing adjacent wintun.dll");
    }
    let path: Vec<_> = dll.as_os_str().encode_wide().chain([0]).collect();
    // Absolute path and dependencies restricted to the DLL directory and System32.
    let module = unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), 0x100 | 0x800) };
    if module.is_null() {
        return Err("cannot load adjacent wintun.dll");
    }
    let available = unsafe {
        let available = [
            c"WintunCreateAdapter",
            c"WintunCloseAdapter",
            c"WintunStartSession",
        ]
        .into_iter()
        .all(|name| !GetProcAddress(module, name.as_ptr()).is_null());
        FreeLibrary(module);
        available
    };
    if !available {
        return Err("wintun.dll has incompatible exports");
    }
    Ok(())
}

#[cfg(not(windows))]
fn verify_wintun() -> Result<()> {
    Err("Wintun requires Windows")
}

pub struct Plan {
    pub name: String,
    prefixes: String,
    peers: String,
    tun_ip: Ipv4Addr,
    tun_prefix: u8,
    gateway: Ipv4Addr,
    tun_subnet: String,
    ipv6: &'static str,
}
impl Plan {
    pub fn new(
        name: &str,
        state: &State,
        doc: &toml_edit::DocumentMut,
        policy: &crate::policy::Policy,
    ) -> Result<Self> {
        verify_wintun()?;
        if !state.current().is_some_and(|n| n.udp_capable()) {
            return Err("selected outbound does not support UDP");
        }
        let name = if name.is_empty() { "TsuLab" } else { name };
        if name.encode_utf16().count() > 128 || name.chars().any(char::is_control) {
            return Err("invalid TUN name");
        }
        let tun = policy
            .tun_addr
            .unwrap_or_else(crate::policy::TunAddr::default_managed);
        let mut peers = Vec::new();
        let mut skip: Vec<(u32, u32)> = policy.direct_ranges().to_vec();
        if let Some(direct) = doc.get("managed-direct") {
            for item in direct.as_array().ok_or("invalid direct list")? {
                skip.push(range(item.as_str().ok_or("invalid direct entry")?)?);
            }
        }
        if policy.domestic && policy.names_auto {
            for server in crate::policy::DOMESTIC_DNS {
                let ip = u32::from(server);
                skip.push((ip, ip));
            }
            peers.extend(crate::policy::DOMESTIC_DNS.iter().map(|s| s.to_string()));
        }
        if skip
            .iter()
            .any(|&(a, b)| a <= 0xc613ffff && b >= 0xc6120000)
        {
            return Err("direct route or endpoint overlaps virtual network");
        }
        for node in &state.nodes {
            let addr = node
                .server
                .parse::<SocketAddrV4>()
                .map_err(|_| "managed TUN requires IPv4 endpoints")?;
            if tun.contains(*addr.ip()) {
                return Err("node overlaps TUN subnet");
            }
            peers.push(addr.ip().to_string());
            let ip = u32::from(*addr.ip());
            skip.push((ip, ip));
        }
        // A configured DNS resolver is only queried through the tunnel or the
        // virtual DNS; never exclude it from the TUN routes.
        let _ = policy.dns();
        let mut prefixes = Vec::new();
        split(0, 0, &skip, &mut prefixes);
        let prefixes = prefixes.join(",");
        if prefixes.len() > 30000 {
            return Err("too many managed route prefixes");
        }
        Ok(Self {
            name: name.into(),
            prefixes,
            peers: peers.join(","),
            tun_ip: tun.ip,
            tun_prefix: tun.prefix,
            gateway: tun.gateway,
            tun_subnet: tun.subnet(),
            ipv6: match policy.ipv6 {
                Some(crate::policy::Way::Block) => "block",
                Some(crate::policy::Way::Proxy) => "proxy",
                _ => "direct",
            },
        })
    }
    pub async fn released() -> Result<()> {
        Self {
            name: String::new(),
            prefixes: String::new(),
            peers: String::new(),
            tun_ip: Ipv4Addr::UNSPECIFIED,
            tun_prefix: 0,
            gateway: Ipv4Addr::UNSPECIFIED,
            tun_subnet: String::new(),
            ipv6: "",
        }
        .apply("released")
        .await
    }

    fn command(&self, stage: &str) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("managed.ps1"),
        ])
        .env("TSULAB_DEVICE", &self.name)
        .env("TSULAB_STAGE", stage)
        .env("TSULAB_PREFIXES", &self.prefixes)
        .env("TSULAB_PEERS", &self.peers)
        .env("TSULAB_TUN_IP", self.tun_ip.to_string())
        .env("TSULAB_TUN_PREFIX", self.tun_prefix.to_string())
        .env("TSULAB_GATEWAY", self.gateway.to_string())
        .env("TSULAB_TUN_SUBNET", &self.tun_subnet)
        .env("TSULAB_IPV6", self.ipv6)
        .kill_on_drop(true)
        .stderr(std::process::Stdio::null());
        cmd
    }

    pub async fn apply(&self, stage: &str) -> Result<()> {
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            self.command(stage).status(),
        )
        .await
        .map_err(|_| "Windows network preflight timed out")?
        .map_err(|_| "PowerShell unavailable")?;
        status_result(status)
    }

    pub async fn start(&self) -> Result<Network> {
        use std::process::Stdio;
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut script = self
            .command("ready")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "PowerShell unavailable")?;
        let mut stdout = BufReader::new(
            script
                .stdout
                .take()
                .ok_or("missing network readiness pipe")?,
        );
        let mut line = String::new();
        if stdout
            .read_line(&mut line)
            .await
            .map_err(|_| "network readiness pipe failed")?
            == 0
        {
            status_result(
                script
                    .wait()
                    .await
                    .map_err(|_| "network readiness wait failed")?,
            )?;
            return Err("network setup exited before readiness");
        }
        let Some(egress) = crate::direct::Egress::parse_ready(line.trim()) else {
            return Err("invalid network readiness response");
        };
        Network::attach(script, egress)
    }
}

pub struct Network {
    child: tokio::process::Child,
    permit: Option<tokio::process::ChildStdin>,
    pub egress: crate::direct::Egress,
}
impl Network {
    fn attach(mut child: tokio::process::Child, egress: crate::direct::Egress) -> Result<Self> {
        // Child::wait closes stdin on its first poll. Keep the lifetime pipe separate.
        let permit = child.stdin.take().ok_or("missing network lifetime pipe")?;
        Ok(Self {
            child,
            permit: Some(permit),
            egress,
        })
    }
    pub async fn exited(&mut self) -> Result<()> {
        status_result(
            self.child
                .wait()
                .await
                .map_err(|_| "network helper wait failed")?,
        )
    }
    pub async fn stop(&mut self) -> Result<()> {
        drop(self.permit.take());
        tokio::time::timeout(std::time::Duration::from_secs(8), self.exited())
            .await
            .map_err(|_| "network cleanup timed out")?
    }
}

#[cfg(windows)]
#[tokio::test]
async fn managed_network_monitor_keeps_pipe_open() {
    use std::process::Stdio;
    let child = tokio::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[void][Console]::In.ReadLine()",
        ])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let egress = crate::direct::Egress {
        if_index: 7,
        local_ip: Ipv4Addr::new(192, 168, 1, 20),
        gateway: Ipv4Addr::new(192, 168, 1, 1),
    };
    let mut network = Network::attach(child, egress).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), network.exited())
            .await
            .is_err()
    );
    network.stop().await.unwrap();
}

fn status_result(status: std::process::ExitStatus) -> Result<()> {
    match status.code() {
        Some(0) => Ok(()),
        Some(10) => Err("administrator rights required"),
        Some(11) => Err("no IPv4 gateway"),
        Some(12) => Err("TUN name or GUID already in use"),
        Some(13) => Err("TUN subnet conflict"),
        Some(14) => Err("Wintun interface not ready"),
        Some(15) => Err("TUN routes missing"),
        Some(16) => Err("node route loops into TUN"),
        Some(17) => Err("virtual DNS not ready"),
        Some(18) => Err("managed Wintun interface still present"),
        _ => Err("Windows network configuration or verification failed"),
    }
}

#[tokio::test]
async fn managed_pin_and_udp_capability() {
    let mut nodes = crate::nodes::parse(&[
        "trojan://fixture@localhost:443#A".into(),
        "tsubasa://fixture@localhost:443#B".into(),
    ])
    .unwrap();
    for node in &mut nodes {
        std::sync::Arc::get_mut(node).unwrap().pin().await.unwrap();
        assert_eq!(node.server, "127.0.0.1:443");
    }
    assert!(nodes[0].udp_capable());
    assert!(nodes[1].udp_capable());
    assert!(nodes[1].udp().is_none());
}

#[test]
fn managed_routes_exclude_only_owned_exceptions() {
    let mut routes = Vec::new();
    split(
        0,
        0,
        &[range("192.0.2.9").unwrap(), range("10.2.0.0/16").unwrap()],
        &mut routes,
    );
    let ranges: Vec<_> = routes.iter().map(|s| range(s).unwrap()).collect();
    for ip in ["192.0.2.9", "10.2.1.1"] {
        let (i, _) = range(ip).unwrap();
        assert!(!ranges.iter().any(|&(a, b)| a <= i && i <= b));
    }
    assert_eq!(
        ranges
            .iter()
            .map(|&(a, b)| u64::from(b - a) + 1)
            .sum::<u64>(),
        (1u64 << 32) - 65537
    );
}
