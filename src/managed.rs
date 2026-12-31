use crate::{Result, State};
use std::net::{Ipv4Addr, SocketAddrV4};

// Split only the prefixes containing an exception. All routes belong to the
// transient Wintun interface, so a process kill needs no physical NIC rollback.
fn split(base: u32, bits: u32, skip: &[(u32, u32)], out: &mut Vec<String>) {
    let mut sorted = skip.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
    for (a, b) in sorted {
        if let Some(last) = merged.last_mut()
            && a <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(b);
            continue;
        }
        merged.push((a, b));
    }
    split_sorted(base, bits, &merged, out);
}

fn split_sorted(base: u32, bits: u32, skip: &[(u32, u32)], out: &mut Vec<String>) {
    let last = base | u32::MAX.checked_shr(bits).unwrap_or(0);
    // Exceptions are sorted and merged, so only nearby entries can overlap
    // this prefix; this keeps large node lists from scanning every exception
    // at every level of the prefix tree.
    let start = skip.partition_point(|&(a, _)| a < base).saturating_sub(1);
    let mut covered = false;
    let mut any = false;
    for &(a, b) in &skip[start..] {
        if a > last {
            break;
        }
        if b < base {
            continue;
        }
        any = true;
        if a <= base && last <= b {
            covered = true;
            break;
        }
    }
    if covered {
        return;
    }
    if bits > 0 && !any {
        out.push(format!("{}/{bits}", Ipv4Addr::from(base)));
        return;
    }
    split_sorted(base, bits + 1, skip, out);
    split_sorted(base | (1 << (31 - bits)), bits + 1, skip, out);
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

#[cfg(not(windows))]
fn install_routes(_: &Plan, _: u32) -> Result<()> {
    Err("Wintun requires Windows")
}

#[cfg(windows)]
fn install_routes(plan: &Plan, index: u32) -> Result<()> {
    // Windows SDK netioapi.h: MIB_IPFORWARD_ROW2 with IPv4 SOCKADDR_INET values.
    #[repr(C)]
    #[derive(Default)]
    struct Address {
        family: u16,
        port: u16,
        ip: u32,
        padding: [u32; 5],
    }
    #[repr(C)]
    #[derive(Default)]
    struct Row {
        luid: u64,
        index: u32,
        destination: Address,
        prefix_length: u8,
        next_hop: Address,
        site_length: u8,
        valid: u32,
        preferred: u32,
        metric: u32,
        protocol: u32,
        flags: [u8; 4],
        age: u32,
        origin: u32,
    }
    const _: () = assert!(std::mem::size_of::<Row>() == 104);
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn InitializeIpForwardEntry(row: *mut Row);
        fn CreateIpForwardEntry2(row: *const Row) -> u32;
        fn GetIpForwardEntry2(row: *mut Row) -> u32;
        fn GetBestInterface(dest: u32, index: *mut u32) -> u32;
    }
    let install = |prefix: &String| -> Result<()> {
        let (base, bits) = prefix.split_once('/').ok_or("invalid TUN prefix")?;
        let ip = base.parse::<Ipv4Addr>().map_err(|_| "invalid TUN prefix")?;
        let mut row = Row::default();
        // All pointers are to stack-owned SDK rows, valid for the duration of each call.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.index = index;
        row.destination.family = 2; // AF_INET
        row.destination.ip = u32::from_ne_bytes(ip.octets());
        row.prefix_length = bits.parse().map_err(|_| "invalid TUN prefix")?;
        row.next_hop.family = 2;
        row.next_hop.ip = u32::from_ne_bytes(plan.gateway.octets());
        row.metric = 1;
        row.protocol = 3; // MIB_IPPROTO_NETMGMT
        if unsafe { CreateIpForwardEntry2(&row) } != 0
            || unsafe { GetIpForwardEntry2(&mut row) } != 0
            || row.index != index
        {
            return Err("TUN routes missing");
        }
        Ok(())
    };
    // The disjoint prefixes can be installed independently within TSUI's startup deadline.
    std::thread::scope(|scope| -> Result<()> {
        let batch = plan.prefixes.len().div_ceil(4).max(256);
        let workers: Vec<_> = plan
            .prefixes
            .chunks(batch)
            .map(|chunk| scope.spawn(move || chunk.iter().try_for_each(install)))
            .collect();
        for worker in workers {
            worker.join().map_err(|_| "TUN route worker failed")??;
        }
        Ok(())
    })?;
    for peer in &plan.peers {
        let mut egress = 0;
        if unsafe { GetBestInterface(u32::from_ne_bytes(peer.octets()), &mut egress) } != 0
            || egress == 0
            || egress == index
        {
            return Err("node route loops into TUN");
        }
    }
    Ok(())
}

fn normalized_name(name: &str) -> Result<&str> {
    let name = if name.is_empty() { "TsuLab" } else { name };
    if name.encode_utf16().count() > 128 || name.chars().any(char::is_control) {
        return Err("invalid TUN name");
    }
    Ok(name)
}

fn command_for(
    name: &str,
    tun_ip: Ipv4Addr,
    tun_prefix: u8,
    gateway: Ipv4Addr,
    tun_subnet: &str,
    ipv6: &str,
    stage: &str,
) -> tokio::process::Command {
    let mut cmd =
        tokio::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        include_str!("managed.ps1"),
    ])
    .env("TSULAB_DEVICE", name)
    .env("TSULAB_STAGE", stage)
    .env("TSULAB_TUN_IP", tun_ip.to_string())
    .env("TSULAB_TUN_PREFIX", tun_prefix.to_string())
    .env("TSULAB_GATEWAY", gateway.to_string())
    .env("TSULAB_TUN_SUBNET", tun_subnet)
    .env("TSULAB_IPV6", ipv6)
    .kill_on_drop(true)
    .stderr(std::process::Stdio::null());
    cmd
}

async fn apply_command(mut command: tokio::process::Command) -> Result<()> {
    let status = tokio::time::timeout(std::time::Duration::from_secs(8), command.status())
        .await
        .map_err(|_| "Windows network preflight timed out")?
        .map_err(|_| "PowerShell unavailable")?;
    status_result(status)
}

pub struct Plan {
    pub name: String,
    prefixes: Vec<String>,
    peers: Vec<Ipv4Addr>,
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
        Self::build(name, state, doc, policy, false)
    }

    pub fn preflight(
        name: &str,
        state: &State,
        doc: &toml_edit::DocumentMut,
        policy: &crate::policy::Policy,
    ) -> Result<Self> {
        Self::build(name, state, doc, policy, true)
    }

    /// Runs the create-stage environment checks without waiting for node DNS
    /// pinning or route prefix construction, so startup can overlap them.
    pub async fn check_environment(name: &str, doc: &toml_edit::DocumentMut) -> Result<()> {
        let name = normalized_name(name)?;
        let tun = match doc.get("tun-addr").and_then(toml_edit::Item::as_str) {
            Some(value) if !value.trim().is_empty() => crate::policy::TunAddr::parse(value)?,
            _ => crate::policy::TunAddr::default_managed(),
        };
        let subnet = tun.subnet();
        apply_command(command_for(
            name,
            tun.ip,
            tun.prefix,
            tun.gateway,
            &subnet,
            "direct",
            "create",
        ))
        .await
    }

    fn build(
        name: &str,
        state: &State,
        doc: &toml_edit::DocumentMut,
        policy: &crate::policy::Policy,
        preflight: bool,
    ) -> Result<Self> {
        verify_wintun()?;
        let name = normalized_name(name)?;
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
            peers.extend(crate::policy::DOMESTIC_DNS);
        }
        if skip
            .iter()
            .any(|&(a, b)| a <= 0xc613ffff && b >= 0xc6120000)
        {
            return Err("direct route or endpoint overlaps virtual network");
        }
        for node in &state.nodes {
            let addr = match node.server.parse::<SocketAddrV4>() {
                Ok(addr) => addr,
                Err(_) if preflight => continue,
                Err(_) => return Err("managed TUN requires IPv4 endpoints"),
            };
            if tun.contains(*addr.ip()) {
                return Err("node overlaps TUN subnet");
            }
            peers.push(*addr.ip());
            let ip = u32::from(*addr.ip());
            skip.push((ip, ip));
        }
        // A configured DNS resolver is only queried through the tunnel or the
        // virtual DNS; never exclude it from the TUN routes.
        let _ = policy.dns();
        let mut prefixes = Vec::new();
        split(0, 0, &skip, &mut prefixes);
        if prefixes.is_empty() {
            return Err("TUN routes missing");
        }
        peers.sort_unstable();
        peers.dedup();
        Ok(Self {
            name: name.into(),
            prefixes,
            peers,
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
            prefixes: Vec::new(),
            peers: Vec::new(),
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
        command_for(
            &self.name,
            self.tun_ip,
            self.tun_prefix,
            self.gateway,
            &self.tun_subnet,
            self.ipv6,
            stage,
        )
    }

    pub async fn apply(&self, stage: &str) -> Result<()> {
        apply_command(self.command(stage)).await
    }

    pub async fn start(&self) -> Result<Network> {
        use std::process::Stdio;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
        let index = line
            .trim()
            .strip_prefix("routes ")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|i| *i != 0)
            .ok_or("invalid TUN interface index")?;
        install_routes(self, index)?;
        script
            .stdin
            .as_mut()
            .ok_or("missing network lifetime pipe")?
            .write_all(b"installed\n")
            .await
            .map_err(|_| "network readiness pipe failed")?;
        line.clear();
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

#[test]
fn split_merges_unsorted_and_overlapping_exceptions() {
    let skip = [
        range("10.2.1.0/24").unwrap(),
        range("192.0.2.9").unwrap(),
        range("10.2.0.0/16").unwrap(),
    ];
    let mut routes = Vec::new();
    split(0, 0, &skip, &mut routes);
    let ranges: Vec<_> = routes.iter().map(|s| range(s).unwrap()).collect();
    for ip in ["10.2.1.7", "192.0.2.9"] {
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

#[test]
fn large_route_plan_preserves_exact_exclusions() {
    let skip: Vec<_> = (0..=255)
        .map(|i| {
            let ip = u32::from(Ipv4Addr::new(10, i, 0, 1));
            (ip, ip)
        })
        .collect();
    let mut routes = Vec::new();
    split(0, 0, &skip, &mut routes);
    assert!(routes.join(",").len() > 30000);
    let mut covered = 0u64;
    for prefix in routes {
        let (a, b) = range(&prefix).unwrap();
        assert!(!skip.iter().any(|&(ip, _)| a <= ip && ip <= b));
        covered += u64::from(b - a) + 1;
    }
    assert_eq!(covered, (1u64 << 32) - 256);
}
