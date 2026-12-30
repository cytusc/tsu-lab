//! Managed TUN policy: Yamabiko-compatible DNS/route/rule semantics for the
//! Rust client. Rules are evaluated on the SOCKS5 target (the TUN front end
//! hands us the domain from its virtual DNS), and direct/blocked/domain
//! traffic is decided before any outbound is opened.
use crate::nodes::Node;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use toml_edit::{DocumentMut, Item};

pub const DOMESTIC_DNS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(114, 114, 114, 114),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunAddr {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub network: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

impl TunAddr {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let (ip, bits) = text.trim().split_once('/').ok_or("invalid tun-addr")?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| "invalid tun-addr address")?;
        let prefix: u8 = bits.parse().map_err(|_| "invalid tun-addr prefix")?;
        if !(1..=30).contains(&prefix) {
            return Err("invalid tun-addr prefix");
        }
        let mask = u32::MAX << (32 - prefix as u32);
        let base = u32::from(ip) & mask;
        let gateway = base | 1;
        if gateway == u32::from(ip) {
            return Err("tun-addr conflicts with TUN gateway");
        }
        Ok(Self {
            ip,
            prefix,
            network: Ipv4Addr::from(base),
            gateway: Ipv4Addr::from(gateway),
        })
    }
    pub fn default_managed() -> Self {
        Self::parse("10.0.0.33/24").expect("default tun-addr")
    }
    pub fn subnet(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }
    pub fn range(&self) -> (u32, u32) {
        let mask = u32::MAX << (32 - self.prefix as u32);
        (u32::from(self.network), u32::from(self.network) | !mask)
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let (a, b) = self.range();
        let ip = u32::from(ip);
        a <= ip && ip <= b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    Direct,
    Proxy,
    Block,
    Lane(String),
}

#[derive(Default)]
struct Rules {
    exact: HashMap<String, Way>,
    suffix: HashMap<String, Way>,
    listed: HashMap<String, Way>,
    keywords: Vec<(String, Way)>,
    nets: Vec<(u32, u32, Way)>,
}

fn clean_name(s: &str) -> String {
    let s = s.trim().to_ascii_lowercase();
    let s = s.strip_prefix('*').unwrap_or(&s);
    let s = s.strip_prefix('+').unwrap_or(s);
    s.trim_matches('.').to_owned()
}

pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

fn cidr_range(s: &str) -> Option<(u32, u32)> {
    let (ip, bits) = s.trim().split_once('/').unwrap_or((s.trim(), "32"));
    let ip: Ipv4Addr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits as u32)
    };
    let base = u32::from(ip) & mask;
    Some((base, base | !mask))
}

enum ListEntry {
    Name(String),
    Keyword(String),
    Net((u32, u32)),
}

fn list_entry(line: &str) -> Option<ListEntry> {
    let lower = line.to_ascii_lowercase();
    if let Some(v) = lower.strip_prefix("domain-suffix,") {
        return Some(ListEntry::Name(clean_name(v)));
    }
    if let Some(v) = lower.strip_prefix("domain-keyword,") {
        let v = v.trim();
        return (!v.is_empty() && !v.contains([' ', '\t']))
            .then(|| ListEntry::Keyword(v.to_owned()));
    }
    if let Some(v) = lower
        .strip_prefix("domain,")
        .or_else(|| lower.strip_prefix("full,"))
    {
        return Some(ListEntry::Name(clean_name(v)));
    }
    if let Some(v) = lower.strip_prefix("ip-cidr,") {
        let v = v.split(',').next().unwrap_or_default();
        return cidr_range(v).map(ListEntry::Net);
    }
    if lower.starts_with("ip-cidr6,")
        || lower.starts_with("process-")
        || lower.starts_with("url-")
        || lower.starts_with("user-agent,")
        || lower.starts_with("domain-regex,")
        || lower.starts_with("src-")
        || lower.starts_with("dest-")
        || lower.starts_with("rule-set,")
        || lower.starts_with("ip-asn,")
        || lower.starts_with("protocol,")
        || lower.starts_with("network,")
    {
        return None;
    }
    if let Some(range) = cidr_range(&lower)
        && (lower.contains('/') || lower.parse::<Ipv4Addr>().is_ok())
    {
        return Some(ListEntry::Net(range));
    }
    let name = clean_name(line);
    valid_name(&name).then_some(ListEntry::Name(name))
}

fn list_path(value: &str, dir: &Path) -> Result<PathBuf, &'static str> {
    if value.starts_with("https://") {
        let sum = Sha256::digest(value.as_bytes());
        let base = value
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .split(['?', '#'])
            .next()
            .unwrap_or_default();
        let base: String = base
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(40)
            .collect();
        let mut name = base;
        name.push('-');
        for byte in &sum[..4] {
            name.push_str(&format!("{byte:02x}"));
        }
        return Ok(dir.join("fetched").join(name));
    }
    if value.contains("://") {
        return Err("rule list must be https or a local file");
    }
    let path = Path::new(value);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        dir.join(path)
    })
}

impl Rules {
    fn add(
        &mut self,
        line: &str,
        dir: &Path,
        lanes: &HashMap<String, String>,
    ) -> Result<(), &'static str> {
        let mut parts = line.splitn(3, ',');
        let kind = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        let value = parts.next().unwrap_or_default().trim();
        let way_text = parts
            .next()
            .ok_or("rule must be kind,value,verdict")?
            .trim();
        let way = match way_text.to_ascii_lowercase().as_str() {
            "direct" => Way::Direct,
            "proxy" => Way::Proxy,
            "block" | "reject" => Way::Block,
            other => {
                let lane = other.to_owned();
                if !lanes.contains_key(&lane) {
                    return Err("rule refers to an unknown lane");
                }
                Way::Lane(lane)
            }
        };
        match kind.as_str() {
            "domain" | "full" => {
                let name = clean_name(value);
                if !valid_name(&name) {
                    return Err("invalid rule domain");
                }
                self.exact.insert(name, way);
            }
            "suffix" | "domain-suffix" => {
                let name = clean_name(value);
                if !valid_name(&name) {
                    return Err("invalid rule suffix");
                }
                self.suffix.insert(name, way);
            }
            "keyword" | "domain-keyword" => {
                let word = value.to_ascii_lowercase();
                if word.is_empty() || word.contains([' ', '\t']) {
                    return Err("invalid rule keyword");
                }
                self.keywords.push((word, way));
            }
            "list" => {
                let path = list_path(value, dir)?;
                let Ok(data) = std::fs::read_to_string(&path) else {
                    // An unfetched https list has no names yet, like Yamabiko's missing copy.
                    if value.starts_with("https://") {
                        return Ok(());
                    }
                    return Err("rule list is missing");
                };
                for raw in data.lines() {
                    let line = raw.trim().trim_start_matches('\u{feff}').trim();
                    if line.is_empty()
                        || line.starts_with('#')
                        || line.starts_with("//")
                        || line.starts_with(';')
                        || line.eq_ignore_ascii_case("payload:")
                    {
                        continue;
                    }
                    match list_entry(line) {
                        Some(ListEntry::Name(name)) => {
                            // A rule written out wins over a list entry for the same suffix.
                            if !self.suffix.contains_key(&name) {
                                self.listed.insert(name, way.clone());
                            }
                        }
                        Some(ListEntry::Keyword(word)) => self.keywords.push((word, way.clone())),
                        Some(ListEntry::Net(range)) => {
                            self.nets.push((range.0, range.1, way.clone()))
                        }
                        None => continue,
                    }
                }
            }
            _ => return Err("unknown rule kind"),
        }
        Ok(())
    }

    fn match_name(&self, name: &str) -> Option<&Way> {
        let name = name.trim().trim_matches('.').to_ascii_lowercase();
        if let Some(way) = self.exact.get(&name) {
            return Some(way);
        }
        let mut rest = name.as_str();
        loop {
            if let Some(way) = self.suffix.get(rest).or_else(|| self.listed.get(rest)) {
                return Some(way);
            }
            match rest.find('.') {
                Some(i) => rest = &rest[i + 1..],
                None => break,
            }
        }
        if let Some((_, way)) = self.keywords.iter().find(|(word, _)| name.contains(word)) {
            return Some(way);
        }
        None
    }

    fn match_ip(&self, ip: Ipv4Addr) -> Option<Way> {
        let ip = u32::from(ip);
        self.nets
            .iter()
            .find(|(a, b, _)| *a <= ip && ip <= *b)
            .map(|(_, _, way)| way.clone())
    }
}

fn country_ranges() -> &'static [(u32, u32)] {
    static RANGES: std::sync::OnceLock<Vec<(u32, u32)>> = std::sync::OnceLock::new();
    RANGES.get_or_init(|| {
        let data = include_bytes!("cn.nets");
        let mut ranges: Vec<(u32, u32)> = data
            .chunks_exact(5)
            .map(|c| {
                let base = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
                let bits = c[4];
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits as u32)
                };
                let base = base & mask;
                (base, base | !mask)
            })
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            if let Some(last) = merged.last_mut()
                && a <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(b);
                continue;
            }
            merged.push((a, b));
        }
        merged
    })
}

fn is_cn(ip: Ipv4Addr) -> bool {
    let ranges = country_ranges();
    let ip = u32::from(ip);
    let idx = ranges.partition_point(|&(start, _)| start <= ip);
    idx > 0 && ip <= ranges[idx - 1].1
}

const A: u16 = 1;
const AAAA: u16 = 28;

fn dns_query(name: &str, id: u16, qtype: u16) -> Option<Vec<u8>> {
    let name = name.trim().trim_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00]);
    q.extend(1u16.to_be_bytes());
    q.extend([0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend(1u16.to_be_bytes());
    Some(q)
}

fn skip_name(p: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *p.get(at)? as usize;
        if len == 0 {
            return Some(at + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        if len & 0xc0 != 0 {
            return None;
        }
        at = at.checked_add(1 + len)?;
    }
}

fn parse_addresses(resp: &[u8], query: &[u8], qtype: u16) -> DnsAnswer {
    if resp.len() < query.len()
        || resp[..2] != query[..2]
        || resp[2] & 0xfa != 0x80
        || resp[3] & 0x0f != 0
        || resp[4..6] != [0, 1]
        || !resp[12..query.len()].eq_ignore_ascii_case(&query[12..])
    {
        return None;
    }
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut at = query.len();
    let mut out = Vec::new();
    for _ in 0..an {
        at = skip_name(resp, at)?;
        let head = resp.get(at..at + 10)?;
        let typ = u16::from_be_bytes([head[0], head[1]]);
        let class = u16::from_be_bytes([head[2], head[3]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        at += 10;
        let data = resp.get(at..at + len)?;
        if typ == qtype && class == 1 {
            match (typ, len) {
                (A, 4) => out.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
                (AAAA, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
                _ => return None,
            }
        }
        at += len;
    }
    Some(out)
}

type DnsAnswer = Option<Vec<IpAddr>>;
type DnsEntry = Arc<tokio::sync::OnceCell<(Instant, DnsAnswer)>>;

#[derive(Default)]
struct DnsCache {
    entries: Mutex<HashMap<(Option<[u8; 32]>, String), DnsEntry>>,
}

impl DnsCache {
    async fn lookup(
        &self,
        exit: Option<[u8; 32]>,
        host: &str,
        query: impl Future<Output = DnsAnswer>,
    ) -> DnsAnswer {
        let key = (exit, host.to_ascii_lowercase());
        let cell = {
            let mut entries = self.entries.lock().unwrap();
            if entries.len() >= 4096 && !entries.contains_key(&key) {
                entries.retain(|_, cell| cell.get().is_none() && Arc::strong_count(cell) > 1);
            }
            let cell = entries.entry(key).or_default();
            if let Some((at, answer)) = cell.get() {
                let ttl = Duration::from_secs(if answer.is_some() { 300 } else { 15 });
                if at.elapsed() >= ttl {
                    *cell = Default::default();
                }
            }
            cell.clone()
        };
        // Only the initializer dials. Cancellation lets another waiter take over.
        let (_, answer) = cell
            .get_or_init(|| async {
                let answer = query.await;
                (Instant::now(), answer)
            })
            .await;
        answer.clone()
    }
}

pub struct Policy {
    pub tun_addr: Option<TunAddr>,
    dns: Vec<Ipv4Addr>,
    pub ipv6: Option<Way>,
    pub domestic: bool,
    pub names_enabled: bool,
    pub names_auto: bool,
    direct: Vec<(u32, u32)>,
    rules: Rules,
    lanes: HashMap<String, String>,
    cache: DnsCache,
    direct_v6: DnsCache,
}

impl Policy {
    pub fn load(doc: &DocumentMut, _nodes: &[Arc<Node>], dir: &Path) -> Result<Self, &'static str> {
        let tun_addr = match doc.get("tun-addr").and_then(Item::as_str) {
            Some(s) if !s.trim().is_empty() => Some(TunAddr::parse(s)?),
            _ => None,
        };
        let mut dns = Vec::new();
        if let Some(item) = doc.get("dns")
            && !item.is_none()
        {
            let array = item.as_array().ok_or("dns must be an array")?;
            for value in array {
                let server: Ipv4Addr = value
                    .as_str()
                    .ok_or("dns entries must be IPv4")?
                    .parse()
                    .map_err(|_| "dns entries must be IPv4")?;
                if !dns.contains(&server) {
                    dns.push(server);
                }
            }
            if dns.len() > 8 {
                return Err("too many dns resolvers");
            }
        }
        let mut lanes = HashMap::new();
        if let Some(item) = doc.get("lanes") {
            let table = item.as_table_like().ok_or("lanes must be a table")?;
            for (name, value) in table.iter() {
                let lane = name.trim().to_ascii_lowercase();
                if lane.is_empty()
                    || lane.len() > 32
                    || !lane.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_'
                    })
                    || matches!(
                        lane.as_str(),
                        "direct" | "proxy" | "block" | "reject" | "smart"
                    )
                {
                    return Err("invalid lane name");
                }
                let exit = value.as_str().ok_or("lane exit must be a node name")?;
                if exit.trim().is_empty() {
                    return Err("lane exit must be a node name");
                }
                lanes.insert(lane, exit.to_owned());
            }
        }
        let mut direct = Vec::new();
        let mut rules = Rules::default();
        let mut domestic = true;
        let mut ipv6 = None;
        if let Some(route) = doc.get("route") {
            let route = route.as_table_like().ok_or("route must be a table")?;
            if let Some(item) = route.get("china-direct") {
                let value = item
                    .as_bool()
                    .ok_or("route.china-direct must be a boolean")?;
                if route.get("domestic").is_some() {
                    return Err("route.china-direct and route.domestic cannot both be set");
                }
                domestic = value;
            }
            if let Some(item) = route.get("direct") {
                let array = item.as_array().ok_or("route.direct must be an array")?;
                for value in array {
                    let text = value.as_str().ok_or("invalid route.direct entry")?;
                    direct.push(cidr_range(text).ok_or("invalid route.direct prefix")?);
                }
            }
            if let Some(item) = route.get("rules") {
                let array = item.as_array().ok_or("route.rules must be an array")?;
                for value in array {
                    let text = value.as_str().ok_or("invalid route.rules entry")?;
                    rules.add(text, dir, &lanes)?;
                }
            }
            if let Some(item) = route.get("domestic") {
                let value = item.as_str().ok_or("route.domestic must be a string")?;
                match value.trim().to_ascii_lowercase().as_str() {
                    "" | "cn" => domestic = true,
                    "none" => domestic = false,
                    _ => return Err("only route.domestic=cn or none is supported"),
                }
            }
            if let Some(item) = route.get("ipv6") {
                let mode = item
                    .as_str()
                    .ok_or("route.ipv6 must be a string")?
                    .trim()
                    .to_ascii_lowercase();
                ipv6 = Some(match mode.as_str() {
                    "" | "direct" => Way::Direct,
                    "block" => Way::Block,
                    "proxy" => Way::Proxy,
                    _ => return Err("unsupported route.ipv6 mode"),
                });
            }
        }
        let (names_enabled, names_auto) = match doc.get("names") {
            Some(item) => {
                let table = item.as_table_like().ok_or("names must be a table")?;
                let enabled = table.get("enabled").and_then(Item::as_bool).unwrap_or(true);
                let auto = table.get("auto").and_then(Item::as_bool).unwrap_or(true);
                (enabled, enabled && auto)
            }
            None => (true, true),
        };
        Ok(Self {
            tun_addr,
            dns,
            ipv6,
            domestic,
            names_enabled,
            names_auto,
            direct,
            rules,
            lanes,
            cache: DnsCache::default(),
            direct_v6: DnsCache::default(),
        })
    }

    pub fn recent_names(&self) -> Vec<serde_json::Value> {
        if !self.names_enabled {
            return Vec::new();
        }
        let mut recent = Vec::new();
        for cache in [&self.cache, &self.direct_v6] {
            let entries = cache.entries.lock().unwrap();
            recent.extend(entries.iter().filter_map(|((exit, host), cell)| {
                let (at, answer) = cell.get()?;
                let ips = answer.as_ref()?;
                let kind = if ips.first().is_some_and(IpAddr::is_ipv6) { "AAAA" } else { "A" };
                let by = if exit.is_some() { "隧道 DNS" } else { "本地 DNS" };
                Some((*at, serde_json::json!({"type":kind,"name":host,"verdict":"dns","by":by,"addrs":ips})))
            }));
        }
        recent.sort_unstable_by_key(|(at, _)| std::cmp::Reverse(*at));
        recent
            .into_iter()
            .take(100)
            .map(|(_, value)| value)
            .collect()
    }

    pub fn dns(&self) -> &[Ipv4Addr] {
        &self.dns
    }
    pub fn lanes(&self) -> &HashMap<String, String> {
        &self.lanes
    }
    pub fn direct_ranges(&self) -> &[(u32, u32)] {
        &self.direct
    }
    pub fn in_direct(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        self.direct.iter().any(|&(a, b)| a <= ip && ip <= b)
    }

    pub async fn decide(&self, host: &str) -> Way {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V6(_) => self.ipv6.clone().unwrap_or(Way::Proxy),
                IpAddr::V4(ip) => {
                    if let Some(way) = self.rules.match_ip(ip) {
                        return way;
                    }
                    if self.in_direct(ip) || (self.domestic && is_cn(ip)) {
                        Way::Direct
                    } else {
                        Way::Proxy
                    }
                }
            };
        }
        if let Some(way) = self.rules.match_name(host) {
            return way.clone();
        }
        if self.domestic
            && self.names_auto
            && let Some(ips) = self.resolve_domestic(host).await
            && ips
                .iter()
                .any(|ip| matches!(ip, IpAddr::V4(v4) if is_cn(*v4)))
        {
            return Way::Direct;
        }
        Way::Proxy
    }

    pub async fn resolve_domestic(&self, host: &str) -> DnsAnswer {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Some(vec![ip.into()]);
        }
        self.cache
            .lookup(None, host, async {
                let allow_v6 = matches!(self.ipv6, None | Some(Way::Direct));
                resolve_addresses(&DOMESTIC_DNS, allow_v6, |server, family| {
                    query_udp(server, host, family)
                })
                .await
            })
            .await
    }

    pub async fn resolve_direct_v6(&self, host: &str) -> DnsAnswer {
        self.direct_v6
            .lookup(None, host, async {
                for server in DOMESTIC_DNS {
                    if let Some(ips) = query_udp(server, host, AAAA).await {
                        return Some(ips);
                    }
                }
                None
            })
            .await
    }

    pub async fn resolve_tunnel(&self, node: &Arc<Node>, host: &str) -> DnsAnswer {
        if !self.names_enabled || host.parse::<IpAddr>().is_ok() {
            return None;
        }
        self.cache
            .lookup(Some(node.connection_id), host, async {
                let servers = if self.dns.is_empty() {
                    &[Ipv4Addr::new(8, 8, 8, 8)][..]
                } else {
                    &self.dns
                };
                let allow_v6 = matches!(self.ipv6, None | Some(Way::Proxy));
                resolve_addresses(servers, allow_v6, |server, family| async move {
                    query_tcp(node, server, host, family).await.ok()
                })
                .await
            })
            .await
    }
}

async fn resolve_addresses<F: Future<Output = DnsAnswer> + Send>(
    servers: &[Ipv4Addr],
    allow_v6: bool,
    query: impl Fn(Ipv4Addr, u16) -> F,
) -> DnsAnswer {
    for &server in servers {
        if let Some(ips) = query(server, A).await {
            if !ips.is_empty() || !allow_v6 {
                return Some(ips);
            }
            if let Some(v6) = query(server, AAAA).await {
                return Some(v6);
            }
        }
    }
    None
}

async fn query_udp(server: Ipv4Addr, host: &str, qtype: u16) -> DnsAnswer {
    use tokio::net::UdpSocket;
    let id = rand_core::RngCore::next_u32(&mut rand_core::OsRng) as u16;
    let query = dns_query(host, id, qtype)?;
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect((server, 53)).await.ok()?;
    socket.send(&query).await.ok()?;
    let mut buf = [0u8; 1232];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
    loop {
        let left = deadline.checked_duration_since(tokio::time::Instant::now())?;
        let n = tokio::time::timeout(left, socket.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        if let Some(ips) = parse_addresses(&buf[..n], &query, qtype) {
            return Some(ips);
        }
    }
}

pub async fn probe_dns(node: &Node) -> Result<(), &'static str> {
    let ips = query_tcp(node, Ipv4Addr::new(8, 8, 8, 8), "example.com", A).await?;
    if ips.is_empty() {
        return Err("empty DNS answer");
    }
    Ok(())
}

async fn query_tcp(
    node: &Node,
    server: Ipv4Addr,
    host: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let id = rand_core::RngCore::next_u32(&mut rand_core::OsRng) as u16;
    let query = dns_query(host, id, qtype).ok_or("invalid DNS name")?;
    let mut wire = Vec::with_capacity(query.len() + 2);
    wire.extend((query.len() as u16).to_be_bytes());
    wire.extend(&query);
    let work = async {
        let mut stream = node.dial(&server.to_string(), 53).await?;
        stream
            .write_all(&wire)
            .await
            .map_err(|_| "DNS write failed")?;
        let len = stream.read_u16().await.map_err(|_| "DNS read failed")? as usize;
        if !(12..=4096).contains(&len) {
            return Err("invalid DNS length");
        }
        let mut resp = vec![0u8; len];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|_| "DNS read failed")?;
        parse_addresses(&resp, &query, qtype).ok_or("invalid DNS answer")
    };
    tokio::time::timeout(Duration::from_millis(2800), work)
        .await
        .map_err(|_| "DNS timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn names_reports_actual_cached_answers() {
        let doc = "".parse().unwrap();
        let policy = Policy::load(&doc, &[], Path::new(".")).unwrap();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        policy
            .cache
            .lookup(Some([1; 32]), "fixture.test", async { Some(vec![ip]) })
            .await;
        let names = policy.recent_names();
        assert_eq!(names[0]["type"], "AAAA");
        assert_eq!(names[0]["name"], "fixture.test");
        assert_eq!(names[0]["addrs"][0], "2001:db8::1");
    }

    #[tokio::test]
    async fn ipv6_only_fallback_obeys_route_and_skips_dual_stack() {
        let servers = [Ipv4Addr::LOCALHOST];
        let v6 = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
        let query = |_, qtype| async move { Some(if qtype == A { vec![] } else { vec![v6] }) };
        assert_eq!(
            resolve_addresses(&servers, true, query).await,
            Some(vec![v6])
        );
        assert_eq!(
            resolve_addresses(&servers, false, query).await,
            Some(vec![])
        );
        let dual = |_, qtype| async move {
            assert_eq!(qtype, A);
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        };
        assert!(resolve_addresses(&servers, true, dual).await.is_some());
    }

    #[test]
    fn aaaa_answer_must_match_question() {
        let query = dns_query("demo.test", 42, AAAA).unwrap();
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[7] = 1;
        resp.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        let ip = std::net::Ipv6Addr::LOCALHOST;
        resp.extend(ip.octets());
        assert_eq!(parse_addresses(&resp, &query, AAAA), Some(vec![ip.into()]));
        resp[13] = b'x';
        assert!(parse_addresses(&resp, &query, AAAA).is_none());
        resp[13] = b'd';
        resp.pop();
        assert!(parse_addresses(&resp, &query, AAAA).is_none());
    }

    #[tokio::test]
    async fn dns_queries_share_work_only_on_the_same_exit() {
        let cache = DnsCache::default();
        let calls = std::cell::Cell::new(0);
        let query = || async {
            calls.set(calls.get() + 1);
            tokio::task::yield_now().await;
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        };
        let (first, second) = tokio::join!(
            cache.lookup(Some([1; 32]), "Example.org", query()),
            cache.lookup(Some([1; 32]), "example.org", query()),
        );
        assert_eq!(first, second);
        assert_eq!(calls.get(), 1);
        cache.lookup(None, "example.org", query()).await;
        cache.lookup(Some([2; 32]), "example.org", query()).await;
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn dns_cancelled_initializer_can_retry_and_cache_failure() {
        let cache = DnsCache::default();
        let pending = cache.lookup(None, "demo.test", std::future::pending());
        tokio::select! {
            biased;
            _ = pending => panic!("unexpected answer"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(cache.lookup(None, "demo.test", async { None }).await, None);
        let hit = cache
            .lookup(None, "demo.test", async { panic!("duplicate query") })
            .await;
        assert_eq!(hit, None);
    }

    #[tokio::test]
    async fn names_disabled_preserves_proxy_domain_without_dns_dial() {
        let doc = "[names]\nenabled = false".parse().unwrap();
        let policy = Policy::load(&doc, &[], Path::new(".")).unwrap();
        let nodes = crate::nodes::parse(&["socks5://127.0.0.1:1080".to_owned()]).unwrap();
        let host = crate::resolve_tunnel(&policy, &nodes[0], "example.org").await;
        assert_eq!(host, "example.org");
        assert!(policy.cache.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn tun_addr_derives_gateway_and_subnet() {
        let addr = TunAddr::parse("10.9.0.56/24").unwrap();
        assert_eq!(addr.gateway, Ipv4Addr::new(10, 9, 0, 1));
        assert_eq!(addr.subnet(), "10.9.0.0/24");
        assert!(addr.contains(Ipv4Addr::new(10, 9, 0, 1)));
        assert!(!addr.contains(Ipv4Addr::new(10, 9, 1, 1)));
        assert!(TunAddr::parse("10.0.0.1/24").is_err());
    }

    #[test]
    fn rules_follow_yamabiko_precedence() {
        let mut lanes = HashMap::new();
        lanes.insert("ai".to_owned(), "JP".to_owned());
        let mut rules = Rules::default();
        rules
            .add("suffix,example.com,direct", Path::new("."), &lanes)
            .unwrap();
        rules
            .add("keyword,ads,block", Path::new("."), &lanes)
            .unwrap();
        rules
            .add("domain,full.example.com,ai", Path::new("."), &lanes)
            .unwrap();
        assert_eq!(rules.match_name("example.com"), Some(&Way::Direct));
        assert_eq!(rules.match_name("a.example.com"), Some(&Way::Direct));
        assert_eq!(
            rules.match_name("full.example.com"),
            Some(&Way::Lane("ai".into()))
        );
        assert_eq!(rules.match_name("x.myads.net"), Some(&Way::Block));
        assert_eq!(rules.match_name("other.net"), None);
    }

    #[test]
    fn list_cache_names_match_yamabiko() {
        let url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.list";
        let path = list_path(url, Path::new("base")).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name, "category-ai-cn.list-f3df99f6");
        let parsed = parse_addresses(
            &[
                0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 1, 0, 1,
                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4,
            ],
            &dns_query("abc", 0x1234, A).unwrap(),
            A,
        )
        .unwrap();
        assert_eq!(parsed, vec![IpAddr::from([1, 2, 3, 4])]);
    }

    #[test]
    fn country_table_contains_domestic_and_foreign() {
        assert!(is_cn(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(!is_cn(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_cn(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
