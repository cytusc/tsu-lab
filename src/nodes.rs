use base64::{Engine as _, engine::general_purpose as b64};
use meow_common::{ProxyConn, adapter::Proxy, metadata::Metadata};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use url::Url;

pub trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}
pub type Stream = Box<dyn Pipe>;
/// A dialed outbound. Native meow-proxy connections stay concrete long
/// enough for the relay to use lock-free halves and the zero-copy
/// `WriteBytes` path before they are erased to a generic byte stream.
pub enum Outbound {
    Native(Box<dyn ProxyConn>),
    Stream(Stream),
    /// A concrete direct TCP socket: the relay splits it with `into_split()`
    /// (lock-free `OwnedReadHalf`/`OwnedWriteHalf`) instead of erasing it to
    /// `Box<dyn Pipe>` and taking the generic split's shared lock on each poll.
    Tcp(tokio::net::TcpStream),
}
pub enum Engine {
    Native(Arc<dyn Proxy>),
    Tsu(crate::tsu::Client),
}
pub struct Node {
    pub name: String,
    pub source_name: String,
    pub managed_index: Option<usize>,
    pub connection_id: [u8; 32],
    pub server: String,
    pub kind: String,
    engine: Engine,
    endpoint_spec: Option<Value>,
}
type Result<T> = std::result::Result<T, &'static str>;

// Match the node limit used by TSUI when importing subscriptions.
const MAX_NODES: usize = 4096;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_RESOLVE_CONCURRENCY: usize = 128;

async fn lookup_ipv4(host: String) -> Result<std::net::IpAddr> {
    tokio::net::lookup_host((host.as_str(), 0))
        .await
        .map_err(|_| "node DNS failed")?
        .find(|address| address.is_ipv4())
        .map(|address| address.ip())
        .ok_or("node has no IPv4 address")
}

/// Resolves domain endpoints concurrently and pins them before managed TUN
/// starts. Optional nodes that fail DNS are dropped; required nodes fail the
/// startup with a concrete error. Node order is preserved for TSUI indices.
pub async fn pin_nodes(
    nodes: Vec<Arc<Node>>,
    required: impl Fn(&Node) -> bool,
) -> Result<Vec<Arc<Node>>> {
    pin_nodes_with(nodes, required, lookup_ipv4).await
}

pub(crate) async fn pin_nodes_with<F, R, Fut>(
    nodes: Vec<Arc<Node>>,
    required: F,
    resolve: R,
) -> Result<Vec<Arc<Node>>>
where
    F: Fn(&Node) -> bool,
    R: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<std::net::IpAddr>> + Send + 'static,
{
    let mut hosts: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for node in &nodes {
        if let Some(host) = node
            .endpoint_spec
            .as_ref()
            .and_then(|value| value["server"].as_str())
            && seen.insert(host)
        {
            hosts.push(host.to_owned());
        }
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(DNS_RESOLVE_CONCURRENCY));
    let resolve = Arc::new(resolve);
    let mut tasks = tokio::task::JoinSet::new();
    for host in hosts {
        let semaphore = semaphore.clone();
        let resolve = resolve.clone();
        tasks.spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return (host, Err("node DNS failed"));
            };
            let result = tokio::time::timeout(DNS_RESOLVE_TIMEOUT, resolve(host.clone()))
                .await
                .unwrap_or(Err("node DNS timeout"));
            (host, result)
        });
    }
    let mut resolved: HashMap<String, Result<std::net::IpAddr>> = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        let (host, result) = joined.map_err(|_| "node DNS task failed")?;
        resolved.insert(host, result);
    }
    let mut available = Vec::with_capacity(nodes.len());
    for mut node in nodes {
        let host = node
            .endpoint_spec
            .as_ref()
            .and_then(|value| value["server"].as_str())
            .map(str::to_owned);
        let result = match host {
            None => Arc::get_mut(&mut node).ok_or("shared node")?.pin().await,
            Some(host) => match resolved.get(&host) {
                Some(Ok(ip)) => Arc::get_mut(&mut node).ok_or("shared node")?.pin_to(*ip),
                Some(Err(error)) => Err(*error),
                None => Err("node DNS failed"),
            },
        };
        match result {
            Ok(()) => available.push(node),
            Err("node DNS failed" | "node has no IPv4 address" | "node DNS timeout")
                if !required(&node) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(available)
}

pub fn io_failure(error: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::*;
    match error.kind() {
        TimedOut => "dial timeout",
        ConnectionRefused => "connection refused",
        HostUnreachable | NetworkUnreachable => "network unreachable",
        ConnectionReset | BrokenPipe | ConnectionAborted | UnexpectedEof => "connection closed",
        AddrNotAvailable => "address unavailable",
        PermissionDenied => "permission denied",
        _ => "dial failed",
    }
}

// meow 0.33.3 flattens transport errors into strings. Never return the payload.
pub fn dial_failure(error: meow_common::MeowError) -> &'static str {
    use meow_common::MeowError::*;
    match error {
        Io(e) => io_failure(&e),
        Dns(_) => "DNS failed",
        ProxyAuthFailed | NoAcceptableMethod => "proxy authentication failed",
        Socks5ConnectFailed(_) | HttpConnectFailed(_) => "proxy target rejected",
        NotSupported(_) | UdpNotSupported => "unsupported transport",
        Config(_) => "invalid outbound configuration",
        RelayHopFailed { source, .. } => dial_failure(*source),
        Proxy(detail) => {
            let message = detail
                .strip_prefix("hysteria2 tcp connect: ")
                .or_else(|| detail.strip_prefix("hysteria2 udp associate: "))
                .or_else(|| detail.strip_prefix("anytls dial: "))
                .or_else(|| detail.strip_prefix("anytls udp dial: "))
                .unwrap_or(&detail);
            let stage = message.split(':').next().unwrap_or_default();
            match stage {
                "tls handshake" | "tls" | "TLS" | "TLS error" => {
                    let text = message.to_ascii_lowercase();
                    if text.contains("certificate verify failed")
                        || text.contains("certificate_verify_failed")
                    {
                        "TLS certificate verification failed"
                    } else {
                        "TLS handshake failed"
                    }
                }
                "closed" => "proxy session closed",
                "protocol" => "proxy protocol failed",
                "quic" => "QUIC failed",
                "http3" => "HTTP/3 failed",
                "resolve" => "DNS failed",
                "auth" => "proxy authentication failed",
                "websocket handshake" => "WebSocket handshake failed",
                "timeout" => "dial timeout",
                _ => "proxy dial failed",
            }
        }
        _ => "dial failed",
    }
}

fn decoded(s: &str) -> Result<String> {
    let s: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let s = s.trim_end_matches('=');
    let b = b64::STANDARD_NO_PAD
        .decode(s)
        .or_else(|_| b64::URL_SAFE_NO_PAD.decode(s))
        .map_err(|_| "invalid base64")?;
    String::from_utf8(b).map_err(|_| "not UTF-8")
}
fn unquote(s: &str) -> Result<String> {
    percent_decode_str(s)
        .decode_utf8()
        .map(|v| v.into_owned())
        .map_err(|_| "invalid encoding")
}
pub fn links(body: &str) -> Result<Vec<String>> {
    let s = body.trim_start_matches('\u{feff}').trim();
    let raw = if s.contains("://") {
        s.to_owned()
    } else {
        decoded(s)?
    };
    let v: Vec<_> = raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if v.is_empty() || v.len() > MAX_NODES || v.iter().any(|s| s.len() > 16384) {
        return Err("invalid collection size");
    }
    Ok(v)
}
fn query_bool(value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err("invalid boolean parameter"),
    }
}

fn spec(link: &str, allow_insecure_node_tls: bool) -> Result<Value> {
    let (scheme, rest) = link.split_once("://").ok_or("missing scheme")?;
    if scheme == "vmess" {
        let v: Value = serde_json::from_str(&decoded(rest.split('#').next().unwrap_or_default())?)
            .map_err(|_| "invalid VMess")?;
        let f = |k: &str| v[k].as_str().unwrap_or("");
        let network = f("net");
        let tls_mode = f("tls");
        if !matches!(network, "ws" | "tcp")
            || !matches!(tls_mode, "" | "none" | "tls")
            || !matches!(f("type"), "" | "none")
        {
            return Err("requires VMess AEAD TCP or WS");
        }
        let aid = match &v["aid"] {
            Value::Null => 0,
            Value::String(s) if s.is_empty() => 0,
            Value::String(s) => s.parse::<u64>().map_err(|_| "invalid VMess")?,
            Value::Number(n) => n.as_u64().ok_or("invalid VMess")?,
            _ => return Err("invalid VMess"),
        };
        let insecure = match v.get("allowInsecure").or_else(|| v.get("skip-cert-verify")) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(Value::String(value)) => query_bool(value)?,
            Some(_) => return Err("invalid VMess"),
        };
        let port = v["port"]
            .as_u64()
            .or_else(|| f("port").parse().ok())
            .filter(|p| (1..=65535).contains(p))
            .ok_or("bad port")?;
        let tls = tls_mode == "tls";
        let mut cfg = json!({"type":"vmess","name":f("ps"),"server":f("add"),"port":port,"uuid":f("id"),"alterId":aid,"cipher":if f("scy").is_empty(){"auto"}else{f("scy")},"network":network,"tls":tls,"servername":f("sni")});
        if network == "ws" {
            let mut ws = serde_json::Map::new();
            ws.insert("path".into(), json!(f("path")));
            if !f("host").is_empty() {
                ws.insert("headers".into(), json!({"Host":f("host")}));
            }
            normalize_mihomo_ws(&mut ws)?;
            cfg["ws-opts"] = Value::Object(ws);
        }
        if !f("alpn").is_empty() {
            cfg["alpn"] = json!(f("alpn").split(',').collect::<Vec<_>>())
        }
        if tls && insecure && allow_insecure_node_tls {
            cfg["skip-cert-verify"] = json!(true);
        }
        return Ok(cfg);
    }
    let u = Url::parse(link).map_err(|_| "invalid URI")?;
    let host = u
        .host_str()
        .ok_or("missing server")?
        .trim_matches(['[', ']']);
    let port = u.port().filter(|p| *p != 0).ok_or("missing port")?;
    let mut q = HashMap::new();
    for (key, value) in u.query_pairs() {
        let key = key.into_owned();
        let value = value.into_owned();
        if let Some(prev) = q.get(&key) {
            if prev != &value {
                return Err("conflicting parameter");
            }
        } else {
            q.insert(key, value);
        }
    }
    if scheme != "ss"
        && u.password().is_some()
        && !matches!(
            scheme,
            "tsubasa" | "hy2" | "hysteria2" | "trojan" | "anytls" | "socks" | "socks5"
        )
    {
        return Err("unexpected password");
    }
    let id = unquote(u.username())?;
    if id.is_empty() && !matches!(scheme, "socks" | "socks5") {
        return Err("missing identity");
    }
    let id = if scheme != "ss"
        && let Some(suffix) = u.password()
    {
        format!("{id}:{}", unquote(suffix)?)
    } else {
        id
    };
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let insecure = query_bool(get("allowInsecure"))?
        || query_bool(get("insecure"))?
        || query_bool(get("allow_insecure"))?;
    let mut v = json!({"name":unquote(u.fragment().unwrap_or(""))?,"type":scheme,"server":host,"port":port});
    match scheme {
        "vless" => {
            let network = get("type");
            let security = get("security");
            if !matches!(get("packetEncoding"), "" | "xudp")
                || !matches!(get("encryption"), "" | "none")
                || !matches!(security, "tls" | "reality")
            {
                return Err("unsupported VLESS options");
            }
            let flow = get("flow");
            if !matches!(flow, "" | "xtls-rprx-vision") || (!flow.is_empty() && network != "tcp") {
                return Err("unsupported VLESS options");
            }
            v["uuid"] = json!(id);
            v["tls"] = json!(true);
            if !get("sni").is_empty() {
                v["servername"] = json!(get("sni"));
            }
            v["network"] = json!(network);
            match network {
                "tcp" => {
                    if !get("alpn").is_empty() {
                        v["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
                    }
                }
                "grpc" if matches!(get("mode"), "" | "gun") && matches!(get("alpn"), "" | "h2") => {
                    v["grpc-opts"] = json!({"grpc-service-name":get("serviceName")});
                    v["alpn"] = json!(["h2"]);
                }
                "ws" => {
                    let mut ws = serde_json::Map::new();
                    ws.insert("path".into(), json!(get("path")));
                    if !get("host").is_empty() {
                        ws.insert("headers".into(), json!({"Host":get("host")}));
                    }
                    normalize_mihomo_ws(&mut ws)?;
                    v["ws-opts"] = Value::Object(ws);
                    if !get("alpn").is_empty() {
                        v["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
                    }
                }
                _ => return Err("requires VLESS TCP, gRPC gun or WS"),
            }
            match security {
                "tls" => {
                    if insecure && allow_insecure_node_tls {
                        v["skip-cert-verify"] = json!(true);
                    }
                }
                "reality" => {
                    if get("pbk").is_empty() || get("fp").is_empty() {
                        return Err("unsupported VLESS options");
                    }
                    let mut reality = serde_json::Map::new();
                    reality.insert("public-key".into(), json!(get("pbk")));
                    if !get("sid").is_empty() {
                        reality.insert("short-id".into(), json!(get("sid")));
                    }
                    v["reality-opts"] = Value::Object(reality);
                }
                _ => return Err("unsupported VLESS options"),
            }
            if !flow.is_empty() {
                v["flow"] = json!(flow);
            }
            if !get("fp").is_empty() {
                v["client-fingerprint"] = json!(get("fp"));
            }
        }
        "trojan" => {
            let network = get("type");
            if !matches!(network, "" | "tcp" | "ws" | "grpc")
                || !matches!(get("security"), "" | "tls")
                || !matches!(get("mode"), "" | "gun")
                || (network != "grpc"
                    && ["mode", "serviceName", "authority"]
                        .iter()
                        .any(|k| q.contains_key(*k)))
                || q.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "type"
                            | "fp"
                            | "serviceName"
                            | "mode"
                            | "authority"
                            | "security"
                            | "sni"
                            | "alpn"
                            | "allowInsecure"
                            | "insecure"
                            | "host"
                            | "path"
                    )
                })
            {
                return Err("unsupported Trojan transport or options");
            }
            if !get("fp").is_empty() {
                v["client-fingerprint"] = json!(get("fp"));
            }
            if network == "grpc" {
                v["network"] = json!("grpc");
                v["grpc-opts"] = json!({
                    "grpc-service-name": get("serviceName"),
                    "grpc-authority": get("authority"),
                });
            }
            v["password"] = json!(id);
            if !get("alpn").is_empty() {
                v["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
            }
            if !get("sni").is_empty() {
                v["sni"] = json!(get("sni"));
            }
            if network == "ws" {
                v["network"] = json!("ws");
                let mut ws = serde_json::Map::new();
                ws.insert("path".into(), json!(get("path")));
                if !get("host").is_empty() {
                    ws.insert("headers".into(), json!({"Host":get("host")}));
                }
                normalize_mihomo_ws(&mut ws)?;
                v["ws-opts"] = Value::Object(ws);
            }
            if insecure && allow_insecure_node_tls {
                v["skip-cert-verify"] = json!(true);
            }
        }
        "anytls" => {
            if !matches!(get("type"), "" | "tcp")
                || !matches!(get("security"), "" | "tls")
                || !matches!(get("packetEncoding"), "" | "xudp")
                || !matches!(get("packet_encoding"), "" | "xudp")
                || q.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "type"
                            | "security"
                            | "sni"
                            | "alpn"
                            | "allowInsecure"
                            | "insecure"
                            | "packetEncoding"
                            | "packet_encoding"
                            | "udp"
                    )
                })
            {
                return Err("requires TLS over TCP with supported options");
            }
            v["password"] = json!(id);
            if !get("sni").is_empty() {
                v["sni"] = json!(get("sni"));
            }
            if !get("alpn").is_empty() {
                v["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
            }
            if !get("udp").is_empty() {
                v["udp"] = json!(query_bool(get("udp"))?);
            }
            if insecure && allow_insecure_node_tls {
                v["skip-cert-verify"] = json!(true);
            }
        }
        "socks" | "socks5" => {
            if !q.is_empty() {
                return Err("unsupported SOCKS options");
            }
            let (username, password) = if let Some(password) = u.password() {
                (unquote(u.username())?, unquote(password)?)
            } else if id.is_empty() {
                (String::new(), String::new())
            } else {
                let decoded = decoded(&id)?;
                let (username, password) =
                    decoded.split_once(':').ok_or("invalid SOCKS credentials")?;
                (username.to_owned(), password.to_owned())
            };
            if username.is_empty() != password.is_empty() {
                return Err("invalid SOCKS credentials");
            }
            if !username.is_empty() {
                v["username"] = json!(username);
                v["password"] = json!(password);
            }
            v["type"] = json!("socks5");
        }
        "ss" => {
            if !get("plugin").is_empty() {
                return Err("SS plugins unsupported");
            }
            let (method, pass) = if let Some(p) = u.password() {
                (id, unquote(p)?)
            } else {
                let user = decoded(&id)?;
                let (a, b) = user.split_once(':').ok_or("invalid SIP002")?;
                (a.to_owned(), b.to_owned())
            };
            v["cipher"] = json!(method);
            v["password"] = json!(pass);
        }
        "hy2" | "hysteria2" => {
            let obfs = get("obfs");
            if !matches!(obfs, "" | "salamander" | "gecko") {
                return Err("HY2 obfs unsupported");
            }
            if !obfs.is_empty() {
                if get("obfs-password").is_empty() {
                    return Err("HY2 obfs requires password");
                }
                v["obfs"] = json!(obfs);
                v["obfs-password"] = json!(get("obfs-password"));
            } else if !get("obfs-password").is_empty() {
                return Err("HY2 obfs password requires obfs");
            }
            v["type"] = json!("hysteria2");
            v["password"] = json!(id);
            v["sni"] = json!(get("sni"));
            if !get("mport").is_empty() {
                v["ports"] = json!(get("mport"));
            }
            if !get("pinSHA256").is_empty() {
                v["fingerprint"] = json!(get("pinSHA256"));
            }
            if insecure && allow_insecure_node_tls {
                v["skip-cert-verify"] = json!(true);
            }
        }
        "tsubasa" => {
            // look/sni/hop are accepted for config compatibility. The baseline
            // server answers plain v2 clients in the same look they present,
            // so the wire keeps the plain handshake while UDP targets use
            // CapDatagram and the "udp:host:port" stream form.
            if !matches!(get("transport"), "" | "udp")
                || !matches!(get("look"), "" | "none" | "quic")
                || !get("obfs").is_empty()
                || q.keys().any(|key| {
                    !matches!(
                        key.as_ref(),
                        "transport" | "look" | "sni" | "hop" | "obfs" | "ip"
                    )
                })
            {
                return Err("unsupported Tsubasa options");
            }
            if get("look") == "quic" && get("sni").is_empty() {
                return Err("QUIC look requires sni");
            }
            if !get("hop").is_empty() {
                let (a, b) = get("hop").split_once('-').ok_or("invalid hop range")?;
                let (a, b): (u16, u16) = (
                    a.parse().map_err(|_| "invalid hop range")?,
                    b.parse().map_err(|_| "invalid hop range")?,
                );
                if a == 0 || a > b {
                    return Err("invalid hop range");
                }
            }
            v["password"] = json!(id);
        }
        _ => return Err("unsupported protocol"),
    }
    Ok(v)
}
// Managed entries may also be individual Mihomo proxies wrapped in JSON.
// Parse those directly: the generic subscription path routes JSON through the
// YAML parser, which spawns a parser thread per entry.
fn managed_node(entry: &str) -> Result<Arc<Node>> {
    let mut nodes = if entry.starts_with('{') {
        let value: Value = serde_json::from_str(entry).map_err(|_| "invalid proxy JSON")?;
        let Value::Object(mut root) = value else {
            return Err("invalid proxy JSON");
        };
        let Some(Value::Array(proxies)) = root.remove("proxies") else {
            return Err("proxy JSON has no proxies");
        };
        parse_specs(
            proxies.into_iter().map(|proxy| {
                let Value::Object(mut proxy) = proxy else {
                    return Err("invalid proxy JSON");
                };
                match proxy.get("type").and_then(Value::as_str) {
                    Some(
                        "ss" | "vless" | "vmess" | "hysteria2" | "trojan" | "anytls" | "socks5",
                    ) => {}
                    _ => return Err("unsupported subscription proxy type"),
                }
                proxy.remove("skip-cert-verify");
                if let Some(ws) = proxy.get_mut("ws-opts").and_then(Value::as_object_mut) {
                    normalize_mihomo_ws(ws)?;
                }
                Ok(Value::Object(proxy))
            }),
            true,
        )?
    } else {
        parse(&[entry.to_owned()])?
    };
    if nodes.len() != 1 {
        return Err("expected one proxy");
    }
    Ok(nodes.remove(0))
}

pub fn managed(entries: &[String], names: &[String]) -> Result<Vec<Arc<Node>>> {
    if entries.is_empty() || entries.len() > MAX_NODES || entries.len() != names.len() {
        return Err("invalid managed collection");
    }
    let mut seen = HashSet::with_capacity(names.len());
    let mut nodes = Vec::with_capacity(names.len());
    for (entry, name) in entries.iter().zip(names) {
        if name.is_empty()
            || name == "direct"
            || name.len() > 256
            || name.chars().any(char::is_control)
            || !seen.insert(name.as_str())
        {
            return Err("invalid managed name");
        }
        let mut node = managed_node(entry)?;
        Arc::get_mut(&mut node)
            .ok_or("shared node")?
            .name
            .clone_from(name);
        nodes.push(node);
    }
    Ok(nodes)
}

// Private stdin/stdout pipe. Never print the input or parser errors to diagnostics.
pub fn inspect() -> Result<()> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin()
        .take(16 * 1024 * 1024)
        .read_to_string(&mut input)
        .map_err(|_| "read failed")?;
    if std::env::args().nth(1).as_deref() == Some("--split-mihomo") {
        let proxies = meow_config::parse_raw_yaml(&input)
            .map_err(|_| "invalid subscription YAML")?
            .proxies
            .ok_or("missing proxies")?;
        if proxies.len() > MAX_NODES {
            return Err("too many entries");
        }
        let entries: Vec<_> = proxies
            .into_iter()
            .map(|proxy| json!({"proxies":[proxy]}).to_string())
            .filter(|entry| managed_node(entry).is_ok())
            .collect();
        println!("{}", json!(entries));
        return Ok(());
    }
    let entries: Vec<String> = serde_json::from_str(&input).map_err(|_| "invalid request")?;
    if entries.len() > MAX_NODES {
        return Err("too many entries");
    }
    let result: Vec<_> = entries
        .iter()
        .map(|entry| match managed_node(entry) {
            Ok(node) => json!({"name":node.source_name,"server":node.server,"kind":node.kind,"udp":node.udp_capable()}),
            Err(_) => Value::Null,
        })
        .collect();
    println!("{}", Value::Array(result));
    Ok(())
}

pub fn parse(uris: &[String]) -> Result<Vec<Arc<Node>>> {
    parse_specs(uris.iter().map(|line| spec(line, true)), false)
}

pub fn parse_subscription(body: &str, allow_insecure_node_tls: bool) -> Result<Vec<Arc<Node>>> {
    let body = body.trim_start_matches('\u{feff}').trim();
    if let Ok(uris) = links(body)
        && !uris.iter().any(|line| line.starts_with("proxies:"))
        && uris.iter().any(|line| {
            line.split_once("://").is_some_and(|(scheme, _)| {
                !scheme.is_empty() && scheme.bytes().all(|c| c.is_ascii_alphanumeric())
            })
        })
    {
        return parse_specs(
            uris.iter().map(|line| spec(line, allow_insecure_node_tls)),
            true,
        );
    }

    let proxies = meow_config::parse_raw_yaml(body)
        .map_err(|_| "invalid subscription YAML")?
        .proxies
        .ok_or("subscription YAML has no proxies")?;
    parse_specs(
        proxies.into_iter().map(|mut proxy| {
            match proxy.get("type").and_then(Value::as_str) {
                Some("ss" | "vless" | "vmess" | "hysteria2" | "trojan" | "anytls" | "socks5") => {}
                _ => return Err("unsupported subscription proxy type"),
            }
            if !allow_insecure_node_tls {
                proxy.remove("skip-cert-verify");
            }
            if let Some(ws) = proxy.get_mut("ws-opts").and_then(Value::as_object_mut) {
                normalize_mihomo_ws(ws)?;
            }
            Ok(Value::Object(proxy.into_iter().collect()))
        }),
        true,
    )
}

fn normalize_mihomo_ws(ws: &mut serde_json::Map<String, Value>) -> Result<()> {
    let Some(path) = ws.get("path").and_then(Value::as_str) else {
        return Ok(());
    };
    if path.chars().any(char::is_control) {
        return Err("invalid WebSocket path");
    }
    let target = path.split_once('#').map_or(path, |(target, _)| target);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let decoded: Vec<u8> = percent_decode_str(path).collect();
    // Mihomo decodes the URL path, adds a leading slash, and escapes the result.
    const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'/')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b',')
        .remove(b':')
        .remove(b';')
        .remove(b'=')
        .remove(b'@');
    let prefix = if decoded.starts_with(b"/") { "" } else { "/" };
    let mut target = format!(
        "{prefix}{}",
        percent_encoding::percent_encode(&decoded, PATH_ESCAPE)
    );
    let early_data = url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "ed")
        .and_then(|(_, value)| value.parse::<i64>().ok());
    let query = if early_data.is_some() {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                url::form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key != "ed"),
            )
            .finish()
    } else {
        query.to_owned()
    };
    if !query.is_empty() {
        target.push('?');
        target.push_str(&query);
    }
    if let Some(early_data) = early_data {
        ws.insert("max-early-data".into(), json!(early_data.max(0)));
        ws.insert(
            "early-data-header-name".into(),
            json!("Sec-WebSocket-Protocol"),
        );
    }
    ws.insert("path".into(), json!(target));
    Ok(())
}

fn parse_specs(
    specs: impl ExactSizeIterator<Item = Result<Value>>,
    skip_invalid: bool,
) -> Result<Vec<Arc<Node>>> {
    let count = specs.len();
    if count == 0 || count > MAX_NODES {
        return Err("invalid node count");
    }
    let mut nodes = Vec::with_capacity(count);
    let mut names = HashSet::with_capacity(count + 1);
    // The default direct exit is reserved even when a source uses that label.
    names.insert("direct".to_owned());
    let mut last_err = None;
    for (i, spec) in specs.enumerate() {
        match spec.and_then(|v| parse_one(v, i, &mut names)) {
            Ok(node) => nodes.push(Arc::new(node)),
            Err(err) if skip_invalid => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    if nodes.is_empty() {
        return Err(last_err.unwrap_or("invalid node count"));
    }
    Ok(nodes)
}

fn parse_one(mut v: Value, i: usize, names: &mut HashSet<String>) -> Result<Node> {
    let text = |key: &str| v.get(key).and_then(Value::as_str).unwrap_or("");
    let kind = text("type").to_owned();
    let raw_server = text("server");
    let bracketed = raw_server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'));
    let host_ref = bracketed.unwrap_or(raw_server);
    let ipv6 = host_ref.parse::<std::net::Ipv6Addr>().is_ok();
    let source_name = text("name").to_owned();
    let mut name = source_name.clone();
    if host_ref.is_empty()
        || name.chars().any(char::is_control)
        || host_ref.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '[' | ']' | '/' | '\\' | '@' | '?' | '#')
        })
        || (host_ref.contains(':') && !ipv6)
        || (raw_server.starts_with('[') && !ipv6)
    {
        return Err("invalid name or host");
    }
    let port = match v.get("port") {
        Some(Value::String(s)) if !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<u16>().ok()
        }
        Some(value) => value.as_u64().and_then(|n| u16::try_from(n).ok()),
        None => None,
    }
    .filter(|n| *n != 0)
    .ok_or("bad port")?;
    let host = host_ref.to_owned();
    if bracketed.is_some() {
        v["server"] = Value::String(host.clone());
    }
    if v.get("port").and_then(Value::as_u64) != Some(port as u64) {
        v["port"] = json!(port);
    }
    v.as_object_mut().ok_or("invalid node")?.remove("name");
    let connection_id = Sha256::digest(v.to_string()).into();
    if name.is_empty() {
        name = format!("{kind}-{}", i + 1)
    }
    if names.contains(&name) {
        name = format!("{name} [{kind}-{}]", i + 1)
    }
    if names.contains(&name) {
        return Err("duplicate name");
    }
    let server = if ipv6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let endpoint_spec = host.parse::<std::net::IpAddr>().is_err().then(|| v.clone());
    let engine = if kind == "tsubasa" {
        let password = v
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Engine::Tsu(crate::tsu::Client::new(server.clone(), password))
    } else {
        if v.get("udp").is_none() {
            v["udp"] = json!(true);
        }
        v["name"] = json!(name);
        if kind == "trojan" && crate::trojan::extended(&v) {
            Engine::Native(crate::trojan::build(&v, &name, &host, port)?)
        } else {
            let m = serde_json::from_value(v).map_err(|_| "invalid mapping")?;
            Engine::Native(
                meow_config::proxy_parser::parse_proxy(&m, false).map_err(|_| {
                    match kind.as_str() {
                        "ss" => "SS rejected",
                        "vless" => "VLESS rejected",
                        "vmess" => "VMess rejected",
                        "hysteria2" => "HY2 rejected",
                        "trojan" => "Trojan rejected",
                        "anytls" => "AnyTLS rejected",
                        "socks5" => "SOCKS rejected",
                        _ => "proxy rejected",
                    }
                })?,
            )
        }
    };
    names.insert(name.clone());
    Ok(Node {
        name,
        source_name,
        managed_index: None,
        connection_id,
        kind,
        server,
        engine,
        endpoint_spec,
    })
}
pub enum UdpTarget {
    Native(Arc<dyn Proxy>),
    Tsu(crate::tsu::DatagramStream),
}

impl Node {
    /// Native meow-proxy outbounds accept domain targets and resolve them on
    /// the proxy server; Tsubasa keeps the local tunnel-DNS resolution path.
    pub fn remote_dns(&self) -> bool {
        matches!(self.engine, Engine::Native(_))
    }
    pub async fn pin(&mut self) -> Result<()> {
        let Some(v) = self.endpoint_spec.take() else {
            return Ok(());
        };
        let addr = tokio::net::lookup_host(&self.server)
            .await
            .map_err(|_| "node DNS failed")?
            .find(|a| a.is_ipv4())
            .ok_or("node has no IPv4 address")?;
        self.apply_pin(v, addr.ip())
    }

    pub fn pin_to(&mut self, ip: std::net::IpAddr) -> Result<()> {
        let Some(v) = self.endpoint_spec.take() else {
            return Ok(());
        };
        self.apply_pin(v, ip)
    }

    fn apply_pin(&mut self, mut v: Value, ip: std::net::IpAddr) -> Result<()> {
        let host = v["server"].clone();
        v["server"] = json!(ip);
        let key = if matches!(self.kind.as_str(), "vless" | "vmess") {
            "servername"
        } else {
            "sni"
        };
        if v[key].as_str().unwrap_or_default().is_empty() {
            v[key] = host.clone();
        }
        if v["network"] == "ws" && v["ws-opts"]["headers"]["Host"].is_null() {
            v["ws-opts"]["headers"]["Host"] = host;
        }
        v["name"] = json!(self.name);
        let mut pinned = parse_specs(std::iter::once(Ok(v)), false)?;
        let node = Arc::try_unwrap(pinned.remove(0)).map_err(|_| "shared node")?;
        self.server = node.server;
        self.engine = node.engine;
        Ok(())
    }

    pub fn udp(&self) -> Option<&Arc<dyn Proxy>> {
        match &self.engine {
            Engine::Native(p) if p.support_udp() => Some(p),
            _ => None,
        }
    }
    pub fn udp_capable(&self) -> bool {
        match &self.engine {
            Engine::Native(p) => p.support_udp(),
            Engine::Tsu(_) => true,
        }
    }
    pub fn negotiated_udp(&self) -> Option<bool> {
        match &self.engine {
            Engine::Tsu(client) => client.negotiated_udp(),
            Engine::Native(_) => None,
        }
    }

    pub async fn dial_udp(&self, host: &str, port: u16) -> Result<UdpTarget> {
        tokio::time::timeout(Duration::from_secs(18), async {
            match &self.engine {
                Engine::Native(p) if p.support_udp() => Ok(UdpTarget::Native(p.clone())),
                Engine::Tsu(c) => c.dial_udp(host, port).await.map(UdpTarget::Tsu),
                _ => Err("node does not support UDP"),
            }
        })
        .await
        .map_err(|_| "dial timeout")?
    }
    pub async fn dial_conn(&self, host: &str, port: u16) -> Result<Outbound> {
        tokio::time::timeout(Duration::from_secs(18), async {
            match &self.engine {
                Engine::Native(p) => {
                    let mut m = Metadata {
                        dst_port: port,
                        ..Default::default()
                    };
                    if let Ok(ip) = host.parse() {
                        m.dst_ip = Some(ip)
                    } else {
                        m.host = host.into()
                    }
                    p.dial_tcp(&m)
                        .await
                        .map(Outbound::Native)
                        .map_err(dial_failure)
                }
                Engine::Tsu(c) => c.dial(host, port).await.map(Outbound::Stream),
            }
        })
        .await
        .map_err(|_| "dial timeout")?
    }
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream> {
        match self.dial_conn(host, port).await? {
            Outbound::Native(conn) => Ok(Box::new(conn) as Stream),
            Outbound::Stream(stream) => Ok(stream),
            Outbound::Tcp(tcp) => Ok(Box::new(tcp) as Stream),
        }
    }
    /// Derives per-node probe secrets outside the measured round trip.
    pub async fn warm_protocol(&self) {
        if let Engine::Tsu(client) = &self.engine {
            let _ = client.warm().await;
        }
    }
    /// Completes one real protocol handshake (a fresh Tsubasa session or a
    /// native proxy dial) so protocol probes measure the node round trip.
    pub async fn probe_protocol(&self) -> Result<()> {
        match &self.engine {
            Engine::Tsu(client) => client.probe().await,
            Engine::Native(proxy) => {
                let mut metadata = Metadata {
                    dst_port: 443,
                    ..Default::default()
                };
                metadata.host = "example.com".into();
                proxy
                    .dial_tcp(&metadata)
                    .await
                    .map(|_| ())
                    .map_err(dial_failure)
            }
        }
    }
}

#[cfg(test)]
mod uri_spec_tests {
    use super::*;

    #[test]
    fn outbound_errors_never_return_adapter_messages() {
        use meow_common::MeowError::*;
        for (detail, expected) in [
            ("hysteria2 tcp connect: quic: fixture", "QUIC failed"),
            (
                "hysteria2 udp associate: auth: fixture",
                "proxy authentication failed",
            ),
            ("anytls dial: TLS error: fixture", "TLS handshake failed"),
            (
                "tls handshake: CERTIFICATE VERIFY FAILED fixture",
                "TLS certificate verification failed",
            ),
            ("fixture", "proxy dial failed"),
        ] {
            assert_eq!(dial_failure(Proxy(detail.into())), expected);
        }
        assert_eq!(dial_failure(Dns("fixture".into())), "DNS failed");
        assert_eq!(dial_failure(ProxyAuthFailed), "proxy authentication failed");
        assert_eq!(
            dial_failure(Io(std::io::ErrorKind::ConnectionRefused.into())),
            "connection refused"
        );
    }

    #[tokio::test]
    async fn trojan_validates_alpn_for_each_transport() {
        let uri = "trojan://fixture@localhost:443?type=ws&path=%2Fws&alpn=http%2F1.1";
        assert!(parse(&[uri.to_owned()]).is_ok());
        assert!(parse(&[uri.replace("type=ws", "type=tcp")]).is_ok());
        assert!(parse(&[uri.replace("http%2F1.1", "h2")]).is_err());
        let yaml = "proxies:\n  - {type: trojan, name: demo, server: localhost, port: 443, password: fixture, network: ws, alpn: [http/1.1], ws-opts: {path: /ws}}";
        assert!(parse_subscription(yaml, false).is_ok());
        assert!(parse_subscription(&yaml.replace("http/1.1", "h2"), false).is_err());
    }

    #[tokio::test]
    async fn trojan_grpc_and_fingerprint_preserve_subscription_policy() {
        let link = "trojan://fixture@localhost:443?type=grpc&mode=gun&serviceName=echo&authority=example.org&alpn=h2&fp=chrome&allowInsecure=1";
        let spec = spec(link, false).unwrap();
        assert_eq!(spec["grpc-opts"]["grpc-service-name"], "echo");
        assert_eq!(spec["grpc-opts"]["grpc-authority"], "example.org");
        assert_eq!(spec["client-fingerprint"], "chrome");
        assert!(spec.get("skip-cert-verify").is_none());
        let mut nodes = parse_subscription(link, false).unwrap();
        Arc::get_mut(&mut nodes[0]).unwrap().pin().await.unwrap();
        assert_eq!(nodes[0].kind, "trojan");
        assert!(nodes[0].udp_capable());
        let yaml = "proxies: [{name: demo, type: trojan, server: localhost, port: 443, password: fixture, network: grpc, grpc-opts: {grpc-service-name: echo}, client-fingerprint: chrome, alpn: [h2]}]";
        assert!(parse_subscription(yaml, false).is_ok());
        for bad in [
            link.replace("mode=gun", "mode=multi"),
            link.replace("echo", "bad%2Fpath"),
            link.replace("example.org", "bad%40authority"),
            link.replace("chrome", "unknown"),
            link.replace("alpn=h2", "alpn=http/1.1"),
            link.replace("alpn=h2", "alpn=h2,h2"),
        ] {
            assert!(parse_subscription(&bad, false).is_err());
        }
    }

    #[test]
    fn allow_insecure_uri_is_gated() {
        let link = "vless://00112233-4455-4677-8899-aabbccddeeff@example.org:443?security=tls&type=ws&sni=example.org&allowInsecure=1#ws";
        assert!(spec(link, false).unwrap().get("skip-cert-verify").is_none());
        assert_eq!(spec(link, true).unwrap()["skip-cert-verify"], json!(true));

        let vmess = format!(
            "vmess://{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                json!({"ps":"vm","add":"example.org","port":443,"id":"00112233-4455-4677-8899-aabbccddeeff","net":"tcp","tls":"tls","allowInsecure":true})
                    .to_string()
            )
        );
        assert!(
            spec(&vmess, false)
                .unwrap()
                .get("skip-cert-verify")
                .is_none()
        );
        assert_eq!(spec(&vmess, true).unwrap()["skip-cert-verify"], json!(true));
    }

    #[test]
    fn mihomo_vless_reality_and_vision_fields_are_mapped() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let v = spec(
            &format!(
                "vless://00112233-4455-4677-8899-aabbccddeeff@example.org:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.org&pbk={key}&sid=01&fp=chrome#vision"
            ),
            false,
        )
        .unwrap();
        assert_eq!(v["network"], "tcp");
        assert_eq!(v["flow"], "xtls-rprx-vision");
        assert_eq!(v["client-fingerprint"], "chrome");
        assert_eq!(v["reality-opts"]["public-key"], key);
        assert_eq!(v["reality-opts"]["short-id"], "01");
        let v = spec(
            &format!(
                "vless://00112233-4455-4677-8899-aabbccddeeff@example.org:443?security=reality&type=ws&sni=example.org&pbk={key}&sid=02&fp=random&path=%2Fws&host=example.org#reality-ws"
            ),
            false,
        )
        .unwrap();
        assert_eq!(v["network"], "ws");
        assert_eq!(v["ws-opts"]["path"], "/ws");
        assert_eq!(v["ws-opts"]["headers"]["Host"], "example.org");
    }

    #[test]
    fn vision_node_reports_udp_capable_with_mux() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let nodes = crate::nodes::parse(&[format!(
            "vless://00112233-4455-4677-8899-aabbccddeeff@example.org:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.org&pbk={key}&sid=01&fp=chrome#vision"
        )])
        .unwrap();
        assert!(nodes[0].udp_capable());
    }

    #[test]
    fn hy2_and_socks_uri_fields_are_mapped() {
        let v = spec(
            "hy2://fixture@example.org:443?sni=example.org&obfs=salamander&obfs-password=obfs&mport=20000-30000&pinSHA256=0101010101010101010101010101010101010101010101010101010101010101#obfs",
            true,
        )
        .unwrap();
        assert_eq!(v["type"], "hysteria2");
        assert_eq!(v["obfs"], "salamander");
        assert_eq!(v["obfs-password"], "obfs");
        assert_eq!(v["ports"], "20000-30000");
        assert_eq!(v["fingerprint"].as_str().unwrap().len(), 64);

        let user = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "u:p");
        let v = spec(&format!("socks://{user}@example.org:1080#s"), true).unwrap();
        assert_eq!(v["type"], "socks5");
        assert_eq!(v["username"], "u");
        assert_eq!(v["password"], "p");
    }
}
