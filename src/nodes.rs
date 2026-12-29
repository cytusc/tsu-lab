use base64::{Engine as _, engine::general_purpose as b64};
use meow_common::{adapter::Proxy, metadata::Metadata};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use url::Url;

pub trait Pipe: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Pipe for T {}
pub type Stream = Box<dyn Pipe>;
pub enum Engine {
    Native(Arc<dyn Proxy>),
    Tsu(crate::tsu::Client),
}
pub struct Node {
    pub name: String,
    pub source_name: String,
    pub connection_id: [u8; 32],
    pub server: String,
    pub kind: String,
    engine: Engine,
    endpoint_spec: Option<Value>,
}
type Result<T> = std::result::Result<T, &'static str>;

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
    if v.is_empty() || v.len() > 512 || v.iter().any(|s| s.len() > 16384) {
        return Err("invalid collection size");
    }
    Ok(v)
}
fn spec(link: &str) -> Result<Value> {
    let (scheme, rest) = link.split_once("://").ok_or("missing scheme")?;
    if scheme == "vmess" {
        let v: Value = serde_json::from_str(&decoded(rest.split('#').next().unwrap_or_default())?)
            .map_err(|_| "invalid VMess")?;
        let f = |k: &str| v[k].as_str().unwrap_or("");
        let network = f("net");
        if !matches!(network, "ws" | "tcp")
            || f("tls") != "tls"
            || !matches!(f("type"), "" | "none")
            || !matches!(f("aid"), "0" | "")
            || v["aid"].as_u64().unwrap_or(0) != 0
        {
            return Err("requires VMess AEAD TCP or WS with TLS");
        }
        let port = v["port"]
            .as_u64()
            .or_else(|| f("port").parse().ok())
            .filter(|p| (1..=65535).contains(p))
            .ok_or("bad port")?;
        let mut cfg = json!({"type":"vmess","name":f("ps"),"server":f("add"),"port":port,"uuid":f("id"),"alterId":0,"cipher":if f("scy").is_empty(){"auto"}else{f("scy")},"network":network,"tls":true,"servername":f("sni")});
        if network == "ws" {
            cfg["ws-opts"] = json!({"path":f("path")});
            if !f("host").is_empty() {
                cfg["ws-opts"]["headers"] = json!({"Host":f("host")});
            }
        }
        if !f("alpn").is_empty() {
            cfg["alpn"] = json!(f("alpn").split(',').collect::<Vec<_>>())
        }
        return Ok(cfg);
    }
    let u = Url::parse(link).map_err(|_| "invalid URI")?;
    let host = u
        .host_str()
        .ok_or("missing server")?
        .trim_matches(['[', ']']);
    let port = u.port().filter(|p| *p != 0).ok_or("missing port")?;
    let id = unquote(u.username())?;
    if id.is_empty() {
        return Err("missing identity");
    }
    let mut q = HashMap::new();
    for (key, value) in u.query_pairs() {
        if q.insert(key, value).is_some() {
            return Err("duplicate parameter");
        }
    }
    if scheme != "ss"
        && u.password().is_some()
        && !matches!(
            scheme,
            "tsubasa" | "hy2" | "hysteria2" | "trojan" | "anytls"
        )
    {
        return Err("unexpected password");
    }
    let id = if scheme != "ss"
        && let Some(suffix) = u.password()
    {
        format!("{id}:{}", unquote(suffix)?)
    } else {
        id
    };
    let get = |k: &str| q.get(k).map(|s| s.as_ref()).unwrap_or("");
    let mut v = json!({"name":unquote(u.fragment().unwrap_or(""))?,"type":scheme,"server":host,"port":port});
    match scheme {
        "vless" => {
            let network = get("type");
            if !matches!(get("packetEncoding"), "" | "xudp")
                || get("security") != "tls"
                || !matches!(get("encryption"), "" | "none")
                || !get("flow").is_empty()
            {
                return Err("unsupported VLESS options");
            }
            v["uuid"] = json!(id);
            v["tls"] = json!(true);
            v["servername"] = json!(get("sni"));
            v["network"] = json!(network);
            match network {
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
                _ => return Err("requires VLESS gRPC gun or WS with TLS"),
            }
            if !get("fp").is_empty() {
                v["client-fingerprint"] = json!(get("fp"))
            }
        }
        "trojan" | "anytls" => {
            if !matches!(get("type"), "" | "tcp")
                || !matches!(get("security"), "" | "tls")
                || q.keys()
                    .any(|key| !matches!(key.as_ref(), "type" | "security" | "sni" | "alpn"))
            {
                return Err("requires TLS over TCP with supported options");
            }
            v["password"] = json!(id);
            if !get("sni").is_empty() {
                v["sni"] = json!(get("sni"));
            }
            if !get("alpn").is_empty() {
                if scheme == "trojan" {
                    return Err("explicit Trojan ALPN unsupported");
                }
                v["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>());
            }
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
            if !get("obfs").is_empty() {
                return Err("HY2 obfs unsupported");
            }
            v["type"] = json!("hysteria2");
            v["password"] = json!(id);
            v["sni"] = json!(get("sni"));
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
fn managed_node(entry: &str) -> Result<Arc<Node>> {
    let mut nodes = if entry.starts_with('{') {
        parse_subscription(entry, false)?
    } else {
        parse(&[entry.to_owned()])?
    };
    if nodes.len() != 1 {
        return Err("expected one proxy");
    }
    Ok(nodes.remove(0))
}

pub fn managed(entries: &[String], names: &[String]) -> Result<Vec<Arc<Node>>> {
    if entries.is_empty() || entries.len() > 512 || entries.len() != names.len() {
        return Err("invalid managed collection");
    }
    entries
        .iter()
        .zip(names)
        .enumerate()
        .map(|(i, (entry, name))| {
            if name.is_empty()
                || name.len() > 256
                || name.chars().any(char::is_control)
                || names[..i].contains(name)
            {
                return Err("invalid managed name");
            }
            let mut node = managed_node(entry)?;
            Arc::get_mut(&mut node)
                .ok_or("shared node")?
                .name
                .clone_from(name);
            Ok(node)
        })
        .collect()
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
        if proxies.len() > 512 {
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
    if entries.len() > 512 {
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
    parse_specs(uris.iter().map(|line| spec(line)))
}

pub fn parse_subscription(body: &str, allow_insecure_node_tls: bool) -> Result<Vec<Arc<Node>>> {
    let body = body.trim_start_matches('\u{feff}').trim();
    if let Ok(uris) = links(body)
        && uris[0].split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty() && scheme.bytes().all(|c| c.is_ascii_alphanumeric())
        })
    {
        return parse(&uris);
    }

    let proxies = meow_config::parse_raw_yaml(body)
        .map_err(|_| "invalid subscription YAML")?
        .proxies
        .ok_or("subscription YAML has no proxies")?;
    parse_specs(proxies.into_iter().map(|mut proxy| {
        match proxy.get("type").and_then(Value::as_str) {
            Some("ss" | "vless" | "vmess" | "hysteria2" | "trojan" | "anytls") => {}
            _ => return Err("unsupported subscription proxy type"),
        }
        if !allow_insecure_node_tls {
            proxy.remove("skip-cert-verify");
        }
        if let Some(ws) = proxy.get_mut("ws-opts").and_then(Value::as_object_mut) {
            normalize_mihomo_ws(ws)?;
        }
        Ok(Value::Object(proxy.into_iter().collect()))
    }))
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

fn parse_specs(specs: impl ExactSizeIterator<Item = Result<Value>>) -> Result<Vec<Arc<Node>>> {
    if specs.len() == 0 || specs.len() > 512 {
        return Err("invalid node count");
    }
    let mut nodes = Vec::new();
    for (i, spec) in specs.enumerate() {
        let mut v = spec?;
        let field = |k: &str| v[k].as_str().unwrap_or("").to_owned();
        let kind = field("type");
        let host = field("server");
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host);
        let ipv6 = host.parse::<std::net::Ipv6Addr>().is_ok();
        let password = field("password");
        let source_name = field("name");
        let mut name = source_name.clone();
        if host.is_empty()
            || name.chars().any(char::is_control)
            || host.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, '[' | ']' | '/' | '\\' | '@' | '?' | '#')
            })
            || (host.contains(':') && !ipv6)
            || (v["server"].as_str().is_some_and(|s| s.starts_with('[')) && !ipv6)
        {
            return Err("invalid name or host");
        }
        let port = match &v["port"] {
            Value::String(s) if !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u16>().ok()
            }
            value => value.as_u64().and_then(|n| u16::try_from(n).ok()),
        }
        .filter(|n| *n != 0)
        .ok_or("bad port")?;
        v["server"] = json!(host);
        v["port"] = json!(port);
        use sha2::{Digest, Sha256};
        v.as_object_mut().ok_or("invalid node")?.remove("name");
        let connection_id = Sha256::digest(v.to_string()).into();
        if name.is_empty() {
            name = format!("{kind}-{}", i + 1)
        }
        if nodes.iter().any(|n: &Arc<Node>| n.name == name) {
            name = format!("{name} [{kind}-{}]", i + 1)
        }
        if nodes.iter().any(|n| n.name == name) {
            return Err("duplicate name");
        }
        let server = if ipv6 {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let endpoint_spec = host.parse::<std::net::IpAddr>().is_err().then(|| v.clone());
        let engine = if kind == "tsubasa" {
            Engine::Tsu(crate::tsu::Client::new(server.clone(), password))
        } else {
            if kind == "trojan"
                && !v["alpn"].is_null()
                && !v["alpn"].as_array().is_some_and(Vec::is_empty)
            {
                return Err("explicit Trojan ALPN unsupported");
            }
            if v.get("udp").is_none() && v["flow"] != "xtls-rprx-vision" {
                v["udp"] = json!(true);
            }
            v["name"] = json!(name);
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
                        _ => "proxy rejected",
                    }
                })?,
            )
        };
        nodes.push(Arc::new(Node {
            name,
            source_name,
            connection_id,
            kind,
            server,
            engine,
            endpoint_spec,
        }));
    }
    Ok(nodes)
}
pub enum UdpTarget {
    Native(Arc<dyn Proxy>),
    Tsu(crate::tsu::DatagramStream),
}

impl Node {
    pub async fn pin(&mut self) -> Result<()> {
        let Some(mut v) = self.endpoint_spec.take() else {
            return Ok(());
        };
        let host = v["server"].clone();
        let addr = tokio::net::lookup_host(&self.server)
            .await
            .map_err(|_| "node DNS failed")?
            .find(|a| a.is_ipv4())
            .ok_or("node has no IPv4 address")?;
        v["server"] = json!(addr.ip());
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
        let mut pinned = parse_specs(std::iter::once(Ok(v)))?;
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
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream> {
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
                        .map(|s| Box::new(s) as Stream)
                        .map_err(|_| "dial failed")
                }
                Engine::Tsu(c) => c.dial(host, port).await,
            }
        })
        .await
        .map_err(|_| "dial timeout")?
    }
}
