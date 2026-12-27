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
    pub server: String,
    pub kind: String,
    engine: Engine,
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
        if f("net") != "ws"
            || f("tls") != "tls"
            || !matches!(f("type"), "" | "none")
            || !matches!(f("aid"), "0" | "")
            || v["aid"].as_u64().unwrap_or(0) != 0
        {
            return Err("requires VMess AEAD WS TLS");
        }
        let port = v["port"]
            .as_u64()
            .or_else(|| f("port").parse().ok())
            .filter(|p| (1..=65535).contains(p))
            .ok_or("bad port")?;
        let mut cfg = json!({"type":"vmess","name":f("ps"),"server":f("add"),"port":port,"uuid":f("id"),"alterId":0,"cipher":if f("scy").is_empty(){"auto"}else{f("scy")},"network":"ws","tls":true,"servername":f("sni"),"ws-opts":{"path":f("path")}});
        if !f("host").is_empty() {
            cfg["ws-opts"]["headers"] = json!({"Host":f("host")})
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
        && !matches!(scheme, "tsubasa" | "hy2" | "hysteria2")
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
            if !matches!(get("packetEncoding"), "" | "xudp") || !matches!(get("alpn"), "" | "h2") {
                return Err("unsupported VLESS options");
            }
            if get("type") != "grpc"
                || get("security") != "tls"
                || !matches!(get("mode"), "" | "gun")
                || !matches!(get("encryption"), "" | "none")
                || !get("flow").is_empty()
            {
                return Err("requires VLESS gRPC gun TLS");
            }
            v["uuid"] = json!(id);
            v["tls"] = json!(true);
            v["servername"] = json!(get("sni"));
            v["network"] = json!("grpc");
            v["grpc-opts"] = json!({"grpc-service-name":get("serviceName")});
            v["alpn"] = json!(["h2"]);
            if !get("fp").is_empty() {
                v["client-fingerprint"] = json!(get("fp"))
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
            if !matches!(get("transport"), "" | "udp")
                || !matches!(get("look"), "" | "none")
                || !get("obfs").is_empty()
            {
                return Err("Tsubasa requires plain UDP");
            }
            v["password"] = json!(id);
        }
        _ => return Err("unsupported protocol"),
    }
    Ok(v)
}
pub fn parse(uris: &[String]) -> Result<Vec<Arc<Node>>> {
    if uris.is_empty() || uris.len() > 512 {
        return Err("invalid node count");
    }
    let mut nodes = Vec::new();
    for (i, line) in uris.iter().enumerate() {
        let mut v = spec(line)?;
        let field = |k: &str| v[k].as_str().unwrap_or("").to_owned();
        let kind = field("type");
        let host = field("server");
        let mut name = field("name");
        if host.is_empty() || name.chars().any(char::is_control) {
            return Err("invalid name or host");
        }
        if name.is_empty() {
            name = format!("{kind}-{}", i + 1)
        }
        if nodes.iter().any(|n: &Arc<Node>| n.name == name) {
            name = format!("{name} [{kind}-{}]", i + 1)
        }
        if nodes.iter().any(|n| n.name == name) {
            return Err("duplicate name");
        }
        let server = format!(
            "{}:{}",
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            },
            v["port"]
        );
        let engine = if kind == "tsubasa" {
            Engine::Tsu(crate::tsu::Client::new(server.clone(), field("password")))
        } else {
            v["name"] = json!(name);
            let m = serde_json::from_value(v).map_err(|_| "invalid mapping")?;
            Engine::Native(
                meow_config::proxy_parser::parse_proxy(&m, false).map_err(|_| {
                    match kind.as_str() {
                        "ss" => "SS rejected",
                        "vless" => "VLESS rejected",
                        "vmess" => "VMess rejected",
                        _ => "HY2 rejected",
                    }
                })?,
            )
        };
        nodes.push(Arc::new(Node {
            name,
            kind,
            server,
            engine,
        }));
    }
    Ok(nodes)
}
impl Node {
    pub async fn dial(&self, host: &str, port: u16) -> Result<Stream> {
        let mut m = Metadata {
            dst_port: port,
            ..Default::default()
        };
        if let Ok(ip) = host.parse() {
            m.dst_ip = Some(ip)
        } else {
            m.host = host.into()
        }
        tokio::time::timeout(Duration::from_secs(18), async {
            match &self.engine {
                Engine::Native(p) => p
                    .dial_tcp(&m)
                    .await
                    .map(|s| Box::new(s) as Stream)
                    .map_err(|_| "dial failed"),
                Engine::Tsu(c) => c.dial(host, port).await,
            }
        })
        .await
        .map_err(|_| "dial timeout")?
    }
}
