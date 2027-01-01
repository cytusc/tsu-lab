use super::*;
use axum::{
    Json, Router,
    body::Body,
    extract::{Query, Request, State as Shared},
    http::{StatusCode as Code, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering::Relaxed;

async fn local(
    Shared(a): Shared<App>,
    r: Request,
    next: Next,
) -> std::result::Result<Response, Code> {
    let h = r.headers();
    if h.contains_key("origin")
        || h.contains_key("sec-fetch-site")
        || h.get("host").and_then(|s| s.to_str().ok()) != Some(&a.control.to_string())
    {
        return Err(Code::FORBIDDEN);
    }
    Ok(next.run(r).await)
}
#[derive(Serialize)]
struct StatusLane<'a> {
    name: &'a str,
    exit: &'a str,
    rtt_ms: Option<u64>,
    connections: usize,
    on: &'a str,
    closed: bool,
}

#[derive(Serialize)]
struct StatusServer<'a> {
    name: &'a str,
    connections: usize,
    in_use: bool,
    lanes: &'a [&'a str],
    rtt_ms: Option<u64>,
}

#[derive(Serialize)]
struct StatusStats {
    bytes_up: u64,
    bytes_down: u64,
    active_connections: usize,
    total_connections: u64,
    rtt_ms: Option<u64>,
}

#[derive(Serialize)]
struct StatusResponse<'a> {
    version: &'static str,
    active: &'a str,
    active_valid: bool,
    exits: Vec<&'a str>,
    servers: Vec<StatusServer<'a>>,
    paths: [(); 0],
    lanes: Vec<StatusLane<'a>>,
    names: Option<policy::NamesStats>,
    stats: StatusStats,
    udp_targets: bool,
    udp_negotiated: Option<bool>,
    tun: bool,
    protocol: Option<&'a str>,
}

async fn status(Shared(a): Shared<App>) -> Response {
    let s = a.state.read().await;
    let connections = a.connections.lock().unwrap();
    let overrides = a.lane_overrides.read().unwrap();
    let rtt = a.probe_rtt.lock().unwrap();
    let mut lane_map: BTreeMap<&str, &str> = a
        .policy
        .as_ref()
        .map(|policy| {
            policy
                .lanes()
                .iter()
                .map(|(name, exit)| (name.as_str(), exit.as_str()))
                .collect()
        })
        .unwrap_or_default();
    for (lane, exit) in overrides.iter() {
        if let Some(slot) = lane_map.get_mut(lane.as_str()) {
            *slot = exit.as_str();
        }
    }
    let mut lane_connections: HashMap<&str, usize> = HashMap::new();
    let mut node_connections: HashMap<*const Node, usize> = HashMap::new();
    for (node, entry) in connections.values() {
        *node_connections.entry(Arc::as_ptr(node)).or_default() += 1;
        if let Some(lane) = entry.lane.as_deref() {
            *lane_connections.entry(lane).or_default() += 1;
        }
    }
    let lanes: Vec<StatusLane<'_>> = lane_map
        .iter()
        .map(|(&name, &exit)| StatusLane {
            name,
            exit,
            rtt_ms: rtt.get(exit).copied(),
            connections: lane_connections.get(name).copied().unwrap_or(0),
            on: exit,
            closed: !s.has_node(exit),
        })
        .collect();
    let mut lanes_by_node: HashMap<&str, Vec<&str>> = HashMap::new();
    for (&lane, &exit) in &lane_map {
        lanes_by_node.entry(exit).or_default().push(lane);
    }
    let servers: Vec<StatusServer<'_>> = s
        .nodes
        .iter()
        .map(|n| {
            let node_lanes = lanes_by_node
                .get(n.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            StatusServer {
                name: &n.name,
                connections: node_connections.get(&Arc::as_ptr(n)).copied().unwrap_or(0),
                in_use: (!s.is_direct() && n.name == s.active) || !node_lanes.is_empty(),
                lanes: node_lanes,
                rtt_ms: rtt.get(&n.name).copied(),
            }
        })
        .collect();
    let current = s.current();
    let response = StatusResponse {
        version: concat!("tsu-lab-", env!("CARGO_PKG_VERSION")),
        active: &s.active,
        active_valid: s.active_valid(),
        exits: s.nodes.iter().map(|n| n.name.as_str()).collect(),
        servers,
        paths: [],
        lanes,
        names: a.policy.as_ref().and_then(|p| p.names_stats()),
        stats: StatusStats {
            bytes_up: a.up.load(Relaxed),
            bytes_down: a.down.load(Relaxed),
            active_connections: connections.len(),
            total_connections: a.total_connections.load(Relaxed),
            rtt_ms: rtt.get(s.active.as_str()).copied(),
        },
        udp_targets: s.is_direct() || current.as_ref().is_some_and(|n| n.udp_capable()),
        udp_negotiated: current.as_ref().and_then(|n| n.negotiated_udp()),
        tun: a.tun,
        protocol: if s.is_direct() {
            Some("direct")
        } else {
            current.as_ref().map(|n| n.kind.as_str())
        },
    };
    let body = serde_json::to_vec(&response).expect("status serialization");
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("status response")
}
#[derive(Serialize)]
struct FieldsResponse<'a> {
    mode: &'static str,
    active: &'a str,
    socks_listen: SocketAddr,
    nodes: Vec<&'a str>,
    lanes: BTreeMap<&'a str, &'a str>,
    names_enabled: bool,
}

async fn fields(Shared(a): Shared<App>) -> Response {
    let s = a.state.read().await;
    let overrides = a.lane_overrides.read().unwrap();
    let mut lanes = BTreeMap::new();
    if let Some(policy) = a.policy.as_ref() {
        for (name, configured) in policy.lanes() {
            let exit = overrides
                .get(name)
                .map(String::as_str)
                .unwrap_or(configured.as_str());
            lanes.insert(name.as_str(), exit);
        }
    }
    let response = FieldsResponse {
        mode: if a.tun { "adapter" } else { "proxy" },
        active: &s.active,
        socks_listen: a.listen,
        nodes: s.nodes.iter().map(|n| n.name.as_str()).collect(),
        lanes,
        names_enabled: a.policy.as_ref().is_some_and(|p| p.names_enabled),
    };
    json_response(&response)
}

#[derive(Serialize)]
struct PreviewResponse<'a> {
    address: &'a str,
    rule: &'a str,
    target: &'a str,
    group: &'a str,
    configured: Option<&'a str>,
    running: Option<&'a str>,
    dns: Option<()>,
    caveat: Option<()>,
    lines: [(); 0],
    row: Option<()>,
}

async fn preview(
    Shared(a): Shared<App>,
    Query(query): Query<HashMap<String, String>>,
) -> std::result::Result<Response, Code> {
    let host = query
        .get("addr")
        .map(|host| host.trim().trim_end_matches('.'))
        .filter(|host| host.parse::<std::net::IpAddr>().is_ok() || policy::valid_name(host))
        .ok_or(Code::BAD_REQUEST)?;
    let (way, rule) = match &a.policy {
        Some(policy) => policy.decide_parts(host, false).await,
        None => (policy::Way::Proxy, "默认出口"),
    };
    let s = a.state.read().await;
    let (target, exit) = match &way {
        policy::Way::Direct => ("direct", None),
        policy::Way::Block => ("block", None),
        policy::Way::Proxy if s.is_direct() => ("direct", None),
        policy::Way::Proxy => ("proxy", s.current().map(|node| node.name.clone())),
        policy::Way::Lane(lane) => (lane.as_str(), a.lane_exit(lane)),
    };
    let running = exit.as_deref().filter(|name| s.has_node(name));
    let response = PreviewResponse {
        address: host,
        rule,
        target,
        group: target,
        configured: exit.as_deref(),
        running,
        dns: None,
        caveat: None,
        lines: [],
        row: None,
    };
    Ok(json_response(&response))
}

enum Probe {
    Default,
    Tcp,
    Icmp,
    Protocol,
    Dns,
}

fn probe_address(
    app: &Kernel,
    ip: std::net::Ipv4Addr,
    egress: Option<direct::Egress>,
) -> (&'static str, Option<&'static str>) {
    let subnet = app.policy.as_ref().and_then(|p| p.tun_addr);
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        ("invalid", Some("无效测速地址"))
    } else if ip.is_loopback() || egress.is_some_and(|e| e.local_ip == ip) {
        ("local", Some("本机地址，不计入远端延迟"))
    } else if matches!(ip.octets(), [198, 18 | 19, _, _]) || subnet.is_some_and(|t| t.contains(ip))
    {
        ("virtual", Some("虚拟地址，无法测量远端延迟"))
    } else if ip.is_private() || ip.is_link_local() {
        ("private", None)
    } else {
        ("external", None)
    }
}

const TEST_HOST: &str = "www.gstatic.com";
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const NODES_CONCURRENCY: usize = 1024;
// Active and lane exits are re-probed with low concurrency so bulk node
// refreshes cannot inflate the latency reported by /status.
const PRIORITY_PROBE_CONCURRENCY: usize = 16;
// TSUI gives up on /nodes after 10 seconds.
const NODES_BUDGET: Duration = Duration::from_secs(8);

async fn url_test(n: &Node) -> Result<()> {
    use meow_transport::tls::{TlsConfig, TlsLayer};
    use tokio::io::AsyncWriteExt;

    static TLS: std::sync::OnceLock<Result<TlsLayer>> = std::sync::OnceLock::new();
    static REQUEST: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let tls = TLS
        .get_or_init(|| {
            let mut config = TlsConfig::new(TEST_HOST);
            config.alpn.push("http/1.1".into());
            TlsLayer::new(&config).map_err(|_| "URLTest TLS configuration failed")
        })
        .as_ref()
        .map_err(|e| *e)?;
    let stream = n.dial(TEST_HOST, 443).await?;
    let mut stream = tls
        .connect_typed(stream)
        .await
        .map_err(|_| "URLTest TLS handshake failed")?;
    let request = REQUEST.get_or_init(|| {
        format!(
            "GET /generate_204 HTTP/1.1\r\nHost: {TEST_HOST}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n"
        )
        .into_bytes()
    });
    stream
        .write_all(request)
        .await
        .map_err(|_| "URLTest request failed")?;
    stream.flush().await.map_err(|_| "URLTest request failed")?;
    check_204(stream).await
}

async fn check_204(stream: impl tokio::io::AsyncRead + Unpin) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let mut input = BufReader::new(stream.take(16 * 1024));
    let mut line = Vec::new();
    let mut status = true;
    loop {
        line.clear();
        input
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| "URLTest response failed")?;
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or("URLTest incomplete response")?;
        if status {
            if !line.starts_with(b"HTTP/1.1 204 ") && !line.starts_with(b"HTTP/1.0 204 ") {
                return Err("URLTest expected HTTP 204");
            }
            status = false;
        } else if line.is_empty() {
            return Ok(());
        } else if !line.contains(&b':') {
            return Err("URLTest malformed header");
        }
    }
}

async fn measure(app: &Kernel, n: &Node, mode: Probe) -> Value {
    measure_with_timeout(app, n, mode, PROBE_TIMEOUT, true).await
}

async fn measure_with_timeout(
    app: &Kernel,
    n: &Node,
    mode: Probe,
    limit: Duration,
    record: bool,
) -> Value {
    let start = std::time::Instant::now();
    let url = matches!(mode, Probe::Default);
    let use_protocol = matches!(mode, Probe::Protocol);
    let dns = matches!(mode, Probe::Dns);
    let tcp = matches!(mode, Probe::Tcp);
    let icmp = matches!(mode, Probe::Icmp);
    let mut address_kind = None;
    let mut interface_index = None;
    let result = if limit.is_zero() {
        Err("probe timeout")
    } else {
        tokio::time::timeout(limit, async {
            if dns {
                policy::probe_dns(n).await
            } else if use_protocol {
                n.probe_protocol().await
            } else if icmp {
                let addr = n
                    .server
                    .parse::<std::net::SocketAddrV4>()
                    .map_err(|_| "ICMP 探测需要已固定 IPv4 端点")?;
                let ip = *addr.ip();
                if app.tun {
                    let egress = *app.egress.read().unwrap();
                    let (kind, reason) = probe_address(app, ip, egress);
                    address_kind = Some(kind);
                    if let Some(reason) = reason {
                        return Err(reason);
                    }
                    let egress = egress
                        .filter(|e| {
                            e.if_index != 0
                                && (n.managed_index.is_none() || !e.local_ip.is_unspecified())
                        })
                        .ok_or("物理网卡未就绪")?;
                    interface_index = Some(egress.if_index);
                }
                direct::icmp_ping(ip).await
            } else if url && !app.tun {
                url_test(n).await
            } else if app.tun {
                // TUN startup has already resolved the endpoint. Never re-resolve via virtual DNS.
                let addr = n
                    .server
                    .parse::<std::net::SocketAddrV4>()
                    .map_err(|_| "probe requires a pinned IPv4 endpoint")?;
                let ip = *addr.ip();
                let egress = *app.egress.read().unwrap();
                let (kind, reason) = probe_address(app, ip, egress);
                address_kind = Some(kind);
                if let Some(reason) = reason {
                    return Err(reason);
                }
                if url {
                    return url_test(n).await;
                }
                let egress = egress
                    .filter(|e| {
                        e.if_index != 0
                            && (n.managed_index.is_none() || !e.local_ip.is_unspecified())
                    })
                    .ok_or("物理网卡未就绪")?;
                interface_index = Some(egress.if_index);
                direct::bound_tcp(egress, ip, addr.port())
                    .await
                    .map(drop)
                    .map_err(|error| nodes::io_failure(&error))
            } else {
                tokio::net::TcpStream::connect(&n.server)
                    .await
                    .map(drop)
                    .map_err(|error| nodes::io_failure(&error))
            }
        })
        .await
        .unwrap_or(Err("probe timeout"))
    };
    let elapsed = start.elapsed();
    let ok = result.is_ok();
    if ok && !dns && record {
        app.note_rtt(&n.name, elapsed.as_millis().max(1) as u64);
    }
    let method = if dns {
        "DNS"
    } else if use_protocol {
        "协议"
    } else if url {
        "URLTest"
    } else if icmp {
        "ICMP"
    } else {
        "TCP"
    };
    let mut item = json!({"name":n.name,"transport":n.kind,"ok":ok,"method":method,
        "timeout":matches!(result, Err("probe timeout" | "dial timeout" | "handshake timeout" | "DNS timeout" | "ICMP 探测超时")),
        "error":result.err(),"rtt_ms":if ok{Some(elapsed.as_millis().max(1))}else{None}});
    if tcp || url || icmp {
        if ok {
            let micros = elapsed.as_micros();
            item["rtt_us"] = json!(micros);
            item["rtt_ms"] = json!(micros as f64 / 1000.0);
        }
        if app.tun {
            item["address_kind"] = json!(address_kind);
            item["interface_index"] = json!(interface_index);
            if !ok && interface_index.is_none() {
                item["reason"] = item["error"].clone();
            }
        }
    }
    item
}

async fn probe(
    Shared(a): Shared<App>,
    Query(q): Query<HashMap<String, String>>,
) -> std::result::Result<Json<Value>, Code> {
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let index = q
        .get("index")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(Code::BAD_REQUEST)?;
    let node = a
        .state
        .read()
        .await
        .nodes
        .iter()
        .enumerate()
        .find(|(position, node)| node.managed_index.unwrap_or(*position) == index)
        .map(|(_, node)| node)
        .cloned()
        .ok_or(Code::NOT_FOUND)?;
    let _permit = LIMIT.try_acquire().map_err(|_| Code::TOO_MANY_REQUESTS)?;
    let mode = match q.get("payload").map(String::as_str) {
        Some("dns") => Probe::Dns,
        Some("tcp") => Probe::Tcp,
        Some("icmp") => Probe::Icmp,
        Some("urltest") => Probe::Default,
        Some(_) => return Err(Code::BAD_REQUEST),
        None if q.get("protocol").is_some_and(|value| value == "true") => Probe::Protocol,
        None => Probe::Default,
    };
    if matches!(mode, Probe::Protocol) {
        node.warm_protocol().await;
    }
    Ok(Json(measure(&a, &node, mode).await))
}

pub(crate) async fn background_probe(app: &App, node: &Arc<Node>) {
    node.warm_protocol().await;
    let _ = measure(app, node, Probe::Protocol).await;
}

async fn list(Shared(a): Shared<App>) -> Json<Value> {
    Json(list_nodes(&a, NODES_CONCURRENCY, NODES_BUDGET).await)
}

async fn list_nodes(a: &App, concurrency: usize, budget: Duration) -> Value {
    let (nodes, priority) = {
        let state = a.state.read().await;
        let mut names = std::collections::HashSet::new();
        names.insert(state.active.clone());
        if let Some(policy) = a.policy.as_ref() {
            for lane in policy.lanes().keys() {
                if let Some(exit) = a.lane_exit(lane) {
                    names.insert(exit);
                }
            }
        }
        let priority = state
            .nodes
            .iter()
            .filter(|node| names.contains(&node.name))
            .cloned()
            .collect::<Vec<_>>();
        (state.nodes.clone(), priority)
    };
    let deadline = tokio::time::Instant::now() + budget;
    let mut tasks = tokio::task::JoinSet::new();
    let mut out = vec![Value::Null; nodes.len()];
    let permits = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    for (i, n) in nodes.into_iter().enumerate() {
        let permits = permits.clone();
        let app = a.clone();
        tasks.spawn(async move {
            let permit = tokio::time::timeout_at(deadline, permits.acquire())
                .await
                .ok()
                .and_then(std::result::Result::ok);
            let limit = if permit.is_some() {
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(PROBE_TIMEOUT)
            } else {
                Duration::ZERO
            };
            // Bulk results are for display only; only dedicated probes may
            // overwrite the latency exposed by /status.
            let mut item = measure_with_timeout(&app, &n, Probe::Default, limit, false).await;
            item["server"] = json!(n.server);
            // The legacy node list consumes integer milliseconds.
            if let Some(us) = item["rtt_us"].as_u64() {
                item["rtt_ms"] = json!((us / 1000).max(1));
            }
            if item["ok"] == false {
                item["rtt_ms"] = json!(0);
            }
            (i, item)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        if let Ok((i, v)) = joined {
            out[i] = v;
        }
    }
    if !priority.is_empty() {
        let app = a.clone();
        tokio::spawn(async move {
            let Ok(_guard) = app.probe_refresh.try_lock() else {
                return;
            };
            let permits = Arc::new(tokio::sync::Semaphore::new(PRIORITY_PROBE_CONCURRENCY));
            let mut tasks = tokio::task::JoinSet::new();
            for node in priority {
                let permits = permits.clone();
                let app = app.clone();
                tasks.spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else {
                        return;
                    };
                    let _ = measure_with_timeout(&app, &node, Probe::Default, PROBE_TIMEOUT, true)
                        .await;
                });
            }
            while tasks.join_next().await.is_some() {}
        });
    }
    Value::Array(out)
}
async fn switch(Shared(a): Shared<App>, Query(q): Query<HashMap<String, String>>) -> Code {
    let Some(name) = q.get("exit") else {
        return Code::BAD_REQUEST;
    };
    if let Some(lane) = q.get("lane") {
        let Some(policy) = a.policy.as_ref() else {
            return Code::NOT_FOUND;
        };
        if !policy.lanes().contains_key(lane) {
            return Code::NOT_FOUND;
        }
        let node = {
            let s = a.state.read().await;
            s.node(name.as_str())
        };
        let Some(node) = node else {
            return Code::NOT_FOUND;
        };
        let old = a.lane_exit(lane);
        a.lane_overrides
            .write()
            .unwrap()
            .insert(lane.clone(), name.clone());
        a.log(format!(
            "分流组 {lane} 出口切换：{} → {name}",
            old.as_deref().unwrap_or("—")
        ));
        tokio::spawn(async move { node.warm_protocol().await });
        return Code::OK;
    }
    let mut s = a.state.write().await;
    let node = s.node(name.as_str());
    if name != "direct" && node.is_none() {
        return Code::NOT_FOUND;
    }
    let old = std::mem::replace(&mut s.active, name.clone());
    drop(s);
    if old != *name {
        a.log(format!("默认出口切换：{old} → {name}"));
    }
    if name != "direct"
        && let Some(node) = node
    {
        tokio::spawn(async move { node.warm_protocol().await });
    }
    Code::OK
}
async fn subscription(Shared(a): Shared<App>) -> Json<Value> {
    let s = a.state.read().await;
    let configured = !s.subscription.is_empty();
    Json(json!({
        "url": if configured { "configured" } else { "" },
        "nodes": if configured { s.nodes.len() } else { 0 },
        "updated": s.updated,
        "configured": configured,
        "effective_nodes": s.nodes.len(),
        "refreshing": a.refreshing.try_lock().is_err(),
        "last_result": s.refresh_result,
        "active_valid": s.active_valid(),
    }))
}
fn refreshed_active(state: &State, nodes: &[Arc<Node>]) -> String {
    if let Some(current) = state.current() {
        let mut matching = nodes
            .iter()
            .filter(|n| n.connection_id == current.connection_id);
        if let Some(node) = matching.next()
            && matching.next().is_none()
        {
            return node.name.clone();
        }
        // Names, endpoints and protocol alone do not identify credentials or
        // transport settings. Only retain an unambiguous full connection ID.
    }
    "direct".to_owned()
}

async fn reload(Shared(a): Shared<App>, body: String) -> std::result::Result<String, Code> {
    if a.tun {
        return Err(Code::CONFLICT);
    }
    let _refresh = a.refreshing.try_lock().map_err(|_| Code::CONFLICT)?;
    let url = if body.trim().is_empty() {
        a.state.read().await.subscription.clone()
    } else {
        body.trim().to_owned()
    };
    let result = fetch(&url, a.allow_insecure_node_tls).await;
    let mut s = a.state.write().await;
    let nodes = match result {
        Ok(nodes) => nodes,
        Err(reason) => {
            s.refresh_result = Some("failed");
            eprintln!("subscription refresh failed: {reason}");
            a.log(format!("订阅刷新失败：{reason}"));
            return Err(Code::BAD_GATEWAY);
        }
    };
    let active = refreshed_active(&s, &nodes);
    s.set_nodes(nodes);
    s.active = active;
    s.subscription = url;
    s.refresh_result = Some("success");
    s.updated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    let message = format!("{} nodes from the subscription", s.nodes.len());
    a.log(format!("订阅刷新成功：{} 个节点", s.nodes.len()));
    Ok(message)
}
pub async fn run(listener: TcpListener, a: App) -> std::io::Result<()> {
    let router = Router::new()
        .route("/", get(status))
        .route("/status", get(status))
        .route("/healthz", get(|| async { "ok" }))
        .route("/config/fields", get(fields))
        .route("/nodes", get(list))
        .route("/probe", get(probe))
        .route("/preview", get(preview))
        .route("/switch", post(switch))
        .route("/subscription", get(subscription).post(reload))
        .route(
            "/connections",
            get(|Shared(a): Shared<App>| async move {
                let entries = {
                    let connections = a.connections.lock().unwrap();
                    connections
                        .values()
                        .map(|(_, entry)| entry.clone())
                        .collect::<Vec<Connection>>()
                };
                Json(entries)
            }),
        )
        .route(
            "/logs",
            get(
                |Shared(a): Shared<App>, Query(query): Query<HashMap<String, String>>| async move {
                    let since = query
                        .get("since")
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0);
                    Json(a.logs_since(since))
                },
            ),
        )
        .route("/names", get(|Shared(a): Shared<App>| async move {
            let policy = a.policy.as_ref();
            Json(json!({"enabled":policy.is_some_and(|p| p.names_enabled),"recent":policy.map(|p| p.recent_names()).unwrap_or_default()}))
        }))
        .route(
            "/quit",
            post(|Shared(a): Shared<App>| async move {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(75)).await;
                    a.stop.cancel()
                });
                Code::OK
            }),
        )
        .layer(middleware::from_fn_with_state(a.clone(), local))
        .with_state(a);
    axum::serve(listener, router).await
}

fn json_response<T: Serialize>(value: &T) -> Response {
    let body = serde_json::to_vec(value).expect("json serialization");
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("json response")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn response_json(response: Response) -> Value {
        assert_eq!(response.status(), Code::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn status_json(app: App) -> Value {
        response_json(status(Shared(app)).await).await
    }

    #[tokio::test]
    async fn tsui_proxy_contract_keeps_named_nodes_when_default_is_direct() {
        let mut kernel = crate::tests::direct_kernel();
        kernel.state = RwLock::new(State::new(
            nodes::parse(&["socks5://127.0.0.1:15100#fixture".to_owned()]).unwrap(),
            "fixture".into(),
            String::new(),
        ));
        let app = Arc::new(kernel);
        let before = status_json(app.clone()).await;
        assert_eq!(
            before["version"],
            concat!("tsu-lab-", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(before["exits"], json!(["fixture"]));
        assert_eq!(before["protocol"], "socks5");
        assert_eq!(before["tun"], false);
        assert!(before["stats"]["bytes_up"].is_u64());
        assert!(before["stats"]["total_connections"].is_u64());
        assert_eq!(
            switch(
                Shared(app.clone()),
                Query(HashMap::from([("exit".into(), "direct".into()),]))
            )
            .await,
            Code::OK
        );
        let direct = status_json(app.clone()).await;
        assert_eq!(direct["active"], "direct");
        assert_eq!(direct["active_valid"], true);
        assert_eq!(direct["protocol"], "direct");
        assert_eq!(direct["exits"], before["exits"]);
        assert_eq!(direct["servers"][0]["name"], "fixture");
        assert_eq!(direct["servers"][0]["in_use"], false);
        let config = response_json(fields(Shared(app.clone())).await).await;
        assert_eq!(config["mode"], "proxy");
        assert_eq!(config["active"], "direct");
        assert_eq!(config["nodes"], json!(["fixture"]));
        assert_eq!(
            switch(
                Shared(app.clone()),
                Query(HashMap::from([("exit".into(), "missing".into()),]))
            )
            .await,
            Code::NOT_FOUND
        );
        assert_eq!(status_json(app).await["active"], "direct");
    }

    fn connection(local: &str, exit: &str, lane: Option<&str>) -> Connection {
        Connection {
            proto: "tcp",
            local: local.parse().unwrap(),
            remote: "1.2.3.4:443".into(),
            domain: None,
            app: "",
            pid: None,
            exit: exit.into(),
            lane: lane.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn preview_uses_kernel_policy() {
        let mut kernel = crate::tests::direct_kernel();
        let doc = "[route]\ndomestic='none'\nrules=['suffix,blocked.test,block', 'suffix,direct.test,direct']".parse().unwrap();
        kernel.policy = Some(Arc::new(
            policy::Policy::load(&doc, &[], std::path::Path::new(".")).unwrap(),
        ));
        let kernel = Arc::new(kernel);
        for (host, expected, rule) in [
            ("a.blocked.test", "block", "suffix,blocked.test,block"),
            ("direct.test.", "direct", "suffix,direct.test,direct"),
            ("192.0.2.1", "proxy", "默认出口"),
        ] {
            let value = response_json(
                preview(
                    Shared(kernel.clone()),
                    Query(HashMap::from([("addr".into(), host.into())])),
                )
                .await
                .unwrap(),
            )
            .await;
            assert_eq!(value["target"], expected);
            assert_eq!(value["rule"], rule);
        }
        let recent = kernel.policy.as_ref().unwrap().recent_names();
        assert!(recent.is_empty(), "preview must not pollute names history");
    }

    #[tokio::test]
    async fn preview_lane_reflects_runtime_override() {
        let nodes = nodes::parse(&[
            "socks5://127.0.0.1:15100#fixture".to_owned(),
            "socks5://127.0.0.1:15200#second".to_owned(),
        ])
        .unwrap();
        let doc =
            "[route]\ndomestic='none'\nrules=['suffix,lane.test,work']\n[lanes]\nwork='fixture'\n"
                .parse()
                .unwrap();
        let policy =
            Arc::new(policy::Policy::load(&doc, &nodes, std::path::Path::new(".")).unwrap());
        let mut kernel = crate::tests::direct_kernel();
        kernel.policy = Some(policy);
        kernel.state = RwLock::new(State::new(nodes, "fixture".into(), String::new()));
        let kernel = Arc::new(kernel);
        let query = || Query(HashMap::from([("addr".into(), "www.lane.test".into())]));
        let before = response_json(preview(Shared(kernel.clone()), query()).await.unwrap()).await;
        assert_eq!(before["target"], "work");
        assert_eq!(before["configured"], "fixture");
        assert_eq!(before["running"], "fixture");
        let code = switch(
            Shared(kernel.clone()),
            Query(HashMap::from([
                ("lane".into(), "work".into()),
                ("exit".into(), "second".into()),
            ])),
        )
        .await;
        assert_eq!(code, Code::OK);
        let after = response_json(preview(Shared(kernel.clone()), query()).await.unwrap()).await;
        assert_eq!(after["configured"], "second");
        assert_eq!(after["running"], "second");
        assert_eq!(after["target"], "work");
    }

    #[tokio::test]
    async fn status_reports_lanes_probe_rtt_logs_and_hot_switch() {
        let nodes = nodes::parse(&[
            "socks5://127.0.0.1:15100#fixture".to_owned(),
            "socks5://127.0.0.1:15200#second".to_owned(),
        ])
        .unwrap();
        let doc = "[route]\nrules=[]\n[lanes]\nwork='fixture'\n"
            .parse()
            .unwrap();
        let policy =
            Arc::new(policy::Policy::load(&doc, &nodes, std::path::Path::new(".")).unwrap());
        let state = State::new(nodes, "fixture".into(), String::new());
        let app = Arc::new(Kernel {
            policy: Some(policy),
            egress: Default::default(),
            connections: Default::default(),
            total_connections: 0.into(),
            refreshing: Default::default(),
            probe_refresh: Default::default(),
            state: RwLock::new(state),
            up: 0.into(),
            down: 0.into(),
            listen: "127.0.0.1:19360".parse().unwrap(),
            control: "127.0.0.1:19361".parse().unwrap(),
            tun: false,
            allow_insecure_node_tls: false,
            stop: Default::default(),
            lane_overrides: Default::default(),
            probe_rtt: Default::default(),
            logs: Default::default(),
        });
        app.note_rtt("fixture", 42);
        let (first, second) = {
            let state = app.state.read().await;
            (state.nodes[0].clone(), state.nodes[1].clone())
        };
        {
            let mut connections = app.connections.lock().unwrap();
            connections.insert(
                "127.0.0.1:40000".parse().unwrap(),
                (
                    first,
                    connection("127.0.0.1:40000", "fixture", Some("work")),
                ),
            );
            connections.insert(
                "127.0.0.1:40001".parse().unwrap(),
                (
                    second.clone(),
                    connection("127.0.0.1:40001", "second", None),
                ),
            );
            connections.insert(
                "127.0.0.1:40002".parse().unwrap(),
                (second, connection("127.0.0.1:40002", "second", None)),
            );
        }
        let before = status_json(app.clone()).await;
        assert_eq!(before["lanes"][0]["name"], "work");
        assert_eq!(before["lanes"][0]["exit"], "fixture");
        assert_eq!(before["lanes"][0]["rtt_ms"], 42);
        assert_eq!(before["lanes"][0]["connections"], 1);
        assert_eq!(before["stats"]["rtt_ms"], 42);
        assert_eq!(before["stats"]["active_connections"], 3);
        assert_eq!(before["servers"][0]["rtt_ms"], 42);
        assert_eq!(before["servers"][0]["connections"], 1);
        assert_eq!(before["servers"][0]["lanes"][0], "work");
        assert_eq!(before["servers"][1]["connections"], 2);
        assert_eq!(before["protocol"], "socks5");
        assert_eq!(before["names"]["questions"], 0);
        assert_eq!(before["names"]["proxy"], 0);
        assert_eq!(before["names"]["direct"], 0);
        assert_eq!(before["names"]["domestic"], 0);
        assert_eq!(before["names"]["blocked"], 0);
        let code = switch(
            Shared(app.clone()),
            Query(HashMap::from([
                ("lane".into(), "work".into()),
                ("exit".into(), "second".into()),
            ])),
        )
        .await;
        assert_eq!(code, Code::OK);
        let after = status_json(app.clone()).await;
        assert_eq!(after["lanes"][0]["exit"], "second");
        assert_eq!(after["servers"][1]["lanes"][0], "work");
        let logs = app.logs_since(0);
        assert!(
            logs["lines"]
                .as_array()
                .unwrap()
                .iter()
                .any(|line| line["text"].as_str().unwrap().contains("分流组 work"))
        );
        let fields = response_json(fields(Shared(app.clone())).await).await;
        assert_eq!(fields["lanes"]["work"], "second");
        let missing = switch(
            Shared(app.clone()),
            Query(HashMap::from([
                ("lane".into(), "missing".into()),
                ("exit".into(), "second".into()),
            ])),
        )
        .await;
        assert_eq!(missing, Code::NOT_FOUND);
    }

    #[tokio::test]
    async fn urltest_requires_complete_204_headers() {
        check_204(&b"HTTP/1.1 204 No Content\r\nDate: test\r\n\r\n"[..])
            .await
            .unwrap();
        for invalid in [
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
            "HTTP/1.1 2040 Invalid\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n",
            "HTTP/1.1 204 No Content\r\ninvalid\r\n\r\n",
        ] {
            assert!(check_204(invalid.as_bytes()).await.is_err());
        }
        let large = format!("HTTP/1.1 204 OK\r\nX: {}\r\n\r\n", "x".repeat(16384));
        assert!(check_204(large.as_bytes()).await.is_err());
    }

    #[tokio::test]
    async fn default_urltest_uses_selected_proxy_and_rejects_plaintext() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("socks5://{}#fixture", listener.local_addr().unwrap());
        let nodes = nodes::parse(&[uri]).unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            peer.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 5];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0, 3, TEST_HOST.len() as u8]);
            let mut host = vec![0; TEST_HOST.len()];
            peer.read_exact(&mut host).await.unwrap();
            assert_eq!(host, TEST_HOST.as_bytes());
            assert_eq!(peer.read_u16().await.unwrap(), 443);
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 22);
            peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let app = crate::tests::direct_kernel();
        let result = measure(&app, &nodes[0], Probe::Default).await;
        assert_eq!(result["method"], "URLTest");
        assert_eq!(result["error"], "URLTest TLS handshake failed");
        assert_eq!(result["ok"], false);
        assert!(result["rtt_ms"].is_null());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn zero_budget_probe_reports_timeout_without_connecting() {
        let app = crate::tests::direct_kernel();
        let nodes = nodes::parse(&["socks5://127.0.0.1:1#fixture".to_owned()]).unwrap();
        let item =
            measure_with_timeout(&app, &nodes[0], Probe::Default, Duration::ZERO, true).await;
        assert_eq!(item["method"], "URLTest");
        assert_eq!(item["ok"], false);
        assert_eq!(item["timeout"], true);
        assert_eq!(item["error"], "probe timeout");
        assert!(item["rtt_ms"].is_null());
    }

    #[tokio::test]
    async fn probe_recording_is_opt_in_for_bulk_node_lists() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((peer, _)) = listener.accept().await {
                drop(peer);
            }
        });
        let nodes = nodes::parse(&[format!("socks5://{addr}#fixture")]).unwrap();
        let app = crate::tests::direct_kernel();
        let tcp = measure_with_timeout(&app, &nodes[0], Probe::Tcp, PROBE_TIMEOUT, false).await;
        assert_eq!(tcp["ok"], true);
        assert!(app.probe_rtt.lock().unwrap().is_empty());
        let tcp = measure_with_timeout(&app, &nodes[0], Probe::Tcp, PROBE_TIMEOUT, true).await;
        assert_eq!(tcp["ok"], true);
        assert!(app.probe_rtt.lock().unwrap().contains_key("fixture"));
        server.abort();
    }

    #[tokio::test]
    async fn node_list_preserves_probe_rtt_and_order_when_active_is_last() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((peer, _)) = listener.accept().await {
                held.push(peer);
            }
        });
        let entries = [
            format!("socks5://{addr}#slow-a"),
            format!("socks5://{addr}#slow-b"),
        ];
        let mut kernel = crate::tests::direct_kernel();
        kernel.state = RwLock::new(State::new(
            nodes::parse(&entries).unwrap(),
            "slow-b".into(),
            String::new(),
        ));
        let app = Arc::new(kernel);
        app.note_rtt("slow-a", 111);
        app.note_rtt("slow-b", 222);
        let started = std::time::Instant::now();
        let result = list_nodes(&app, 2, Duration::from_millis(150)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        let items = result.as_array().unwrap();
        assert_eq!(
            items
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["slow-a", "slow-b"]
        );
        for item in items {
            assert_eq!(item["ok"], false);
            assert_eq!(item["timeout"], true);
            assert_eq!(item["rtt_ms"], 0);
        }
        let rtt = app.probe_rtt.lock().unwrap();
        assert_eq!(rtt.get("slow-a"), Some(&111));
        assert_eq!(rtt.get("slow-b"), Some(&222));
        server.abort();
    }

    #[tokio::test]
    async fn node_list_respects_total_budget_and_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((peer, _)) = listener.accept().await {
                held.push(peer);
            }
        });
        let entries = [
            format!("socks5://{addr}#slow-a"),
            format!("socks5://{addr}#slow-b"),
        ];
        let mut kernel = crate::tests::direct_kernel();
        kernel.state = RwLock::new(State::new(
            nodes::parse(&entries).unwrap(),
            "slow-a".into(),
            String::new(),
        ));
        let app = Arc::new(kernel);
        let started = std::time::Instant::now();
        let result = list_nodes(&app, 2, Duration::from_millis(150)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        let items = result.as_array().unwrap();
        assert_eq!(
            items
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["slow-a", "slow-b"]
        );
        for item in items {
            assert_eq!(item["server"], addr.to_string());
            assert_eq!(item["ok"], false);
            assert_eq!(item["timeout"], true);
            assert_eq!(item["error"], "probe timeout");
            assert_eq!(item["rtt_ms"], 0);
            assert!(item["rtt_ms"].is_i64());
        }
        server.abort();
    }

    #[tokio::test]
    async fn tun_tcp_probe_rejects_local_virtual_and_missing_egress() {
        let mut app = crate::tests::direct_kernel();
        app.tun = true;
        for (host, kind) in [
            ("127.0.0.1", "local"),
            ("198.18.0.1", "virtual"),
            ("198.19.255.255", "virtual"),
            ("192.168.1.1", "private"),
            ("192.0.2.1", "external"),
        ] {
            let nodes = nodes::parse(&[format!("socks5://{host}:443#fixture")]).unwrap();
            let result = measure(&app, &nodes[0], Probe::Tcp).await;
            assert_eq!(result["address_kind"], kind);
            assert_eq!(result["ok"], false);
            assert!(result["rtt_ms"].is_null() && result["rtt_us"].is_null());
            assert!(result["reason"].is_string());
        }
    }

    #[tokio::test]
    async fn icmp_probe_reports_icmp_method() {
        let nodes = nodes::parse(&["socks5://127.0.0.1:443#fixture".to_owned()]).unwrap();
        let app = crate::tests::direct_kernel();
        let result = measure(&app, &nodes[0], Probe::Icmp).await;
        assert_eq!(result["method"], "ICMP");
        #[cfg(windows)]
        {
            assert_eq!(result["ok"], true);
            assert!(result["rtt_us"].is_u64());
        }
        #[cfg(not(windows))]
        assert_eq!(result["ok"], false);
    }

    #[tokio::test]
    async fn protocol_probe_detects_socks_rejection_after_tcp_success() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("socks5://{}#fixture", listener.local_addr().unwrap());
        let nodes = nodes::parse(&[uri]).unwrap();
        let server = tokio::spawn(async move {
            drop(listener.accept().await.unwrap());
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            peer.write_all(&[5, 255]).await.unwrap();
        });
        let app = crate::tests::direct_kernel();
        let tcp = measure(&app, &nodes[0], Probe::Tcp).await;
        let micros = tcp["rtt_us"].as_u64().unwrap();
        assert_eq!(tcp["rtt_ms"], micros as f64 / 1000.0);
        assert_eq!(tcp["ok"], true);
        assert!(tcp["error"].is_null());
        let protocol = measure(&app, &nodes[0], Probe::Protocol).await;
        assert_eq!(protocol["ok"], false);
        assert_eq!(protocol["error"], "proxy authentication failed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn switch_direct_reports_valid_and_refresh_keeps_direct() {
        let mut kernel = crate::tests::direct_kernel();
        kernel.policy = None;
        kernel.state = RwLock::new(State::new(
            nodes::parse(&["socks5://127.0.0.1:1080#fixture".into()]).unwrap(),
            "fixture".into(),
            String::new(),
        ));
        let app = Arc::new(kernel);
        let result = switch(
            Shared(app.clone()),
            Query(HashMap::from([("exit".into(), "direct".into())])),
        )
        .await;
        assert_eq!(result, Code::OK);
        let value = response_json(status(Shared(app.clone())).await).await;
        assert_eq!(value["active"], "direct");
        assert_eq!(value["active_valid"], true);
        assert_eq!(value["protocol"], "direct");
        assert_eq!(value["udp_targets"], true);
        assert_eq!(value["servers"][0]["in_use"], false);
        let Json(value) = subscription(Shared(app.clone())).await;
        assert_eq!(value["active_valid"], true);
        let preview = response_json(
            preview(
                Shared(app.clone()),
                Query(HashMap::from([("addr".into(), "192.0.2.1".into())])),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(preview["target"], "direct");
        assert_eq!(
            switch(
                Shared(app.clone()),
                Query(HashMap::from([("exit".into(), "missing".into()),]))
            )
            .await,
            Code::NOT_FOUND
        );
        assert_eq!(app.state.read().await.active, "direct");
        for active in ["fixture", "direct"] {
            app.state.write().await.active = active.into();
            for replacement in [
                "socks5://127.0.0.1:1081#fixture",
                "socks5://user:changed@127.0.0.1:1080#fixture",
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}/fixture", listener.local_addr().unwrap());
                let server = tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut request = [0; 4096];
                    stream.read(&mut request).await.unwrap();
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", replacement.len(), replacement).as_bytes()).await.unwrap();
                });
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    reload(Shared(app.clone()), url).await.unwrap();
                    server.await.unwrap();
                })
                .await
                .unwrap();
                let state = app.state.read().await;
                assert_eq!(state.active, "direct");
                assert!(state.active_valid());
                assert_eq!(state.refresh_result, Some("success"));
                assert!(!state.updated.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn refresh_only_retains_unambiguous_full_connection_identity() {
        let original = nodes::parse(&["socks5://user:old@127.0.0.1:1080#fixture".into()]).unwrap();
        let state = State::new(original, "fixture".into(), String::new());
        for replacement in [
            "socks5://user:old@127.0.0.1:1081#fixture",
            "socks5://user:new@127.0.0.1:1080#fixture",
            "socks5://127.0.0.1:1080#fixture",
        ] {
            let nodes = nodes::parse(&[replacement.into()]).unwrap();
            assert_eq!(refreshed_active(&state, &nodes), "direct");
        }
        let renamed = nodes::parse(&["socks5://user:old@127.0.0.1:1080#renamed".into()]).unwrap();
        assert_eq!(refreshed_active(&state, &renamed), "renamed");
        let ambiguous = nodes::parse(&[
            "socks5://user:old@127.0.0.1:1080#one".into(),
            "socks5://user:old@127.0.0.1:1080#two".into(),
        ])
        .unwrap();
        assert_eq!(refreshed_active(&state, &ambiguous), "direct");
        assert_eq!(refreshed_active(&state, &[]), "direct");
    }

    #[tokio::test]
    async fn failed_refresh_and_duplicate_reorder_preserve_selection() {
        let first = "tsubasa://fixture@127.0.0.1:15100#shared".to_owned();
        let second = "tsubasa://fixture@127.0.0.1:15200#shared".to_owned();
        let original = nodes::parse(&[first.clone(), second.clone()]).unwrap();
        let reversed = nodes::parse(&[second, first]).unwrap();
        let active = original[1].name.clone();
        let app = Arc::new(Kernel {
            policy: None,
            egress: Default::default(),
            connections: Default::default(),
            total_connections: 0.into(),
            refreshing: Default::default(),
            probe_refresh: Default::default(),
            state: RwLock::new(State::new(original, active, String::new())),
            up: 0.into(),
            down: 0.into(),
            listen: "127.0.0.1:19360".parse().unwrap(),
            control: "127.0.0.1:19361".parse().unwrap(),
            tun: false,
            allow_insecure_node_tls: false,
            stop: Default::default(),
            lane_overrides: Default::default(),
            probe_rtt: Default::default(),
            logs: Default::default(),
        });
        let gate = app.refreshing.lock().await;
        let Json(initial) = subscription(Shared(app.clone())).await;
        assert_eq!(initial["refreshing"], true);
        assert!(initial["last_result"].is_null());
        assert_eq!(initial["effective_nodes"], 2);
        assert_eq!(
            reload(Shared(app.clone()), String::new()).await,
            Err(Code::CONFLICT)
        );
        drop(gate);
        assert_eq!(
            reload(Shared(app.clone()), "http://example.invalid/fixture".into()).await,
            Err(Code::BAD_GATEWAY)
        );
        let Json(failed) = subscription(Shared(app.clone())).await;
        assert_eq!(failed["refreshing"], false);
        assert_eq!(failed["last_result"], "failed");
        assert_eq!(failed["active_valid"], true);
        let state = app.state.read().await;
        assert_eq!(state.current().unwrap().server, "127.0.0.1:15200");
        assert_eq!(refreshed_active(&state, &reversed), reversed[0].name);
        assert!(state.subscription.is_empty());
        drop(state);
        let a = "tsubasa://alpha@127.0.0.1:15200#shared".to_owned();
        let b = "tsubasa://beta@127.0.0.1:15200#shared".to_owned();
        let mut state = app.state.write().await;
        state.set_nodes(nodes::parse(&[a.clone(), b.clone()]).unwrap());
        state.active = state.nodes[1].name.clone();
        let reordered = nodes::parse(&[b, a]).unwrap();
        assert_eq!(refreshed_active(&state, &reordered), reordered[0].name);
        assert!(state.updated.is_empty());
    }
}
