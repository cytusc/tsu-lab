use super::*;
use axum::{
    Json, Router,
    extract::{Query, Request, State as Shared},
    http::StatusCode as Code,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::collections::HashMap;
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
async fn status(Shared(a): Shared<App>) -> Json<Value> {
    let s = a.state.read().await;
    let connections = a.connections.lock().unwrap();
    let servers = s.nodes.iter().map(|n| {
        let count = connections.values().filter(|(node, _)| Arc::ptr_eq(node, n)).count();
        json!({"name":n.name,"connections":count,"in_use":n.name==s.active,"lanes":[],"rtt_ms":null})
    }).collect::<Vec<_>>();
    Json(json!({
        "version":concat!("tsu-lab-",env!("CARGO_PKG_VERSION")),
        "active":s.active,"exits":s.nodes.iter().map(|n|&n.name).collect::<Vec<_>>(),
        "servers":servers,"paths":[],"lanes":[],
        "stats":{
            "bytes_up":a.up.load(Relaxed),"bytes_down":a.down.load(Relaxed),
            "active_connections":connections.len(),"total_connections":a.total_connections.load(Relaxed),
        },
        "udp_targets":s.current().is_some_and(|n| n.udp_capable()),
        "udp_negotiated":s.current().and_then(|n| n.negotiated_udp()),
        "tun":a.tun,
        "protocol":s.current().map(|n|n.kind.clone()),
    }))
}
async fn fields(Shared(a): Shared<App>) -> Json<Value> {
    let s = a.state.read().await;
    let lanes = a
        .policy
        .as_ref()
        .map(|p| p.lanes().clone())
        .unwrap_or_default();
    let names_enabled = a.policy.as_ref().is_some_and(|p| p.names_enabled);
    Json(
        json!({"mode":if a.tun{"adapter"}else{"proxy"},"active":s.active,"socks_listen":a.listen,"nodes":s.nodes.iter().map(|n|&n.name).collect::<Vec<_>>(),"lanes":lanes,"names_enabled":names_enabled}),
    )
}
enum Probe {
    Default,
    Protocol,
    Dns,
}

async fn measure(n: &Node, mode: Probe) -> Value {
    let start = std::time::Instant::now();
    let use_protocol =
        matches!(mode, Probe::Protocol) || matches!(n.kind.as_str(), "tsubasa" | "hysteria2");
    let dns = matches!(mode, Probe::Dns);
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        if dns {
            policy::probe_dns(n).await
        } else if use_protocol {
            n.dial("example.com", 443).await.map(drop)
        } else {
            tokio::net::TcpStream::connect(&n.server)
                .await
                .map(drop)
                .map_err(|error| nodes::io_failure(&error))
        }
    })
    .await
    .unwrap_or(Err("probe timeout"));
    let ok = result.is_ok();
    let method = if dns {
        "DNS"
    } else if use_protocol {
        "协议"
    } else {
        "TCP"
    };
    json!({"name":n.name,"transport":n.kind,"ok":ok,"method":method,
        "timeout":matches!(result, Err("probe timeout" | "dial timeout" | "handshake timeout" | "DNS timeout")),
        "error":result.err(),"rtt_ms":if ok{Some(start.elapsed().as_millis().max(1))}else{None}})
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
        .get(index)
        .cloned()
        .ok_or(Code::NOT_FOUND)?;
    let _permit = LIMIT.try_acquire().map_err(|_| Code::TOO_MANY_REQUESTS)?;
    let mode = match q.get("payload").map(String::as_str) {
        Some("dns") => Probe::Dns,
        Some(_) => return Err(Code::BAD_REQUEST),
        None if q.get("protocol").is_some_and(|value| value == "true") => Probe::Protocol,
        None => Probe::Default,
    };
    Ok(Json(measure(&node, mode).await))
}

async fn list(Shared(a): Shared<App>) -> Json<Value> {
    let nodes = a.state.read().await.nodes.clone();
    let mut tasks = tokio::task::JoinSet::new();
    let mut out = vec![Value::Null; nodes.len()];
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    for (i, n) in nodes.into_iter().enumerate() {
        let permits = permits.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire().await.unwrap();
            let mut item = measure(&n, Probe::Default).await;
            item["server"] = json!(n.server);
            if item["ok"] == false {
                item["rtt_ms"] = json!(0);
            }
            (i, item)
        });
    }
    while let Some(Ok((i, v))) = tasks.join_next().await {
        out[i] = v
    }
    Json(Value::Array(out))
}
async fn switch(Shared(a): Shared<App>, Query(q): Query<HashMap<String, String>>) -> Code {
    let Some(name) = q.get("exit") else {
        return Code::BAD_REQUEST;
    };
    if q.contains_key("lane") {
        return Code::NOT_IMPLEMENTED;
    }
    let mut s = a.state.write().await;
    if !s.nodes.iter().any(|n| n.name == *name) {
        return Code::NOT_FOUND;
    }
    if a.tun && s.nodes.iter().any(|n| n.name == *name && !n.udp_capable()) {
        return Code::NOT_IMPLEMENTED;
    }
    s.active = name.clone();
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
        "active_valid": s.current().is_some(),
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
        let same_source = |n: &&Arc<Node>| n.source_name == current.source_name;
        if let Some(node) = nodes
            .iter()
            .filter(same_source)
            .find(|n| {
                n.kind == current.kind && n.server == current.server && n.name == current.name
            })
            .or_else(|| {
                nodes
                    .iter()
                    .filter(same_source)
                    .find(|n| n.kind == current.kind && n.server == current.server)
            })
        {
            return node.name.clone();
        }
        if !current.source_name.is_empty() && state.nodes.iter().filter(same_source).count() == 1 {
            let mut candidates = nodes.iter().filter(same_source);
            if let Some(node) = candidates.next()
                && candidates.next().is_none()
            {
                return node.name.clone();
            }
        }
    }
    nodes[0].name.clone()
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
            return Err(Code::BAD_GATEWAY);
        }
    };
    s.active = refreshed_active(&s, &nodes);
    s.subscription = url;
    s.nodes = nodes;
    s.refresh_result = Some("success");
    s.updated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    Ok(format!("{} nodes from the subscription", s.nodes.len()))
}
pub async fn run(listener: TcpListener, a: App) -> std::io::Result<()> {
    let router = Router::new()
        .route("/", get(status))
        .route("/status", get(status))
        .route("/healthz", get(|| async { "ok" }))
        .route("/config/fields", get(fields))
        .route("/nodes", get(list))
        .route("/probe", get(probe))
        .route("/switch", post(switch))
        .route("/subscription", get(subscription).post(reload))
        .route(
            "/connections",
            get(|Shared(a): Shared<App>| async move {
                Json(
                    a.connections
                        .lock()
                        .unwrap()
                        .values()
                        .map(|(_, entry)| entry.clone())
                        .collect::<Vec<_>>(),
                )
            }),
        )
        .route(
            "/logs",
            get(|| async { Json(json!({"lines":[],"last":0})) }),
        )
        .route("/names", get(|| async { Json(json!({"enabled":false})) }))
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let tcp = measure(&nodes[0], Probe::Default).await;
        assert_eq!(tcp["ok"], true);
        assert!(tcp["error"].is_null());
        let protocol = measure(&nodes[0], Probe::Protocol).await;
        assert_eq!(protocol["ok"], false);
        assert_eq!(protocol["error"], "proxy authentication failed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_refresh_and_duplicate_reorder_preserve_selection() {
        let first = "tsubasa://fixture@127.0.0.1:15100#shared".to_owned();
        let second = "tsubasa://fixture@127.0.0.1:15200#shared".to_owned();
        let original = nodes::parse(&[first.clone(), second.clone()]).unwrap();
        let reversed = nodes::parse(&[second, first]).unwrap();
        let app = Arc::new(Kernel {
            policy: None,
            egress: Default::default(),
            connections: Default::default(),
            total_connections: 0.into(),
            refreshing: Default::default(),
            state: RwLock::new(State {
                active: original[1].name.clone(),
                nodes: original,
                subscription: String::new(),
                updated: String::new(),
                refresh_result: None,
            }),
            up: 0.into(),
            down: 0.into(),
            listen: "127.0.0.1:19360".parse().unwrap(),
            control: "127.0.0.1:19361".parse().unwrap(),
            tun: false,
            allow_insecure_node_tls: false,
            stop: Default::default(),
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
        state.nodes = nodes::parse(&[a.clone(), b.clone()]).unwrap();
        state.active = state.nodes[1].name.clone();
        let reordered = nodes::parse(&[b, a]).unwrap();
        assert_eq!(refreshed_active(&state, &reordered), reordered[0].name);
        assert!(state.updated.is_empty());
    }
}
