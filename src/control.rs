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
    let servers=s.nodes.iter().map(|n|json!({"name":n.name,"connections":connections.values().filter(|c|c["exit"]==n.name).count(),"in_use":n.name==s.active,"lanes":[],"rtt_ms":null})).collect::<Vec<_>>();
    Json(
        json!({"version":concat!("tsu-lab-",env!("CARGO_PKG_VERSION")),"active":s.active,"exits":s.nodes.iter().map(|n|&n.name).collect::<Vec<_>>(),"servers":servers,"paths":[],"lanes":[],"stats":{"bytes_up":a.up.load(Relaxed),"bytes_down":a.down.load(Relaxed)},"protocol":s.current().map(|n|n.kind.clone())}),
    )
}
async fn fields(Shared(a): Shared<App>) -> Json<Value> {
    let s = a.state.read().await;
    Json(
        json!({"mode":if a.tun{"adapter"}else{"proxy"},"active":s.active,"socks_listen":a.listen,"nodes":s.nodes.iter().map(|n|&n.name).collect::<Vec<_>>(),"lanes":{},"names_enabled":false}),
    )
}
async fn list(Shared(a): Shared<App>) -> Json<Value> {
    let nodes = a.state.read().await.nodes.clone();
    let mut tasks = tokio::task::JoinSet::new();
    let mut out = vec![Value::Null; nodes.len()];
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    for (i, n) in nodes.into_iter().enumerate() {
        let permits = permits.clone();
        tasks.spawn(async move{
   let _p=permits.acquire().await.unwrap();
   let start=std::time::Instant::now();
   let udp=matches!(n.kind.as_str(),"tsubasa"|"hysteria2");
   let ok=tokio::time::timeout(Duration::from_secs(3),async{
    if udp{n.dial("example.com",443).await.is_ok()}else{tokio::net::TcpStream::connect(&n.server).await.is_ok()}
   }).await.unwrap_or(false);
   (i,json!({"name":n.name,"server":n.server,"transport":n.kind,"ok":ok,"rtt_ms":if ok{start.elapsed().as_millis().max(1)}else{0}}))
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
    s.active = name.clone();
    Code::OK
}
async fn subscription(Shared(a): Shared<App>) -> Json<Value> {
    let s = a.state.read().await;
    let configured = !s.subscription.is_empty();
    Json(
        json!({"url":if configured{"configured"}else{""},"nodes":if configured{s.nodes.len()}else{0},"updated":s.updated}),
    )
}
async fn reload(Shared(a): Shared<App>, body: String) -> std::result::Result<String, Code> {
    if a.tun {
        return Err(Code::CONFLICT);
    }
    let url = if body.trim().is_empty() {
        a.state.read().await.subscription.clone()
    } else {
        body.trim().to_owned()
    };
    let nodes = fetch(&url).await.map_err(|_| Code::BAD_GATEWAY)?;
    let mut s = a.state.write().await;
    if !nodes.iter().any(|n| n.name == s.active) {
        s.active = nodes[0].name.clone()
    }
    s.subscription = url;
    s.nodes = nodes;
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
                        .cloned()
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
