mod control;
mod fec;
mod inbound;
mod nodes;
#[cfg(test)]
mod tests;
mod tsu;
use nodes::Node;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};
use tokio::{net::TcpListener, sync::RwLock};
use toml_edit::DocumentMut;
type Result<T> = std::result::Result<T, &'static str>;
type App = Arc<Kernel>;
struct Kernel {
    connections: std::sync::Mutex<std::collections::HashMap<SocketAddr, serde_json::Value>>,
    state: RwLock<State>,
    up: AtomicU64,
    down: AtomicU64,
    listen: SocketAddr,
    control: SocketAddr,
    tun: bool,
    stop: tun2proxy::CancellationToken,
}
struct State {
    nodes: Vec<Arc<Node>>,
    active: String,
    subscription: String,
    updated: String,
}
impl State {
    fn current(&self) -> Option<Arc<Node>> {
        self.nodes.iter().find(|n| n.name == self.active).cloned()
    }
}
async fn fetch(address: &str) -> Result<Vec<Arc<Node>>> {
    let url = url::Url::parse(address).map_err(|_| "invalid subscription URL")?;
    if url.scheme() != "https"
        && !(url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return Err("subscription requires HTTPS or loopback");
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(18))
        .build()
        .map_err(|_| "HTTP initialization failed")?;
    let mut res = client
        .get(url)
        .header("User-Agent", "tsu-lab/0.1")
        .send()
        .await
        .map_err(|_| "subscription fetch failed")?;
    if !res.status().is_success() {
        return Err("subscription HTTP error");
    }
    let mut data = Vec::new();
    while let Some(part) = res.chunk().await.map_err(|_| "subscription read failed")? {
        if data.len() + part.len() > 4 * 1024 * 1024 {
            return Err("subscription too large");
        }
        data.extend_from_slice(&part)
    }
    nodes::parse(&nodes::links(
        std::str::from_utf8(&data).map_err(|_| "invalid subscription")?,
    )?)
}
async fn launch() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut path = PathBuf::from("yamabiko.toml");
    let mut check = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-version" | "--version") => {
                println!("tsu-lab {} (Rust)", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("-config" | "--config") => path = args.next().ok_or("missing path")?.into(),
            Some("--check") => check = true,
            _ => return Err("usage: tsu-lab -config FILE [--check] | -version"),
        }
    }
    let text = std::fs::read_to_string(&path).map_err(|_| "cannot read config")?;
    let doc = text
        .trim_start_matches('\u{feff}')
        .parse::<DocumentMut>()
        .map_err(|_| "bad TOML")?;
    let get = |k: &str| doc.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let endpoint = |k: &str, default: &str| -> Result<SocketAddr> {
        let addr: SocketAddr = if get(k).is_empty() { default } else { get(k) }
            .parse()
            .map_err(|_| "bad endpoint")?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("use a loopback address and nonzero port");
        }
        Ok(addr)
    };
    let control = endpoint("control", "127.0.0.1:19361")?;
    let listen = endpoint("socks-listen", "127.0.0.1:19360")?;
    let tun = get("mode") == "adapter";
    let subscription = std::env::var("TSULAB_SUBSCRIPTION").unwrap_or_else(|_| {
        doc.get("subscription")
            .and_then(|s| s.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned()
    });
    let nodes = if !subscription.is_empty() {
        fetch(&subscription).await?
    } else {
        let entries = doc
            .get("nodes")
            .and_then(|s| s.as_array())
            .ok_or("no nodes")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("invalid node"))
            .collect::<Result<Vec<_>>>()?;
        nodes::parse(&entries)?
    };
    let active = if get("active").is_empty() {
        nodes[0].name.clone()
    } else {
        get("active").to_owned()
    };
    let state = State {
        nodes,
        active,
        subscription,
        updated: String::new(),
    };
    if state.current().is_none() {
        return Err("unknown active node");
    }
    let mut counts = std::collections::BTreeMap::new();
    for n in &state.nodes {
        *counts.entry(&n.kind).or_insert(0) += 1;
    }
    println!("tsu-lab nodes {:?}", counts);
    if check {
        return Ok(());
    }
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|_| "SOCKS bind failed")?;
    let api = TcpListener::bind(control)
        .await
        .map_err(|_| "control bind failed")?;
    let stop = tun2proxy::CancellationToken::new();
    let app = Arc::new(Kernel {
        connections: Default::default(),
        state: RwLock::new(state),
        listen,
        control,
        tun,
        stop: stop.clone(),
        up: 0.into(),
        down: 0.into(),
    });
    let mut adapter = if tun {
        let mut options = tun2proxy::Args::default();
        options
            .setup(true)
            .proxy(
                format!("socks5://{listen}")
                    .parse()
                    .map_err(|_| "bad proxy")?,
            )
            .dns(tun2proxy::ArgDns::Virtual);
        if !get("tun").is_empty() {
            options.tun(get("tun").to_owned());
        }
        for n in &app.state.read().await.nodes {
            let addr: SocketAddr = n.server.parse().map_err(
                |_| "adapter mode needs IP-literal node endpoints to prevent routing loops",
            )?;
            options.bypass(
                format!("{}/{}", addr.ip(), if addr.is_ipv4() { 32 } else { 128 })
                    .parse()
                    .map_err(|_| "invalid bypass")?,
            );
        }
        let mtu = u16::try_from(
            doc.get("tun-mtu")
                .and_then(|v| v.as_integer())
                .unwrap_or(1380),
        )
        .ok()
        .filter(|n| *n >= 1280)
        .ok_or("invalid TUN MTU")?;
        Some(tokio::spawn(tun2proxy::general_run_async(
            options,
            mtu,
            false,
            stop.clone(),
        )))
    } else {
        None
    };
    println!("control {control}, SOCKS5/CONNECT {listen}");
    let result = tokio::select! {
     _=tokio::signal::ctrl_c()=>Ok(()),
     _=stop.cancelled()=>Ok(()),
     _=inbound::run(listener,app.clone())=>Err("inbound stopped"),
     _=control::run(api,app.clone())=>Err("control stopped"),
     _=async{if let Some(t)=adapter.as_mut(){let _=t.await;}else{std::future::pending::<()>().await}}=>return Err("adapter stopped"),
    };
    stop.cancel();
    if let Some(t) = adapter {
        let _ = t.await;
    }
    result
}
#[tokio::main]
async fn main() {
    if let Err(msg) = launch().await {
        eprintln!("tsu-lab: {msg}");
        std::process::exit(1)
    }
}
