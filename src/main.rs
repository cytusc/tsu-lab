mod control;
mod direct;
mod fec;
mod inbound;
mod managed;
mod nodes;
mod policy;
#[cfg(test)]
mod tests;
mod trojan;
mod tsu;
mod udp;
use nodes::Node;
use std::{
    borrow::Cow,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};
use tokio::{net::TcpListener, sync::RwLock};
use toml_edit::DocumentMut;
type Result<T> = std::result::Result<T, &'static str>;
type App = Arc<Kernel>;
enum RouteDecision<'a> {
    Direct,
    Block,
    Node {
        node: Arc<Node>,
        host: Cow<'a, str>,
        lane: Option<String>,
    },
}

#[derive(Default)]
struct RuntimeLog {
    next: u64,
    lines: std::collections::VecDeque<(u64, String)>,
}

impl RuntimeLog {
    fn push(&mut self, text: String) {
        if self.lines.len() == 400 {
            self.lines.pop_front();
        }
        self.next += 1;
        self.lines.push_back((self.next, text));
    }
}

#[derive(Clone, serde::Serialize)]
struct Connection {
    proto: &'static str,
    local: SocketAddr,
    remote: String,
    domain: Option<String>,
    app: &'static str,
    pid: Option<u32>,
    exit: String,
    lane: Option<String>,
}

struct Kernel {
    policy: Option<Arc<policy::Policy>>,
    egress: std::sync::RwLock<Option<direct::Egress>>,
    connections: std::sync::Mutex<std::collections::HashMap<SocketAddr, (Arc<Node>, Connection)>>,
    total_connections: AtomicU64,
    refreshing: tokio::sync::Mutex<()>,
    probe_refresh: tokio::sync::Mutex<()>,
    state: RwLock<State>,
    up: AtomicU64,
    down: AtomicU64,
    listen: SocketAddr,
    control: SocketAddr,
    tun: bool,
    allow_insecure_node_tls: bool,
    stop: tun2proxy::CancellationToken,
    lane_overrides: std::sync::RwLock<std::collections::HashMap<String, String>>,
    probe_rtt: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    logs: std::sync::Mutex<RuntimeLog>,
}
struct State {
    nodes: Vec<Arc<Node>>,
    index: std::collections::HashMap<String, usize>,
    active: String,
    subscription: String,
    updated: String,
    refresh_result: Option<&'static str>,
}
impl State {
    fn new(nodes: Vec<Arc<Node>>, active: String, subscription: String) -> Self {
        let mut state = Self {
            nodes: Vec::new(),
            index: std::collections::HashMap::new(),
            active,
            subscription,
            updated: String::new(),
            refresh_result: None,
        };
        state.set_nodes(nodes);
        state
    }
    fn set_nodes(&mut self, nodes: Vec<Arc<Node>>) {
        self.nodes = nodes;
        self.index.clear();
        self.index.reserve(self.nodes.len());
        for (i, node) in self.nodes.iter().enumerate() {
            self.index.insert(node.name.clone(), i);
        }
    }
    fn take_nodes(&mut self) -> Vec<Arc<Node>> {
        self.index.clear();
        std::mem::take(&mut self.nodes)
    }
    fn node(&self, name: &str) -> Option<Arc<Node>> {
        self.index
            .get(name)
            .and_then(|&i| self.nodes.get(i))
            .cloned()
    }
    fn has_node(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }
    fn is_direct(&self) -> bool {
        self.active == "direct"
    }
    fn active_valid(&self) -> bool {
        self.is_direct() || self.has_node(&self.active)
    }
    fn current(&self) -> Option<Arc<Node>> {
        if self.is_direct() {
            None
        } else {
            self.node(&self.active)
        }
    }
}
impl Kernel {
    fn lane_exit(&self, lane: &str) -> Option<String> {
        let policy = self.policy.as_ref()?;
        let configured = policy.lanes().get(lane)?;
        Some(
            self.lane_overrides
                .read()
                .unwrap()
                .get(lane)
                .cloned()
                .unwrap_or_else(|| configured.clone()),
        )
    }
    fn log(&self, text: impl Into<String>) {
        self.logs.lock().unwrap().push(text.into());
    }
    fn logs_since(&self, since: u64) -> serde_json::Value {
        let logs = self.logs.lock().unwrap();
        let lines = logs
            .lines
            .iter()
            .filter(|(id, _)| *id > since)
            .map(|(_, text)| serde_json::json!({"text": text}))
            .collect::<Vec<_>>();
        serde_json::json!({"last": logs.next, "lines": lines})
    }
    fn note_rtt(&self, name: &str, ms: u64) {
        self.probe_rtt
            .lock()
            .unwrap()
            .insert(name.to_owned(), ms.max(1));
    }
    async fn route<'a>(&self, host: &'a str, _port: u16) -> RouteDecision<'a> {
        let Some(policy) = self.policy.as_ref() else {
            let state = self.state.read().await;
            if state.is_direct() {
                return RouteDecision::Direct;
            }
            return match state.current() {
                Some(node) => RouteDecision::Node {
                    node,
                    host: Cow::Borrowed(host),
                    lane: None,
                },
                None => RouteDecision::Block,
            };
        };
        match policy.decide_way(host, true).await {
            policy::Way::Direct => RouteDecision::Direct,
            policy::Way::Block => RouteDecision::Block,
            policy::Way::Proxy => {
                let state = self.state.read().await;
                if state.is_direct() {
                    return RouteDecision::Direct;
                }
                let node = state.current();
                drop(state);
                match node {
                    Some(node) => RouteDecision::Node {
                        host: resolve_tunnel(policy, &node, host).await,
                        node,
                        lane: None,
                    },
                    None => RouteDecision::Block,
                }
            }
            policy::Way::Lane(lane) => {
                let node = match self.lane_exit(&lane) {
                    Some(exit) => self.state.read().await.node(&exit),
                    None => None,
                };
                match node {
                    Some(node) => RouteDecision::Node {
                        host: resolve_tunnel(policy, &node, host).await,
                        node,
                        lane: Some(lane),
                    },
                    None => RouteDecision::Block,
                }
            }
        }
    }
}

async fn resolve_tunnel<'a>(
    policy: &policy::Policy,
    node: &Arc<Node>,
    host: &'a str,
) -> Cow<'a, str> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Cow::Borrowed(host);
    }
    if node.remote_dns() {
        // Native protocols resolve on the proxy server (mihomo/sing-box
        // behavior). Local tunnel DNS would add a blocking DNS round trip
        // through the node before every new domain; names_auto already
        // records domestic answers for the names view.
        return Cow::Borrowed(host);
    }
    match policy.resolve_tunnel(node, host).await {
        Some(ips) => match ips.first() {
            Some(ip) => Cow::Owned(ip.to_string()),
            None => Cow::Borrowed(host),
        },
        None => Cow::Borrowed(host),
    }
}

fn subscription_url(address: &str) -> Result<url::Url> {
    let url = url::Url::parse(address).map_err(|_| "invalid subscription URL")?;
    if url.scheme() != "https"
        && !(url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return Err("subscription requires HTTPS or loopback");
    }
    Ok(url)
}

async fn fetch(address: &str, allow_insecure_node_tls: bool) -> Result<Vec<Arc<Node>>> {
    let url = subscription_url(address)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(18))
        .build()
        .map_err(|_| "HTTP initialization failed")?;
    let mut res = client
        .get(url)
        .header("User-Agent", concat!("tsu-lab/", env!("CARGO_PKG_VERSION")))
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
    nodes::parse_subscription(
        std::str::from_utf8(&data).map_err(|_| "invalid subscription")?,
        allow_insecure_node_tls,
    )
}
async fn launch() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut path = PathBuf::from("yamabiko.toml");
    let mut supervised = false;
    let mut check = false;
    let mut preflight = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--inspect-nodes" | "--split-mihomo") => return nodes::inspect(),
            Some("-version" | "--version") => {
                print_version();
                return Ok(());
            }
            Some("-h" | "--help") => {
                print_help();
                return Ok(());
            }
            Some("-config" | "--config") => path = args.next().ok_or("missing path")?.into(),
            Some("--check") => check = true,
            Some("--supervised") => supervised = true,
            Some("--managed-preflight") => preflight = true,
            Some("--managed-released") => return managed::Plan::released().await,
            _ => return Err("invalid argument; see --help"),
        }
    }
    let text = std::fs::read_to_string(&path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => "configuration file not found; see --config FILE",
        std::io::ErrorKind::PermissionDenied => "permission denied reading configuration file",
        _ => "cannot read configuration file as UTF-8",
    })?;
    let doc = text
        .trim_start_matches('\u{feff}')
        .parse::<DocumentMut>()
        .map_err(|_| "bad TOML")?;
    let get = |k: &'static str| -> Result<&str> {
        doc.get(k)
            .map(|v| v.as_str().ok_or(k))
            .transpose()
            .map(|v| v.unwrap_or(""))
    };
    let endpoint = |k: &'static str, default: &str| -> Result<SocketAddr> {
        let value = get(k)?;
        let addr: SocketAddr = if value.is_empty() { default } else { value }
            .parse()
            .map_err(|_| "bad endpoint")?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("use a loopback address and nonzero port");
        }
        Ok(addr)
    };
    let control = endpoint("control", "127.0.0.1:19361")?;
    let listen = endpoint("socks-listen", "127.0.0.1:19360")?;
    if control == listen {
        return Err("control and socks-listen must use different endpoints");
    }
    let tun = match get("mode")? {
        "" | "proxy" => false,
        "adapter" => true,
        _ => return Err("invalid mode"),
    };
    let managed = doc.contains_key("managed-adapter");
    if (managed && (!tun || doc["managed-adapter"].as_bool() != Some(true)))
        || (preflight && !managed)
    {
        return Err("invalid managed adapter configuration");
    }
    let active = get("active")?;
    let tun_name = get("tun")?;
    let mtu = if tun {
        doc.get("tun-mtu")
            .map(|v| {
                v.as_integer()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n >= 1280)
                    .ok_or("invalid TUN MTU")
            })
            .transpose()?
            .unwrap_or(1380)
    } else {
        1380
    };
    let subscription_table = doc
        .get("subscription")
        .map(|s| s.as_table_like().ok_or("subscription must be a table"))
        .transpose()?;
    let configured_url = subscription_table
        .and_then(|s| s.get("url"))
        .map(|v| v.as_str().ok_or("subscription URL must be a string"))
        .transpose()?
        .unwrap_or("");
    let subscription =
        std::env::var("TSULAB_SUBSCRIPTION").unwrap_or_else(|_| configured_url.to_owned());
    let allow_insecure_node_tls = subscription_table
        .and_then(|s| s.get("allow-insecure-node-tls"))
        .map(|v| {
            v.as_bool()
                .ok_or("allow-insecure-node-tls must be a boolean")
        })
        .transpose()?
        .unwrap_or(false);
    if managed && !subscription.is_empty() {
        return Err("managed TUN requires projected nodes");
    }
    let mut nodes = if !subscription.is_empty() {
        if check {
            subscription_url(&subscription)?;
            println!(
                "tsu-lab configuration checked offline. Subscription nodes and active name are checked at startup."
            );
            return Ok(());
        }
        fetch(&subscription, allow_insecure_node_tls).await?
    } else {
        let entries = doc
            .get("nodes")
            .and_then(|s| s.as_array())
            .ok_or("no nodes")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("invalid node"))
            .collect::<Result<Vec<_>>>()?;
        if let Some(names) = doc.get("managed-names") {
            let names = names
                .as_array()
                .ok_or("invalid names")?
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or("invalid name"))
                .collect::<Result<Vec<_>>>()?;
            nodes::managed(&entries, &names)?
        } else {
            nodes::parse(&entries)?
        }
    };
    if managed {
        let is_ipv6 = |node: &Arc<Node>| node.server.parse::<std::net::SocketAddrV6>().is_ok();
        if nodes
            .iter()
            .any(|node| node.name == active && is_ipv6(node))
        {
            return Err("managed TUN active node requires an IPv4 endpoint");
        }
        // TSUI probes by position in the original projected list.
        for (index, node) in nodes.iter_mut().enumerate() {
            Arc::get_mut(node).ok_or("shared node")?.managed_index = Some(index);
        }
        nodes.retain(|node| !is_ipv6(node));
        if nodes.is_empty() {
            return Err("managed TUN has no IPv4-capable nodes");
        }
    }
    let active = if active.is_empty() {
        nodes[0].name.clone()
    } else {
        active.to_owned()
    };
    let mut state = State::new(nodes, active, subscription);
    if !state.active_valid() {
        return Err("unknown active node");
    }
    let config_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let list_dir = if config_dir.join("fetched").is_dir() {
        config_dir.clone()
    } else {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
            .filter(|p| p.join("fetched").is_dir())
            .unwrap_or(config_dir)
    };
    let needs_pin = tun && !check && !preflight;
    let needs_environment = managed && !check && !preflight;
    if managed && !check && !preflight {
        // TSUI sends the byte only after assigning the child to its Job.
        use std::io::Read;
        let mut permit = [0];
        if !supervised || std::io::stdin().read_exact(&mut permit).is_err() || permit != [1] {
            return Err("managed TUN requires host supervision");
        }
    }
    let (policy_result, pin_result, environment_result) = if needs_pin {
        let active = state.active.clone();
        let lanes: Vec<String> = doc
            .get("lanes")
            .and_then(|item| item.as_table_like())
            .map(|table| {
                table
                    .iter()
                    .filter_map(|(_, value)| value.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let policy_doc = doc.clone();
        let policy_dir = list_dir.clone();
        let load_policy = async move {
            tokio::task::spawn_blocking(move || policy::Policy::load(&policy_doc, &[], &policy_dir))
                .await
                .map_err(|_| "policy load failed")?
        };
        let pin = nodes::pin_nodes(state.take_nodes(), |node| {
            !managed || node.name == active || lanes.iter().any(|name| name == &node.name)
        });
        let environment = async {
            if needs_environment {
                Some(managed::Plan::check_environment(&tun_name, &doc).await)
            } else {
                None
            }
        };
        let (policy_result, pin_result, environment_result) =
            tokio::join!(load_policy, pin, environment);
        (policy_result, Some(pin_result), environment_result)
    } else {
        (
            policy::Policy::load(&doc, &state.nodes, &list_dir),
            None,
            None,
        )
    };
    let policy = Arc::new(policy_result?);
    if let Some(pinned) = pin_result {
        state.set_nodes(pinned?);
    }
    if !check
        && !preflight
        && let Some(node) = state.current()
    {
        tokio::spawn(async move { node.warm_protocol().await });
    }
    let plan = if managed && !check {
        let plan = if preflight {
            managed::Plan::preflight(tun_name, &state, &doc, &policy)?
        } else {
            managed::Plan::new(tun_name, &state, &doc, &policy)?
        };
        if preflight {
            plan.apply("check").await?;
            return Ok(());
        }
        match environment_result {
            Some(result) => result?,
            None => plan.apply("create").await?,
        }
        Some(plan)
    } else {
        None
    };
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
        policy: Some(policy.clone()),
        egress: std::sync::RwLock::new(if tun && !managed {
            direct::before_tun()
        } else {
            None
        }),
        connections: Default::default(),
        total_connections: 0.into(),
        refreshing: Default::default(),
        probe_refresh: Default::default(),
        state: RwLock::new(state),
        listen,
        control,
        tun,
        allow_insecure_node_tls,
        stop: stop.clone(),
        up: 0.into(),
        down: 0.into(),
        lane_overrides: Default::default(),
        probe_rtt: Default::default(),
        logs: Default::default(),
    });
    {
        let state = app.state.read().await;
        app.log(format!(
            "TsuLab {} 启动（{} 模式，{} 个节点，当前出口 {}）",
            env!("CARGO_PKG_VERSION"),
            if tun { "TUN" } else { "代理" },
            state.nodes.len(),
            state.active
        ));
    }
    let probe_app = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = probe_app.stop.cancelled() => break,
                _ = tick.tick() => {
                    let node = probe_app.state.read().await.current();
                    if let Some(node) = node {
                        let _ = control::background_probe(&probe_app, &node).await;
                    }
                }
            }
        }
    });
    let adapter_stop = tun2proxy::CancellationToken::new();
    let mut adapter = if tun {
        let mut options = tun2proxy::Args::default();
        options
            .setup(!managed)
            .ipv6_enabled(matches!(
                policy.ipv6,
                Some(policy::Way::Proxy | policy::Way::Block)
            ))
            .proxy(
                format!("socks5://{listen}")
                    .parse()
                    .map_err(|_| "bad proxy")?,
            )
            .dns(tun2proxy::ArgDns::Virtual);
        options.dns_addr = policy
            .dns()
            .first()
            .map(|ip| std::net::IpAddr::V4(*ip))
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)));
        if !managed && policy.domestic && policy.names_auto {
            for server in policy::DOMESTIC_DNS {
                options.bypass(
                    format!("{server}/32")
                        .parse()
                        .map_err(|_| "invalid DNS bypass")?,
                );
            }
        }
        if let Some(plan) = &plan {
            options.tun(plan.name.clone());
        } else if !tun_name.is_empty() {
            options.tun(tun_name.to_owned());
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
        Some(tokio::spawn(tun2proxy::general_run_async(
            options,
            mtu,
            false,
            adapter_stop.clone(),
        )))
    } else {
        None
    };
    let mut network = if let (Some(plan), Some(task)) = (&plan, adapter.as_mut()) {
        let setup = tokio::select! {
            result = plan.start() => result,
            _ = task => {
                adapter = None;
                Err("adapter stopped before network readiness")
            }
        };
        match setup {
            Ok(network) => {
                *app.egress.write().unwrap() = Some(network.egress);
                Some(network)
            }
            Err(error) => {
                adapter_stop.cancel();
                if let Some(task) = adapter {
                    let _ = task.await;
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    println!("control {control}, SOCKS5/CONNECT {listen}");
    let result = tokio::select! {
        signal = tokio::signal::ctrl_c() => signal.map_err(|_| "cannot listen for Ctrl+C"),
        _ = stop.cancelled() => Ok(()),
        _ = async {
            if let Some(network) = network.as_mut() {
                let _ = network.exited().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            network = None;
            Err("managed network helper exited")
        },
        _ = inbound::run(listener, app.clone()) => Err("inbound stopped"),
        _ = control::run(api, app.clone()) => Err("control stopped"),
        _ = async {
            if let Some(task) = adapter.as_mut() {
                let _ = task.await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            adapter = None;
            Err("adapter stopped")
        },
    };
    let cleanup = if let Some(network) = network.as_mut() {
        network.stop().await
    } else {
        Ok(())
    };
    stop.cancel();
    adapter_stop.cancel();
    if let Some(t) = adapter {
        let _ = t.await;
    }
    result.and(cleanup)
}
fn print_version() {
    println!("tsu-lab {} (Rust)", env!("CARGO_PKG_VERSION"));
}

fn print_help() {
    println!(
        "Usage: tsu-lab [--config FILE] [--check]\n       tsu-lab --version\n\n-h, --help             Show this help\n-config, --config FILE  Configuration path relative to the working directory\n                        (default: yamabiko.toml)\n-version, --version    Show the client version\n--check                Check local configuration offline; subscription nodes\n                        and their active name are checked at startup"
    );
}

/// CLI-only commands do not need a Tokio runtime or any thread pool.
fn fast_cli() -> Option<Result<()>> {
    match std::env::args_os().nth(1)?.to_str()? {
        "--inspect-nodes" | "--split-mihomo" => Some(nodes::inspect()),
        "-version" | "--version" => {
            print_version();
            Some(Ok(()))
        }
        "-h" | "--help" => {
            print_help();
            Some(Ok(()))
        }
        _ => None,
    }
}

fn wants_check() -> bool {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-config" | "--config") => {
                args.next();
            }
            Some("--check") => return true,
            _ => {}
        }
    }
    false
}

fn main() {
    if let Some(result) = fast_cli() {
        if let Err(msg) = result {
            eprintln!("tsu-lab: {msg}");
            std::process::exit(1)
        }
        return;
    }
    let result = if wants_check() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(launch())
    } else {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(launch())
    };
    if let Err(msg) = result {
        eprintln!("tsu-lab: {msg}");
        std::process::exit(1)
    }
}
