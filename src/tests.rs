use crate::nodes::{links, parse, parse_subscription};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::json;

#[tokio::test]
async fn mixed_subscription_with_banner_and_anonymous_socks() {
    let body = "流量说明\ninvalid\nsocks5://127.0.0.1:1080#local\nsocks://[::1]:1081#v6";
    for source in [body.to_owned(), STANDARD.encode(body)] {
        let nodes = parse_subscription(&source, false).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind, "socks5");
        assert_eq!(nodes[1].server, "[::1]:1081");
    }
    for uri in ["socks://:pass@localhost:1080", "trojan://localhost:443"] {
        assert!(parse(&[uri.to_owned()]).is_err());
    }
    let yaml = "note: |\n  socks5://localhost:9999\nproxies:\n  - {name: test, type: socks5, server: localhost, port: 1080}";
    assert_eq!(parse_subscription(yaml, false).unwrap()[0].name, "test");
}

#[tokio::test]
async fn ipv6_route_modes() {
    use crate::policy::{Policy, Way};
    for (mode, expected) in [
        ("proxy", Way::Proxy),
        ("block", Way::Block),
        ("direct", Way::Direct),
    ] {
        let doc = format!("[route]\nipv6 = '{mode}'").parse().unwrap();
        let policy = Policy::load(&doc, &[], std::path::Path::new(".")).unwrap();
        assert_eq!(policy.decide("::1").await, expected);
    }
}

pub(crate) fn direct_kernel() -> crate::Kernel {
    let doc = "[route]\ndirect = ['127.0.0.0/8']\nipv6 = 'direct'"
        .parse()
        .unwrap();
    let policy = crate::policy::Policy::load(&doc, &[], std::path::Path::new(".")).unwrap();
    crate::Kernel {
        policy: Some(std::sync::Arc::new(policy)),
        egress: Default::default(),
        connections: Default::default(),
        total_connections: 0.into(),
        refreshing: Default::default(),
        probe_refresh: Default::default(),
        state: tokio::sync::RwLock::new(crate::State::new(vec![], String::new(), String::new())),
        up: 0.into(),
        down: 0.into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        control: "127.0.0.1:0".parse().unwrap(),
        tun: false,
        allow_insecure_node_tls: false,
        stop: Default::default(),
        lane_overrides: Default::default(),
        probe_rtt: Default::default(),
        logs: Default::default(),
    }
}

#[tokio::test]
async fn direct_loopback_without_managed_interface() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    let mut app = direct_kernel();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for host in ["127.0.0.1", "::1"] {
            assert!(matches!(
                app.route(host, 80).await,
                crate::RouteDecision::Direct
            ));
            let listener = TcpListener::bind((host, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut tcp = crate::direct::tcp(&app, host, port).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            tcp.write_u8(42).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            let echo = UdpSocket::bind((host, 0)).await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let udp = crate::direct::udp(&app, host, port).await.unwrap();
            udp.send(b"ok").await.unwrap();
            let mut buf = [0; 2];
            let (_, src) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");
            echo.send_to(b"hi", src).await.unwrap();
            udp.recv(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi");
        }
    })
    .await
    .unwrap();
    app.tun = true;
    assert!(crate::direct::udp(&app, "127.0.0.1", 53).await.is_err());
}

#[tokio::test]
async fn active_direct_routes_default_but_preserves_block_and_lane_rules() {
    let nodes = parse(&["socks5://127.0.0.1:1080#fixture".to_owned()]).unwrap();
    let mut app = direct_kernel();
    app.state = tokio::sync::RwLock::new(crate::State::new(
        nodes.clone(),
        "direct".into(),
        String::new(),
    ));
    assert!(app.state.read().await.active_valid());
    assert!(app.state.read().await.current().is_none());
    app.policy = None;
    assert!(matches!(
        app.route("192.0.2.1", 80).await,
        crate::RouteDecision::Direct
    ));
    let doc = "[names]\nenabled=false\n[route]\ndomestic='none'\nrules=['suffix,blocked.test,block','suffix,lane.test,work']\n[lanes]\nwork='fixture'".parse().unwrap();
    app.policy = Some(std::sync::Arc::new(
        crate::policy::Policy::load(&doc, &nodes, std::path::Path::new(".")).unwrap(),
    ));
    assert!(matches!(
        app.route("192.0.2.1", 80).await,
        crate::RouteDecision::Direct
    ));
    assert!(matches!(
        app.route("blocked.test", 80).await,
        crate::RouteDecision::Block
    ));
    assert!(matches!(
        app.route("lane.test", 80).await,
        crate::RouteDecision::Node { lane: Some(_), .. }
    ));
    app.state.write().await.active = "missing".into();
    assert!(!app.state.read().await.active_valid());
    assert!(matches!(
        app.route("192.0.2.1", 80).await,
        crate::RouteDecision::Block
    ));
}

#[test]
fn state_index_tracks_replaced_and_taken_nodes() {
    let first = parse(&["socks5://127.0.0.1:1080#one".to_owned()]).unwrap();
    let mut state = crate::State::new(first, "one".into(), String::new());
    assert!(state.has_node("one"));
    assert_eq!(state.current().unwrap().server, "127.0.0.1:1080");
    let second = parse(&["socks5://127.0.0.1:1081#two".to_owned()]).unwrap();
    state.set_nodes(second);
    assert!(!state.has_node("one"));
    assert!(state.node("one").is_none());
    assert_eq!(state.node("two").unwrap().server, "127.0.0.1:1081");
    assert!(state.current().is_none());
    let taken = state.take_nodes();
    assert_eq!(taken.len(), 1);
    assert!(!state.has_node("two"));
    assert!(state.nodes.is_empty());
    state.active = "two".into();
    state.set_nodes(taken);
    assert_eq!(state.current().unwrap().server, "127.0.0.1:1081");
}

#[tokio::test]
async fn managed_aliases_are_checked_and_preserved() {
    let entries = vec![
        "tsubasa://fixture@127.0.0.1:1234#A".to_owned(),
        "trojan://fixture@127.0.0.1:443#A".to_owned(),
    ];
    let aliases = vec!["A".to_owned(), "A [trojan 127.0.0.1:443]".to_owned()];
    let loaded = crate::nodes::managed(&entries, &aliases).unwrap();
    assert_eq!(loaded[1].name, aliases[1]);
    assert!(crate::nodes::managed(&entries, &["A".into(), "A".into()]).is_err());
    assert!(crate::nodes::managed(&entries, &["direct".into(), "A".into()]).is_err());
}

#[tokio::test]
async fn direct_node_label_is_disambiguated_without_changing_identity() {
    let uri = "socks5://127.0.0.1:1080#direct";
    let yaml = "proxies: [{name: direct, type: socks5, server: 127.0.0.1, port: 1080}]";
    let renamed = parse(&[uri.replace("#direct", "#fixture")]).unwrap();
    for loaded in [
        parse(&[uri.to_owned()]).unwrap(),
        parse_subscription(uri, false).unwrap(),
        parse_subscription(yaml, false).unwrap(),
    ] {
        assert_eq!(loaded[0].name, "direct [socks5-1]");
        assert_eq!(loaded[0].source_name, "direct");
        assert_eq!(loaded[0].connection_id, renamed[0].connection_id);
        let mut state = crate::State::new(loaded, "direct".into(), String::new());
        assert!(state.is_direct());
        assert!(state.current().is_none());
        state.active = "direct [socks5-1]".into();
        assert!(!state.is_direct());
        assert!(state.current().is_some());
    }
    let managed = crate::nodes::managed(&[uri.into()], &["direct [socks5-1]".into()]).unwrap();
    assert_eq!(managed[0].source_name, "direct");
    assert_eq!(managed[0].name, "direct [socks5-1]");
}

#[tokio::test]
async fn managed_pinning_resolves_in_order_and_drops_optional_failures() {
    use std::{
        collections::HashMap,
        sync::{Arc, atomic::AtomicUsize},
    };
    let entries = vec![
        "tsubasa://fixture@127.0.0.1:443#A".to_owned(),
        "tsubasa://fixture@localhost:443#B".to_owned(),
        "tsubasa://fixture@missing.invalid:443#C".to_owned(),
        "tsubasa://fixture@localhost:8443#D".to_owned(),
    ];
    let table = Arc::new(HashMap::from([("localhost", "127.0.0.1")]));
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = lookups.clone();
    let pinned = crate::nodes::pin_nodes_with(
        crate::nodes::parse(&entries).unwrap(),
        |node| node.name != "C",
        move |host| {
            let table = table.clone();
            let lookups = counted.clone();
            async move {
                lookups.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                table
                    .get(host.as_str())
                    .ok_or("node DNS failed")?
                    .parse()
                    .map_err(|_| "node DNS failed")
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(lookups.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(
        pinned
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["A", "B", "D"]
    );
    assert_eq!(pinned[0].server, "127.0.0.1:443");
    assert_eq!(pinned[1].server, "127.0.0.1:443");
    assert_eq!(pinned[2].server, "127.0.0.1:8443");
    let Err(error) = crate::nodes::pin_nodes_with(
        crate::nodes::parse(&entries[..3]).unwrap(),
        |_| true,
        |_| async { Err("node DNS failed") },
    )
    .await
    else {
        panic!("required node DNS failure must fail startup");
    };
    assert_eq!(error, "node DNS failed");
}

#[tokio::test]
async fn five_outbounds() {
    let id = "00112233-4455-4677-8899-aabbccddeeff";
    let ws = json!({"ps":"web","add":"example.org","port":"443","net":"ws","tls":"tls","id":id,"aid":"0","scy":"auto","alpn":"http/1.1","path":"/socket","host":"example.org","sni":"example.org"});
    let ss = STANDARD.encode([5u8; 32]);
    let uri = format!(
        "vmess://{}\r\nvless://{id}@example.org:443?security=tls&type=grpc&mode=gun&encryption=none&packetEncoding=xudp&sni=example.org&serviceName=grpc&fp=chrome&alpn=h2#grpc\nhysteria2://fixture%40key@example.org:443?sni=example.org#quic\nss://2022-blake3-aes-256-gcm:{}@example.org:9000#ss\ntsubasa://local%40test@[::1]:15300#tsu",
        STANDARD.encode(ws.to_string()),
        ss.replace('=', "%3D")
    );
    for body in [STANDARD.encode(&uri), URL_SAFE_NO_PAD.encode(&uri), uri] {
        let nodes = parse_subscription(&body, false).unwrap();
        assert_eq!(
            nodes.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(),
            ["vmess", "vless", "hysteria2", "ss", "tsubasa"]
        );
        assert_eq!(nodes[4].server, "[::1]:15300");
    }
}
#[tokio::test]
async fn sip002_duplicates() {
    let user = URL_SAFE_NO_PAD.encode(format!(
        "2022-blake3-aes-256-gcm:{}",
        STANDARD.encode([2; 32])
    ));
    let link = format!("ss://{user}@example.org:9090#duplicate");
    let nodes = parse(&[link.clone(), link]).unwrap();
    assert_ne!(nodes[0].name, nodes[1].name);
}
#[test]
fn fail_closed() {
    for uri in [
        "vless://fixture@example.org:443?security=none&type=grpc",
        "tsubasa://fixture@host:0",
        "unsupported://fixture@host:44",
        "vmess://fixture",
        "ss://fixture@host:443?plugin=unknown",
        "tsubasa://fixture@host:443?transport=tcp",
        "hy2://fixture@host:443?sni=x&sni=y",
    ] {
        let err = parse(&[uri.to_owned()])
            .err()
            .expect("invalid URI accepted");
        assert!(!err.contains("fixture"));
    }
    assert!(links("").is_err());
    assert!(links(&"x".repeat(20000)).is_err());
}

#[tokio::test]
async fn mihomo_subscription_outbounds() {
    let id = "00112233-4455-4677-8899-aabbccddeeff";
    let key = URL_SAFE_NO_PAD.encode([7; 32]);
    let yaml = format!(
        r#"
# Clash subscription
port: 7890
proxies:
  - {{name: ws, type: vless, server: example.org, port: 443, uuid: {id}, tls: true, network: ws, ws-opts: {{path: 'relative path?ed=256&trial=1'}}}}
  - {{name: grpc, type: vless, server: example.org, port: 443, uuid: {id}, tls: true, network: grpc, grpc-opts: {{grpc-service-name: test}}}}
  - {{name: vision, type: vless, server: example.org, port: 443, uuid: {id}, tls: true, flow: xtls-rprx-vision, servername: example.org, client-fingerprint: random, reality-opts: {{public-key: {key}, short-id: '01'}}}}
  - {{name: reality-ws, type: vless, server: example.org, port: 443, uuid: {id}, tls: true, network: ws, servername: example.org, client-fingerprint: random, reality-opts: {{public-key: {key}, short-id: '02'}}, ws-opts: {{path: '%2Fsocket'}}}}
  - {{name: vmess, type: vmess, server: example.org, port: 443, uuid: {id}, tls: true, cipher: auto}}
  - {{name: anytls, type: anytls, server: example.org, port: 443, password: fixture, skip-cert-verify: true}}
  - {{name: trojan, type: trojan, server: example.org, port: 443, password: fixture}}
  - {{name: trojan-ws, type: trojan, server: example.org, port: 443, password: fixture, network: ws, ws-opts: {{path: '?trial=1'}}}}
  - {{name: ss-aes, type: ss, server: example.org, port: 443, password: fixture, cipher: aes-256-gcm}}
  - {{name: ss-chacha, type: ss, server: example.org, port: 443, password: fixture, cipher: chacha20-ietf-poly1305}}
  - {{name: hy2, type: hysteria2, server: example.org, port: 443, password: fixture, ports: '443-445'}}
  - {{name: hy2-obfs, type: hysteria2, server: example.org, port: 443, password: fixture, ports: '443-445', obfs: salamander, obfs-password: fixture}}
proxy-groups:
  - {{name: group, type: url-test, proxies: [ws], url: https://example.org/}}
rules:
  - MATCH,group
"#
    );
    let nodes = parse_subscription(&yaml, false).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(),
        [
            "vless",
            "vless",
            "vless",
            "vless",
            "vmess",
            "anytls",
            "trojan",
            "trojan",
            "ss",
            "ss",
            "hysteria2",
            "hysteria2",
        ]
    );
}

#[test]
fn mihomo_subscription_rejects_invalid_collection() {
    for yaml in [
        "proxies: []",
        "proxy-providers: {remote: {url: 'https://example.org/'}}",
        "proxies: [{name: fixture, type: direct}]",
        "proxies: [{name: fixture, type: trojan, server: example.org, port: 443}]",
    ] {
        let error = parse_subscription(yaml, false)
            .err()
            .expect("invalid YAML accepted");
        assert!(!error.contains("fixture"));
    }
}

#[tokio::test]
async fn imports_existing_tls_transports_and_normalizes_ipv6_endpoints() {
    let id = "00112233-4455-4677-8899-aabbccddeeff";
    let vmess = STANDARD.encode(format!(
        r#"{{"ps":"vm","add":"[::1]","port":443,"id":"{id}","net":"tcp","tls":"tls"}}"#
    ));
    let links = format!(
        "vless://{id}@[::1]:443?security=tls&type=ws&sni=example.invalid&path=%2Fsocket&host=example.invalid#ws\nvmess://{vmess}\ntrojan://test%3Acredential@[::1]:443?sni=example.invalid#tr\nanytls://fixture@[::1]:443?sni=example.invalid&alpn=h2#at"
    );
    let nodes = parse_subscription(&links, false).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(),
        ["vless", "vmess", "trojan", "anytls"]
    );
    assert!(nodes.iter().all(|n| n.server == "[::1]:443"));
    let yaml =
        "proxies: [{name: fixture, type: anytls, server: '[::1]', port: '443', password: fixture}]";
    assert_eq!(
        parse_subscription(yaml, false).unwrap()[0].server,
        "[::1]:443"
    );
    assert!(parse_subscription("trojan://fixture@example.invalid:443?alpn=h2", false).is_ok());
    assert!(parse_subscription("trojan://fixture@example.invalid:443?alpn=h2,,h3", false).is_err());
    let node = parse_subscription(
        "anytls://fixture@example.invalid:443?allowInsecure=1",
        false,
    )
    .unwrap();
    assert_eq!(node[0].kind, "anytls");
}

#[test]
fn uri_mixed_subscription_filters_unsupported_entries() {
    let id = "00112233-4455-4677-8899-aabbccddeeff";
    let key = URL_SAFE_NO_PAD.encode([7; 32]);
    let vmess_plain = STANDARD.encode(format!(
        r#"{{"ps":"plain","add":"example.org","port":80,"id":"{id}","net":"tcp","tls":"","aid":"2"}}"#
    ));
    let socks = STANDARD.encode("user:pass");
    let links = format!(
        "vless://{id}@example.org:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.org&pbk={key}&sid=01&fp=chrome&encryption=none&packetEncoding=xudp#vision\n\
         vless://{id}@example.org:443?security=tls&type=tcp&sni=example.org&alpn=h2,http/1.1#tcp\n\
         vless://{id}@example.org:443?security=reality&type=ws&sni=example.org&pbk={key}&sid=02&fp=random&path=%2Fws&host=example.org#reality-ws\n\
         vless://{id}@example.org:443?security=tls&type=grpc&mode=gun&mode=gun&serviceName=test&encryption=none&alpn=h2#grpc\n\
         vmess://{vmess_plain}\n\
         vmess://{}\n\
         hy2://fixture@example.org:443?sni=example.org&obfs=salamander&obfs-password=obfs&mport=20000-30000&insecure=1#obfs\n\
         trojan://fixture@example.org:443?sni=example.org&type=ws&host=example.org&path=%2Ftr&allowInsecure=1#trojan-ws\n\
         anytls://fixture@example.org:443?sni=example.org&security=tls&type=tcp&packetEncoding=xudp&packet_encoding=xudp&allowInsecure=1&insecure=1&udp=true#anytls\n\
         trojan://fixture@example.org:443?type=grpc&serviceName=test&fp=chrome#grpc-trojan\n\
         socks://{socks}@example.org:1080#socks\n\
         trojan://fixture@example.org:443?type=grpc&serviceName=test&mode=multi#unsupported\n",
        STANDARD.encode(
            json!({"ps":"vm-ws","add":"example.org","port":"443","id":id,"net":"ws","tls":"","path":"/socket","host":"example.org"})
                .to_string()
        )
    );
    let nodes = parse_subscription(&links, false).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(),
        [
            "vless",
            "vless",
            "vless",
            "vless",
            "vmess",
            "vmess",
            "hysteria2",
            "trojan",
            "anytls",
            "trojan",
            "socks5",
        ]
    );
    assert_eq!(nodes.len(), 11);
}

#[test]
fn duplicate_identical_query_parameters_are_accepted() {
    let id = "00112233-4455-4677-8899-aabbccddeeff";
    let uri = format!(
        "vless://{id}@example.org:443?security=tls&type=ws&sni=example.org&mode=gun&mode=gun#ws"
    );
    assert_eq!(parse(&[uri]).unwrap()[0].kind, "vless");
    let uri = format!(
        "vless://{id}@example.org:443?security=tls&type=ws&sni=example.org&path=%2Fa&path=%2Fb#ws"
    );
    assert!(parse(&[uri]).is_err());
}

#[test]
fn yaml_subscription_filters_unsupported_entries() {
    let yaml = "proxies:\n  - {name: unsupported, type: direct}\n  - {name: ok, type: trojan, server: example.org, port: 443, password: fixture}\n";
    let nodes = parse_subscription(yaml, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].kind, "trojan");
}
