use crate::nodes::{links, parse, parse_subscription};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::json;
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
    assert!(parse_subscription("trojan://fixture@example.invalid:443?alpn=h2", false).is_err());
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
         socks://{socks}@example.org:1080#socks\n\
         trojan://fixture@example.org:443?type=grpc&serviceName=test#unsupported\n",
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
            "socks5",
        ]
    );
    assert_eq!(nodes.len(), 10);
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
