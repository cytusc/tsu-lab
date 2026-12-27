use crate::nodes::{links, parse};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::json;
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
        let nodes = parse(&links(&body).unwrap()).unwrap();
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
