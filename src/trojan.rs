//! Trojan transport options not forwarded by meow-config 0.33.3.
use meow_common::adapter::Proxy;
use meow_config::proxy_parser::{WrappedProxy, normalize_client_fingerprint};
use meow_proxy::{TransportChain, TrojanAdapter, TrojanTransportMode, dialer::DirectDialer};
use meow_transport::{
    grpc::{GrpcConfig, GrpcLayer},
    tls::{TlsConfig, TlsLayer, is_supported_fingerprint},
    ws::{MAX_WS_EARLY_DATA, WsConfig, WsLayer},
};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};

type Result<T> = std::result::Result<T, &'static str>;

pub fn extended(v: &Value) -> bool {
    v["network"] == "grpc" || !v["alpn"].is_null() || !v["client-fingerprint"].is_null()
}

fn text<'a>(v: &'a Value, fallback: &'a str) -> Result<&'a str> {
    match v {
        Value::Null => Ok(fallback),
        Value::String(s) if s.is_empty() => Ok(fallback),
        Value::String(s) if !s.chars().any(char::is_control) => Ok(s),
        _ => Err("invalid Trojan string option"),
    }
}

fn tls_options(v: &Value, network: &str, sni: &str) -> Result<TlsConfig> {
    let mut tls = TlsConfig::new(sni);
    tls.skip_cert_verify = v["skip-cert-verify"].as_bool().unwrap_or(false);
    let fp = text(&v["client-fingerprint"], "")?;
    tls.fingerprint = normalize_client_fingerprint(Some(fp));
    if tls
        .fingerprint
        .as_deref()
        .is_some_and(|fp| !is_supported_fingerprint(fp))
    {
        return Err("unsupported Trojan client fingerprint");
    }
    if !v["alpn"].is_null() {
        tls.alpn = serde_json::from_value(v["alpn"].clone()).map_err(|_| "invalid Trojan ALPN")?;
        if tls
            .alpn
            .iter()
            .any(|s| s.is_empty() || s.len() > 255 || !s.bytes().all(|c| c.is_ascii_graphic()))
        {
            return Err("invalid Trojan ALPN");
        }
    }
    let required = match network {
        "ws" => "http/1.1",
        "grpc" => "h2",
        "tcp" => return Ok(tls),
        _ => return Err("unsupported Trojan network"),
    };
    if tls.alpn.is_empty() {
        tls.alpn.push(required.into());
    } else if tls.alpn != [required] {
        return Err("Trojan ALPN conflicts with transport");
    }
    Ok(tls)
}

fn websocket(v: &Value, authority: &str) -> Result<WsLayer> {
    // Preserve the parser's checks for reserved headers, duplicates and early data.
    let validated: HashMap<String, Value> =
        serde_json::from_value(v.clone()).map_err(|_| "invalid Trojan mapping")?;
    meow_config::proxy_parser::parse_proxy(&validated, false)
        .map_err(|_| "invalid Trojan WS options")?;
    let opts = &v["ws-opts"];
    let mut ws = WsConfig {
        path: text(&opts["path"], "/")?.into(),
        host_header: Some(authority.into()),
        max_early_data: opts["max-early-data"]
            .as_u64()
            .unwrap_or(0)
            .min(MAX_WS_EARLY_DATA as u64) as usize,
        early_data_header_name: Some(
            text(&opts["early-data-header-name"], "Sec-WebSocket-Protocol")?.into(),
        ),
        ..Default::default()
    };
    if let Some(headers) = opts["headers"].as_object() {
        for (name, value) in headers {
            let value = text(value, "")?.to_owned();
            if name.eq_ignore_ascii_case("host") {
                ws.host_header = Some(value);
            } else {
                ws.extra_headers.push((name.clone(), value));
            }
        }
    }
    WsLayer::new(ws).map_err(|_| "invalid Trojan WS transport")
}

fn grpc(opts: &Value, authority: &str) -> Result<GrpcLayer> {
    if !opts.is_null() && !opts.is_object() {
        return Err("invalid Trojan gRPC options");
    }
    let service = text(&opts["grpc-service-name"], "GunService")?;
    let authority = text(&opts["grpc-authority"], authority)?;
    if authority.contains('@')
        || authority.parse::<axum::http::uri::Authority>().is_err()
        || service.contains(['?', '#', '/'])
        || format!("/{service}/Tun")
            .parse::<axum::http::uri::PathAndQuery>()
            .is_err()
    {
        return Err("invalid Trojan gRPC authority or service");
    }
    Ok(GrpcLayer::new(GrpcConfig {
        service_name: service.into(),
        authority: authority.into(),
    }))
}

pub fn build(v: &Value, name: &str, host: &str, port: u16) -> Result<Arc<dyn Proxy>> {
    for key in [
        "ech-opts",
        "fingerprint",
        "dialer-proxy",
        "routing-mark",
        "interface-name",
        "ip-version",
        "tfo",
        "mptcp",
        "smux",
    ] {
        if !v[key].is_null() {
            return Err("unsupported extended Trojan option");
        }
    }
    let network = text(&v["network"], "tcp")?;
    if (network != "ws" && !v["ws-opts"].is_null())
        || (network != "grpc" && !v["grpc-opts"].is_null())
    {
        return Err("conflicting Trojan transport options");
    }
    let password = v["password"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing Trojan password")?;
    let sni = text(&v["sni"], host)?;
    let tls = tls_options(v, network, sni)?;
    let mut chain = TransportChain::empty();
    chain.push(Box::new(
        TlsLayer::new(&tls).map_err(|_| "invalid Trojan TLS configuration")?,
    ));
    let authority = if sni.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{sni}]")
    } else {
        sni.to_owned()
    };
    let mode = match network {
        "ws" => {
            chain.push(Box::new(websocket(v, &authority)?));
            TrojanTransportMode::WebSocket
        }
        "grpc" => {
            chain.push(Box::new(grpc(&v["grpc-opts"], &authority)?));
            // Only WS needs the deferred upgrade flush. Gun frames run over a byte stream.
            TrojanTransportMode::Tcp
        }
        _ => TrojanTransportMode::Tcp,
    };
    let adapter = TrojanAdapter::with_transport_chain(
        name,
        host,
        port,
        password,
        v["udp"].as_bool().ok_or("invalid Trojan UDP option")?,
        chain,
        mode,
        Arc::new(DirectDialer),
    );
    Ok(Arc::new(WrappedProxy::new(Box::new(adapter))))
}
