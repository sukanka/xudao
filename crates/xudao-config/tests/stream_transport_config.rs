use xudao_common::http_transport::Http2Options;
use xudao_config::{Outbound, SmuxProtocol, StreamTransport, parse_mihomo, parse_native};

const YAML: &str = r#"
mixed-port: 7890
proxies:
  - name: stream
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
"#;

const TOML: &str = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.stream]
type = "vless"
server = "192.0.2.1"
port = 443
uuid = "00000000-0000-0000-0000-000000000001"
"#;

#[test]
fn rejects_yaml_transport_conflicts() {
    for (network, options) in [
        ("http", "ws-opts: {path: /ws}"),
        ("h2", "ws-opts: {path: /ws}"),
        ("grpc", "ws-path: /legacy"),
        ("tcp", "ws-opts: {}"),
        ("http", "h2-opts: {}"),
        ("h2", "http-opts: {}"),
        ("grpc", "h2-opts: {}"),
        ("http", "grpc-opts: {}"),
        ("ws", "http-opts: {}"),
    ] {
        let error = parse_mihomo(&format!("{YAML}    network: {network}\n    {options}\n"))
            .expect_err("incompatible transport options");
        assert!(
            error.to_string().contains("conflict with network"),
            "{error}"
        );
    }
}

#[test]
fn rejects_invalid_http_options() {
    for (network, options, expected) in [
        ("http", "method: PUT", "GET and POST"),
        (
            "http",
            "path: 'https://fixture.invalid/'",
            "path must start",
        ),
        ("http", "headers: {content-length: '1'}", "managed"),
        ("http", "headers: {Transfer-Encoding: chunked}", "managed"),
        (
            "http",
            r#"headers: {X-Node: "bad\r\nHeader: value"}"#,
            "invalid HTTP camouflage header value",
        ),
        (
            "http",
            "headers: {':scheme': https}",
            "invalid HTTP camouflage header name",
        ),
        (
            "http",
            "headers: {Host: ['fixture.invalid:bad']}",
            "invalid HTTP authority",
        ),
        (
            "h2",
            "host: ['fixture.invalid:bad']",
            "invalid HTTP authority",
        ),
        ("h2", "path: [/first, /second]", "invalid type"),
        ("h2", "path: 'https://fixture.invalid/'", "path must start"),
        (
            "grpc",
            "grpc-service-name: 'not/a/service'",
            "invalid characters",
        ),
    ] {
        let error = parse_mihomo(&format!(
            "{YAML}    network: {network}\n    {network}-opts: {{{options}}}\n"
        ))
        .expect_err("invalid transport options");
        assert!(error.to_string().contains(expected), "{error}");
    }
    let header = "x".repeat(8192);
    let error = parse_mihomo(&format!(
        "{YAML}    network: http\n    http-opts: {{headers: {{X-Node: '{header}'}}}}\n"
    ))
    .expect_err("oversized header list");
    assert!(error.to_string().contains("size limit"), "{error}");
}

#[test]
fn native_http_and_h2_use_distinct_transports() {
    let loaded = parse_native(&format!(r#"{TOML}
http = {{ method = "POST", path = ["/stream"], headers = {{ "Host" = ["example.invalid"], "X-Node" = ["one", "two"] }}, future = true }}
"#)).expect("native HTTP/1.1 transport");
    let Some(Outbound::Vless(settings)) = loaded.config.resolve_outbound("stream") else {
        panic!("missing VLESS outbound");
    };
    let StreamTransport::HttpCamouflage(options) = &settings.transport else {
        panic!("missing HTTP camouflage transport");
    };
    assert_eq!(options.method().as_str(), "POST");
    assert_eq!(options.paths()[0].as_str(), "/stream");
    assert_eq!(options.hosts()[0].as_str(), "example.invalid");
    assert_eq!(options.headers().next().expect("X-Node").1, ["one", "two"]);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("`future` in outbounds.stream.http"))
    );

    let loaded = parse_native(&format!(
        r#"{TOML}
h2 = {{ path = "/stream", host = ["example.invalid", "alternate.invalid"], method = "POST" }}
"#
    ))
    .expect("native HTTP/2 transport");
    let Some(Outbound::Vless(settings)) = loaded.config.resolve_outbound("stream") else {
        panic!("missing VLESS outbound");
    };
    let StreamTransport::Http2(Http2Options::H2(options)) = &settings.transport else {
        panic!("missing h2 transport");
    };
    assert_eq!(options.path().as_str(), "/stream");
    assert_eq!(options.hosts()[1].as_str(), "alternate.invalid");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("`method` in outbounds.stream.h2"))
    );
}

#[test]
fn native_grpc_preserves_tls_options() {
    let loaded = parse_native(&format!(
        r#"{TOML}
grpc = {{ service_name = "fixture", user_agent = "test-agent" }}
server_name = "example.invalid"
allow_insecure = true
tls = true
"#
    ))
    .expect("native gRPC transport");
    let Some(Outbound::Vless(settings)) = loaded.config.resolve_outbound("stream") else {
        panic!("missing VLESS outbound");
    };
    let StreamTransport::Http2(Http2Options::Grpc(options)) = &settings.transport else {
        panic!("missing gRPC transport");
    };
    assert_eq!(options.path().as_str(), "/fixture/Tun");
    assert_eq!(options.user_agent(), "test-agent");
    assert_eq!(settings.sni.as_deref(), Some("example.invalid"));
    assert!(settings.tls && settings.skip_cert_verify);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("disables TLS certificate verification"))
    );
}

#[test]
fn native_rejects_conflicts_and_the_old_http2_table() {
    for options in [
        "ws = {}\ngrpc = {}",
        "http = {}\nh2 = {}",
        "h2 = {}\ngrpc = {}",
    ] {
        let error = parse_native(&format!("{TOML}\n{options}\n"))
            .expect_err("conflicting native transports");
        assert!(error.to_string().contains("only set one"), "{error}");
    }
    let error =
        parse_native(&format!("{TOML}\nhttp2 = {{}}\n")).expect_err("old table must fail closed");
    assert!(error.to_string().contains("use `h2`"), "{error}");
}

#[test]
fn trojan_http_and_h2_are_unsupported_in_both_frontends() {
    for transport in ["http", "h2"] {
        let loaded = parse_mihomo(&format!(
            r#"
mixed-port: 7890
proxies:
  - name: stream
    type: trojan
    server: 192.0.2.1
    port: 443
    password: fixture-trojan
    network: {transport}
"#
        ))
        .expect("unsupported Trojan node is skipped");
        assert!(loaded.config.resolve_outbound("stream").is_none());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains(&format!("`trojan` with `{transport}` transport")))
        );

        let toml = TOML
            .replace("type = \"vless\"", "type = \"trojan\"")
            .replace(
                "uuid = \"00000000-0000-0000-0000-000000000001\"",
                "password = \"fixture-trojan\"",
            );
        let error = parse_native(&format!("{toml}\n{transport} = {{}}\n"))
            .expect_err("unsupported native Trojan transport");
        assert!(
            error.to_string().contains("does not support http or h2"),
            "{error}"
        );
    }
}

#[test]
fn native_smux_supports_tcp_and_websocket_and_rejects_http_transports() {
    for (protocol, expected_protocol) in [
        ("smux", SmuxProtocol::Smux),
        ("h2mux", SmuxProtocol::H2mux),
        ("yamux", SmuxProtocol::Yamux),
    ] {
        let tcp_smux = format!("{TOML}\nsmux = {{ enabled = true, protocol = \"{protocol}\" }}\n");
        for (table, expected) in [
            ("", StreamTransport::Tcp),
            (
                "ws = {}",
                StreamTransport::WebSocket(xudao_config::WsOptions::new("/")),
            ),
        ] {
            let loaded =
                parse_native(&format!("{tcp_smux}{table}\n")).expect("valid smux transport");
            let Some(Outbound::Vless(settings)) = loaded.config.resolve_outbound("stream") else {
                panic!("missing VLESS outbound");
            };
            assert_eq!(settings.transport, expected);
            assert_eq!(
                settings.smux.expect("smux settings").protocol,
                expected_protocol
            );
            assert!(
                !loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("unknown key `smux`"))
            );
        }
        for transport in ["http", "h2", "grpc"] {
            let error = parse_native(&format!("{tcp_smux}{transport} = {{}}\n"))
                .expect_err("smux requires TCP or WebSocket");
            assert!(
                error.to_string().contains("Smux requires TCP or WebSocket"),
                "{error}"
            );
        }
    }
    let grpc = parse_native(&format!(
        "{TOML}\nsmux = {{ enabled = false }}\ngrpc = {{}}\n"
    ))
    .expect("disabled smux with gRPC");
    assert!(matches!(
        grpc.config.resolve_outbound("stream"),
        Some(Outbound::Vless(settings)) if settings.smux.is_none()
            && matches!(settings.transport, StreamTransport::Http2(Http2Options::Grpc(_)))
    ));
}
