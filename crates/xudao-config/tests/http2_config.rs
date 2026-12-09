use xudao_common::http2::Http2Options;
use xudao_config::{Outbound, StreamTransport, parse_mihomo, parse_native};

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
        ("grpc", "ws-path: /legacy"),
        ("tcp", "ws-opts: {}"),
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
fn rejects_invalid_request_headers_and_options() {
    for (options, expected) in [
        ("method: GET", "POST method"),
        ("path: 'https://fixture.invalid/'", "path must start"),
        ("path: ['/#fragment']", "path must start"),
        ("host: 'fixture.invalid:bad'", "invalid HTTP/2 authority"),
        (
            "host: fixture.invalid, headers: {host: [duplicate.invalid]}",
            "single host",
        ),
        ("headers: {Host: [one.invalid, two.invalid]}", "single host"),
        ("headers: {Connection: [keep-alive]}", "forbidden"),
        ("headers: {content-length: '1'}", "managed"),
        (
            r#"headers: {X-Node: "bad\r\nHeader: value"}"#,
            "invalid HTTP/2 header value",
        ),
        ("headers: {':scheme': https}", "invalid HTTP/2 header name"),
    ] {
        let error = parse_mihomo(&format!(
            "{YAML}    network: http\n    http-opts: {{{options}}}\n"
        ))
        .expect_err("invalid HTTP/2 options");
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
fn native_http2_options_warn_and_conflict() {
    let loaded = parse_native(&format!(r#"{TOML}
http2 = {{ method = "POST", path = ["/stream"], host = "example.invalid", headers = {{ "X-Node" = ["one", "two"] }}, future = true }}
"#)).expect("native HTTP/2 transport");
    let Some(Outbound::Vless(settings)) = loaded.config.resolve_outbound("stream") else {
        panic!("missing VLESS outbound");
    };
    let StreamTransport::Http2(Http2Options::Http(options)) = &settings.transport else {
        panic!("missing HTTP/2 transport");
    };
    assert_eq!(options.paths()[0].as_str(), "/stream");
    assert_eq!(
        options.authority().expect("authority").as_str(),
        "example.invalid"
    );
    assert_eq!(options.headers().get_all("x-node").iter().count(), 2);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("`future` in outbounds.stream.http2"))
    );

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

    let error = parse_native(&format!("{TOML}\nws = {{}}\ngrpc = {{}}\n"))
        .expect_err("conflicting native transports");
    assert!(error.to_string().contains("only set one"), "{error}");
}
