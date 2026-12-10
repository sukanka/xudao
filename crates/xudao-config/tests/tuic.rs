use std::fs;

use xudao_config::{
    LoadedConfig, Outbound, ProviderSource, load_from_path, parse_mihomo, parse_native,
};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const NATIVE: &str = "version = 1\n[inbounds.mixed]\nlisten = '127.0.0.1:7890'\n[outbounds.node]\ntype = 'tuic'\nserver = 'node.example.invalid'\nport = 443\nuuid = '11111111-1111-4111-8111-111111111111'\npassword = ' secret bytes '\n";
const YAML: &str = "mixed-port: 7890\nproxies:\n  - name: node\n    type: tuic\n    server: node.example.invalid\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    password: ' secret bytes '\n";

fn node(loaded: &LoadedConfig) -> &xudao_config::TuicOutbound {
    match loaded.config.resolve_outbound("node").unwrap() {
        Outbound::Tuic(node) => node,
        _ => panic!("expected TUIC"),
    }
}

#[test]
fn both_frontends_preserve_credentials_and_apply_native_defaults() {
    let native = parse_native(NATIVE).unwrap();
    let yaml = parse_mihomo(&format!(
        "{YAML}    alpn: [h3]\n    udp-relay-mode: native\n    udp: true\n    reduce-rtt: false\n"
    ))
    .unwrap();
    assert_eq!(node(&native), node(&yaml));
    assert_eq!(node(&yaml).password, " secret bytes ");
    assert_eq!(node(&yaml).sni, None);
    let debug = format!("{:?}", node(&yaml));
    assert!(!debug.contains("secret bytes") && !debug.contains(UUID));
    let native = parse_native(&format!("{NATIVE}future_field = 1\n")).unwrap();
    let yaml = parse_mihomo(&format!("{YAML}    future-field: 1\n")).unwrap();
    assert!(native.warnings.iter().any(|w| w.contains("future_field")));
    assert!(yaml.warnings.iter().any(|w| w.contains("future-field")));
}

#[test]
fn rejects_active_protocol_tls_and_transport_overrides_in_both_frontends() {
    for (field, value) in [
        ("token", "'other secret'"),
        ("udp", "false"),
        ("udp-relay-mode", "'quic'"),
        ("udp-over-stream", "true"),
        ("udp-over-stream-version", "2"),
        ("alpn", "['h2']"),
        ("tls", "false"),
        ("skip-cert-verify", "true"),
        ("disable-sni", "true"),
        ("certificate", "'other secret'"),
        ("private-key", "'other secret'"),
        ("fingerprint", "'other secret'"),
        ("reduce-rtt", "true"),
        ("fast-open", "true"),
        ("congestion-controller", "'bbr'"),
        ("congestion-controller", "'cubic'"),
        ("heartbeat-interval", "10"),
        ("network", "'ws'"),
        ("routing-mark", "1"),
        ("dialer-proxy", "'DIRECT'"),
        ("ip", "'127.0.0.1'"),
    ] {
        let key = field.replace('-', "_");
        let native = parse_native(&format!("{NATIVE}{key} = {value}\n")).unwrap_err();
        let yaml = parse_mihomo(&format!("{YAML}    {field}: {value}\n")).unwrap_err();
        for (error, key) in [(native, key.as_str()), (yaml, field)] {
            let message = error.to_string();
            assert!(
                message.contains(key)
                    && message.contains("node")
                    && message.contains("tuic-unsupported-option"),
                "{message}"
            );
            assert!(!message.contains("secret") && !message.contains(UUID));
        }
    }
    for key in ["ech-opts", "smux"] {
        assert!(parse_mihomo(&format!("{YAML}    {key}: {{ enabled: true }}")).is_err());
        assert!(parse_native(&format!("{NATIVE}{key} = {{ enabled = true }}")).is_err());
    }
}

#[test]
fn rejects_invalid_credentials_identity_and_ports() {
    for (old, new) in [
        (UUID, "00000000-0000-0000-0000-000000000000"),
        (UUID, "bad-credential"),
        ("node.example.invalid", "bad/name"),
        ("443", "0"),
        (" secret bytes ", ""),
    ] {
        for error in [
            parse_native(&NATIVE.replace(old, new)).unwrap_err(),
            parse_mihomo(&YAML.replace(old, new)).unwrap_err(),
        ] {
            assert!(!error.to_string().contains("bad-credential"));
            assert!(error.to_string().contains("tuic-invalid-option"));
        }
    }
    let oversized = "ü".repeat(513);
    assert!(parse_native(&NATIVE.replace(" secret bytes ", &oversized)).is_err());
    assert!(parse_mihomo(&YAML.replace(" secret bytes ", &oversized)).is_err());
    assert!(parse_native(&format!("{NATIVE}sni = 'invalid/sni'\n")).is_err());
    assert!(parse_mihomo(&format!("{YAML}    sni: invalid/sni\n")).is_err());
}

#[test]
fn invalid_provider_update_preserves_nodes_and_last_good_cache() {
    const DOC: &str = include_str!("../../../tests/compat/mihomo/tuic-v5/local.yaml");
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("config.yaml");
    let cache = dir.path().join("cached.yaml");
    fs::write(
        &main,
        include_str!("../../../tests/compat/mihomo/tuic-v5/config.yaml"),
    )
    .unwrap();
    fs::write(dir.path().join("local.yaml"), DOC).unwrap();
    fs::write(&cache, DOC).unwrap();
    let config = load_from_path(&main).unwrap().config;
    for invalid in [
        DOC.replace(UUID, "bad-credential"),
        format!("{DOC}    congestion-controller: bbr\n"),
    ] {
        assert!(
            config
                .prepare_provider_update(
                    &config.rules,
                    ProviderSource::Proxy,
                    "remote",
                    Some(invalid.as_bytes().to_vec())
                )
                .is_err()
        );
        assert_eq!(fs::read_to_string(&cache).unwrap(), DOC);
        fs::write(dir.path().join("local.yaml"), invalid).unwrap();
        assert!(
            config
                .prepare_provider_update(&config.rules, ProviderSource::Proxy, "local", None)
                .is_err()
        );
        assert!(matches!(
            config.resolve_outbound("file-peer"),
            Some(Outbound::Tuic(_))
        ));
        assert!(matches!(
            config.resolve_outbound("cached-peer"),
            Some(Outbound::Tuic(_))
        ));
    }
}
