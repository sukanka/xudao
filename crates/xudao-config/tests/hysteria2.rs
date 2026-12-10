use xudao_config::{Hysteria2Outbound, LoadedConfig, Outbound, parse_mihomo, parse_native};

fn native(fields: &str) -> String {
    format!(
        r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.hy]
type = "hysteria2"
server = "hy2.example.invalid"
password = "fixture"
{fields}
"#
    )
}

fn mihomo(fields: &str) -> String {
    format!(
        r#"
mixed-port: 7890
proxies:
  - name: hy
    type: hysteria2
    server: hy2.example.invalid
    password: fixture
{fields}
"#
    )
}

fn outbound(loaded: &LoadedConfig) -> &Hysteria2Outbound {
    match loaded.config.resolve_outbound("hy") {
        Some(Outbound::Hysteria2(settings)) => settings,
        other => panic!("expected Hysteria2, got {other:?}"),
    }
}

#[test]
fn fingerprint_is_decoded_once_in_both_frontends() {
    let plain = "aB".repeat(32);
    let separated = ["Ab"; 32].join(":");
    let yaml = parse_mihomo(&mihomo(&format!(
        "    port: 8443\n    skip-cert-verify: true\n    fingerprint: ' {separated} '\n    client-fingerprint: chrome"
    ))).expect("YAML certificate pin");
    let pinned = parse_native(&native(&format!(
        "port = 8443\nskip_cert_verify = true\nfingerprint = '{plain}'"
    )))
    .expect("TOML certificate pin");
    assert_eq!(outbound(&yaml), outbound(&pinned));
    assert!(
        pinned
            .warnings
            .iter()
            .all(|w| !w.contains("disables TLS certificate verification"))
    );
    let unpinned =
        parse_native(&native("port = 8443\nskip_cert_verify = true")).expect("unpinned TOML node");
    assert!(
        unpinned
            .warnings
            .iter()
            .any(|w| w.contains("disables TLS certificate verification"))
    );
    assert_eq!(outbound(&yaml).fingerprint, Some([0xab; 32]));
    assert!(outbound(&yaml).skip_cert_verify);
    let debug = format!("{:?}", outbound(&yaml));
    assert!(!debug.contains("hy2.example.invalid") && !debug.contains("fixture"));
    assert!(!debug.contains(&format!("{:?}", [0xab_u8; 32])));
    let warnings = yaml.warnings.join("\n");
    assert!(warnings.contains("client-fingerprint (1)"));
    assert!(
        !warnings.contains(" fingerprint (1)") && !warnings.contains("verification is disabled")
    );
    for field in ["", "    fingerprint: ''"] {
        let yaml = parse_mihomo(&mihomo(&format!(
            "    port: 8443\n    skip-cert-verify: true\n{field}"
        )))
        .expect("unpinned node");
        assert_eq!(outbound(&yaml).fingerprint, None);
        assert!(
            yaml.warnings
                .iter()
                .any(|w| w.contains("verification is disabled"))
        );
    }
}

#[test]
fn invalid_fingerprints_fail_closed_without_echoing_the_value() {
    for text in [
        "chrome",
        "private-invalid-value",
        "   ",
        "::",
        &"1".repeat(63),
        &"e".repeat(65),
        &"gg".repeat(32),
        &"é".repeat(32),
        &format!("{} {}", "ef".repeat(16), "ef".repeat(16)),
    ] {
        let yaml = parse_mihomo(&mihomo(&format!(
            "    port: 8443\n    skip-cert-verify: true\n    fingerprint: '{text}'"
        )))
        .unwrap_err();
        let native = parse_native(&native(&format!(
            "port = 8443\nskip_cert_verify = true\nfingerprint = '{text}'"
        )))
        .unwrap_err();
        assert_eq!(yaml.to_string(), native.to_string());
        assert!(yaml.to_string().contains("[hy2-fingerprint]"));
        assert!(!yaml.to_string().contains(text));
    }
    let pin = "ea".repeat(32);
    let native_error = parse_native(&native(&format!(
        "port = 8443\nfingerprint = '{pin}'\nname_cert_verify = 'other.invalid'"
    )))
    .unwrap_err();
    assert!(native_error.to_string().contains("[hy2-fingerprint-name]"));
    for field in ["name-cert-verify", "name_cert_verify"] {
        let yaml = parse_mihomo(&mihomo(&format!(
            "    port: 8443\n    fingerprint: '{pin}'\n    {field}: other.invalid"
        )))
        .unwrap_err();
        assert_eq!(yaml.to_string(), native_error.to_string());
    }
    for value in [
        "null",
        "false",
        "42",
        "[private-invalid-value]",
        "{key: private-invalid-value}",
    ] {
        let err = parse_mihomo(&mihomo(&format!(
            "    port: 8443\n    fingerprint: {value}"
        )))
        .unwrap_err();
        assert!(err.to_string().contains("[hy2-fingerprint]"));
    }
    let err = parse_native(&native(
        "port = 8443\nfingerprint = ['private-invalid-value']",
    ))
    .unwrap_err();
    assert!(err.to_string().contains("[hy2-fingerprint]"));
}

#[test]
fn file_provider_uses_the_same_pin_validation() {
    use std::fs;
    let dir = tempfile::tempdir().expect("temp directory");
    let config = dir.path().join("config.yaml");
    let provider = dir.path().join("provider.yaml");
    fs::write(
        &config,
        r#"mixed-port: 7890
proxy-providers:
  file: {type: file, path: provider.yaml}
proxy-groups:
  - {name: group, type: select, use: [file]}
rules: ['MATCH,group']
"#,
    )
    .expect("write config");
    let write_node = |pin: &str| {
        fs::write(
            &provider,
            mihomo(&format!("    port: 8443\n    fingerprint: '{pin}'")),
        )
    };
    write_node(&"c2".repeat(32)).expect("write provider");
    let loaded = xudao_config::load_from_path(&config).expect("valid provider");
    assert_eq!(outbound(&loaded).fingerprint, Some([0xc2; 32]));
    write_node("private-invalid-value").expect("replace provider");
    let err = xudao_config::load_from_path(&config)
        .unwrap_err()
        .to_string();
    assert!(err.contains("[hy2-fingerprint]") && !err.contains("private-invalid-value"));
}

#[test]
fn both_frontends_normalize_the_same_hop_set() {
    let toml = parse_native(&native(
        r#"
port = 443
ports = "65535, 20004, 20000-20003, 20001-20002"
mport = "20000-20004,65535"
hop_interval = "15s-1m"
"#,
    ))
    .expect("TOML hopping config");
    let yaml = parse_mihomo(&mihomo(
        r#"
    port: 443
    ports: 65535, 20004, 20000-20003, 20001-20002
    mport: 20000-20004,65535
    hop-interval: 15s-1m
"#,
    ))
    .expect("YAML hopping config");

    assert_eq!(outbound(&toml), outbound(&yaml));
    assert_eq!(outbound(&toml).port, 443);
    let hopping = outbound(&toml).hopping.as_ref().expect("hop set");
    assert_eq!(hopping.port_spec(), "20000-20004,65535");
    assert_eq!(hopping.interval_secs(), 15..=60);
    assert!(hopping.contains(20000) && hopping.contains(20004) && hopping.contains(65535));
    assert!(!hopping.contains(443) && !hopping.contains(20005));
}

#[test]
fn singleton_alias_can_supply_the_only_port() {
    let toml = parse_native(&native("mport = 8443\nhop_interval = 0")).expect("TOML mport");
    let yaml = parse_mihomo(&mihomo("    mport: 8443")).expect("YAML mport");
    assert_eq!(outbound(&toml), outbound(&yaml));
    assert_eq!(outbound(&toml).port, 8443);
    let hopping = outbound(&toml).hopping.as_ref().expect("hop set");
    assert_eq!(hopping.port_spec(), "8443");
    assert_eq!(hopping.interval_secs(), 30..=30);
}

#[test]
fn omitted_hop_ports_leave_the_base_port_in_effect() {
    let toml = parse_native(&native("port = 8443")).expect("TOML base port");
    let yaml = parse_mihomo(&mihomo("    port: 8443")).expect("YAML base port");
    assert_eq!(outbound(&toml), outbound(&yaml));
    assert_eq!(outbound(&toml).port, 8443);
    assert!(outbound(&toml).hopping.is_none());
    assert!(parse_native(&native("")).is_err());
    assert!(parse_mihomo(&mihomo("")).is_err());
}

#[test]
fn malformed_hop_fields_fail_even_with_a_valid_base_port() {
    for invalid_ports in ["", "0", "0-1", "65536", "9-6", "50-", "50,,51", "*"] {
        assert!(
            parse_native(&native(&format!("port = 8443\nports = {invalid_ports:?}"))).is_err(),
            "TOML ports {invalid_ports:?}"
        );
        assert!(
            parse_mihomo(&mihomo(&format!(
                "    port: 8443\n    ports: {invalid_ports:?}"
            )))
            .is_err(),
            "YAML ports {invalid_ports:?}"
        );
    }
    for invalid_interval in ["fast", "4", "0-30", "10-5", "18446744073709551615h"] {
        assert!(
            parse_native(&native(&format!(
                "port = 8443\nports = '20000-20003'\nhop_interval = {invalid_interval:?}"
            )))
            .is_err(),
            "TOML interval {invalid_interval:?}"
        );
        assert!(
            parse_mihomo(&mihomo(&format!(
                "    port: 8443\n    ports: 20000-20003\n    hop-interval: {invalid_interval:?}"
            )))
            .is_err(),
            "YAML interval {invalid_interval:?}"
        );
    }
    assert!(parse_native(&native("port = 8443\nports = 443\nmport = 444")).is_err());
    assert!(parse_mihomo(&mihomo("    port: 8443\n    ports: 443\n    mport: 444")).is_err());
    assert!(parse_mihomo(&mihomo("    port: 8443\n    ports: null")).is_err());
    assert!(
        parse_mihomo(&mihomo(
            "    port: 8443\n    ports: 443\n    hop-interval: null"
        ))
        .is_err()
    );
}

#[test]
fn quic_block_validation_checks_the_effective_ports() {
    let transparent = "\n[inbounds.tproxy]\nlisten = '127.0.0.1:7891'\ntransparent = true\n";
    let includes_443 = native("port = 8443\nports = '442-444'") + transparent;
    let excludes_443 = native("port = 443\nports = '8443,8445'") + transparent;
    let error = parse_native(&includes_443).expect_err("QUIC block conflicts with hop set");
    assert!(error.to_string().contains("Hysteria2 uses UDP/443"));
    parse_native(&excludes_443).expect("QUIC block with UDP/443 outside the hop set");
}
