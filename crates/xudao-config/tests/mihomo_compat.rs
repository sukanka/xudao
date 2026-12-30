use std::fs;
use std::path::{Path, PathBuf};

use xudao_common::vless::{ClientFingerprint, VlessTlsProfile, VlessUdpMode};
use xudao_config::{
    DnsMode, FakeIpFilterMode, FindProcessMode, GroupKind, Mode, Outbound, ProviderRefreshError,
    ProviderSource, ProxyProviderKind, SnifferProtocol, StreamTransport, load_from_path_with_base,
    parse_mihomo, prepare_from_path_with_routes,
};
use xudao_rules::Rule;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("mihomo-desktop")
}

fn has_unexpanded_geo(rules: &[Rule]) -> bool {
    rules.iter().any(|rule| match rule {
        Rule::GeoIp { .. } | Rule::GeoSite { .. } => true,
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            has_unexpanded_geo(rules)
        }
        _ => false,
    })
}

#[test]
fn routing_mark_warns_but_dns_respect_rules_does_not() {
    for (mark, respect) in [(0, false), (0, true), (42, false), (42, true)] {
        let loaded = xudao_config::parse_mihomo(&format!(
            "mixed-port: 7890\nrouting-mark: {mark}\ndns: {{respect-rules: {respect}}}\n"
        ))
        .expect("routing options");
        assert_eq!(loaded.config.routing_mark, Some(mark));
        assert_eq!(loaded.config.dns.respect_rules, respect);
        let count = |key: &str| loaded.warnings.iter().filter(|w| w.contains(key)).count();
        assert_eq!(count("routing-mark"), usize::from(mark != 0));
        assert_eq!(count("respect-rules"), 0);
        assert_eq!(count("no rules are configured"), 1);
        assert_eq!(count("no final MATCH"), 1);
    }
}

#[test]
fn official_example_sniffer_defaults_match_reference() {
    // Both the GeoX and RULE-SET Meta-Docs examples use this block.
    let loaded = parse_mihomo(
        "mixed-port: 7890
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - \"Mijia Cloud\"
    - \"+.push.apple.com\"
rules: ['MATCH,DIRECT']",
    )
    .expect("official example");
    let sniffer = loaded.config.sniffer;
    assert!(sniffer.enable && sniffer.parse_pure_ip);
    assert!(sniffer.override_destination);
    assert_eq!(sniffer.protocols[&SnifferProtocol::Http].len(), 2);
    assert_eq!(sniffer.protocols[&SnifferProtocol::Tls].len(), 2);
    assert_eq!(sniffer.protocols[&SnifferProtocol::Quic].len(), 2);
    assert!(sniffer.protocol_overrides[&SnifferProtocol::Http]);
    assert_eq!(sniffer.skip_domain.len(), 2);
}

#[test]
fn loads_full_desktop_fixture() {
    let dir = fixture_dir();
    let loaded = load_from_path_with_base(&dir.join("config.yaml"), &dir)
        .expect("fixture config should load");
    let config = &loaded.config;

    assert_eq!(config.mode, Mode::Rule);
    assert!(config.ipv6);
    assert_eq!(config.find_process_mode, Some(FindProcessMode::Strict));
    assert_eq!(config.keep_alive_idle_secs, Some(15));
    assert_eq!(config.keep_alive_interval_secs, Some(15));
    assert!(config.allow_lan);
    assert_eq!(config.inbounds.len(), 1);
    assert_eq!(
        config.inbounds[0].listen,
        "0.0.0.0:7890".parse().expect("socket")
    );

    let api = config.api.as_ref().expect("api");
    assert_eq!(api.listen, "0.0.0.0:9090".parse().expect("socket"));
    assert_eq!(api.secret.as_deref(), Some("fixture-secret"));
    let cors = config.external_controller_cors.as_ref().expect("cors");
    assert_eq!(cors.allow_origins, ["*"]);
    assert!(cors.allow_private_network);
    assert!(config.profile.store_selected);
    assert!(config.profile.store_fake_ip);
    assert_eq!(config.geodata_mode, Some(true));
    assert_eq!(config.geodata_loader.as_deref(), Some("standard"));
    assert_eq!(config.geox_url.len(), 3);

    let tun = config.tun.as_ref().expect("tun");
    assert!(tun.enable);
    assert_eq!(tun.device.as_deref(), Some("Meta"));
    assert_eq!(tun.stack.as_deref(), Some("mips"));
    assert_eq!(tun.auto_detect_interface, Some(true));
    assert!(
        loaded
            .warnings
            .iter()
            .all(|warning| !warning.contains("tun.auto-detect-interface")),
        "unexpected TUN egress warning: {:?}",
        loaded.warnings
    );
    assert_eq!(tun.dns_hijack, ["any:53", "tcp://any:53"]);
    assert_eq!(tun.route_exclude_address.len(), 2);
    assert_eq!(tun.mtu, None);

    assert!(config.sniffer.enable);
    assert!(config.sniffer.force_dns_mapping);
    assert!(config.sniffer.parse_pure_ip);
    assert!(!config.sniffer.override_destination);
    let http = &config.sniffer.protocols[&SnifferProtocol::Http];
    assert_eq!(http.len(), 2);
    assert!(http[1].contains(8880));
    assert!(config.sniffer.protocols.contains_key(&SnifferProtocol::Tls));
    assert!(
        config
            .sniffer
            .protocols
            .contains_key(&SnifferProtocol::Quic)
    );
    assert_eq!(config.sniffer.skip_domain.len(), 1);

    assert_eq!(config.dns.mode, DnsMode::FakeIp);
    assert_eq!(
        config.dns.cache_algorithm,
        xudao_config::CacheAlgorithm::Arc
    );
    assert_eq!(config.dns.fake_ip_filter_mode, FakeIpFilterMode::Blacklist);
    assert_eq!(
        config.dns.fake_ip_range.map(|range| range.to_string()),
        Some("198.18.0.1/16".to_string())
    );
    assert_eq!(config.dns.nameservers.len(), 2);
    assert_eq!(config.dns.nameservers[0].value, "https://1.1.1.1/dns-query");
    assert_eq!(config.dns.nameservers[0].proxy.as_deref(), Some("auto"));
    assert_eq!(config.dns.default_nameservers.len(), 1);
    assert_eq!(config.dns.direct_nameservers.len(), 1);
    assert!(config.dns.direct_nameserver_follow_policy);
    assert_eq!(
        config.dns.nameserver_policy["geosite:private"][0]
            .value
            .as_str(),
        "system"
    );
    assert_eq!(config.dns.fake_ip_filter.len(), 2);
    assert_eq!(config.dns.prefer_h3, Some(false));

    let provider = &config.proxy_providers["primary"];
    assert_eq!(provider.kind, ProxyProviderKind::Http);
    assert_eq!(provider.proxy.as_deref(), Some("DIRECT"));
    assert_eq!(
        provider.headers["User-Agent"],
        vec!["clashmeta".to_string()]
    );
    assert_eq!(provider.additional_prefix.as_deref(), Some("[primary]"));
    assert_eq!(provider.health_check.expected_status, Some(204));
    assert_eq!(provider.health_check.timeout_ms, Some(5000));
    assert_eq!(
        provider.nodes,
        [
            "[primary]HK 01".to_string(),
            "[primary]JP 01".to_string(),
            "[primary]JP WS".to_string(),
            "[primary]VM 01".to_string(),
            "[primary]HY ports".to_string(),
            "[primary]JP Reality Vision".to_string(),
            "[primary]TUIC".to_string(),
            "[primary]JP Vision".to_string(),
            "[primary]TR WS".to_string()
        ]
    );
    assert!(matches!(
        config.resolve_outbound("[primary]HK 01"),
        Some(Outbound::Hysteria2(_))
    ));
    assert!(matches!(
        config.resolve_outbound("[primary]JP 01"),
        Some(Outbound::Vless(_))
    ));
    match config.resolve_outbound("[primary]JP WS") {
        Some(Outbound::Vless(settings)) => {
            let StreamTransport::WebSocket(ws) = &settings.transport else {
                panic!("expected WebSocket options");
            };
            assert_eq!(ws.path, "/ws");
            assert_eq!(ws.host.as_deref(), Some("example.invalid"));
            assert_eq!(
                settings.tls_profile,
                VlessTlsProfile::Browser(ClientFingerprint::Chrome)
            );
            assert!(settings.tls);
            assert_eq!(settings.udp, VlessUdpMode::Xudp);
        }
        other => panic!("expected VLESS WebSocket, got {other:?}"),
    }
    match config.resolve_outbound("[primary]VM 01") {
        Some(Outbound::Vmess(settings)) => {
            assert_eq!(settings.cipher, "auto");
            assert_eq!(settings.alter_id, 0);
            assert!(settings.tls);
            assert_eq!(settings.sni.as_deref(), Some("example.invalid"));
            assert_eq!(settings.transport, StreamTransport::Tcp);
        }
        other => panic!("expected VMess, got {other:?}"),
    }
    match config.resolve_outbound("[primary]TR WS") {
        Some(Outbound::Trojan(settings)) => {
            let StreamTransport::WebSocket(ws) = &settings.transport else {
                panic!("expected WebSocket options");
            };
            assert_eq!(ws.path, "/trojan");
            assert_eq!(ws.host.as_deref(), Some("example.invalid"));
            assert!(settings.skip_cert_verify);
        }
        other => panic!("expected Trojan WebSocket, got {other:?}"),
    }
    assert!(config.resolve_outbound("[primary]JP Reality").is_none());
    let Some(Outbound::Vless(vision_plain)) = config.resolve_outbound("[primary]JP Vision") else {
        panic!("expected a VLESS Vision outbound");
    };
    assert!(vision_plain.tls);
    assert_eq!(vision_plain.transport, StreamTransport::Tcp);
    assert_eq!(vision_plain.tls_profile, VlessTlsProfile::Vision(None));
    assert_eq!(vision_plain.udp, VlessUdpMode::Disabled);
    let hk = match config.resolve_outbound("[primary]HK 01") {
        Some(Outbound::Hysteria2(settings)) => settings,
        other => panic!("expected Hysteria2, got {other:?}"),
    };
    assert!(hk.skip_cert_verify);
    assert_eq!(hk.fingerprint, Some([0xab; 32]));
    let Some(Outbound::Vless(vision)) = config.resolve_outbound("[primary]JP Reality Vision")
    else {
        panic!("expected a REALITY Vision outbound");
    };
    assert!(matches!(
        vision.tls_profile,
        VlessTlsProfile::RealityVision {
            fingerprint: ClientFingerprint::Ios,
            ..
        }
    ));
    assert!(!vision.skip_cert_verify);
    assert_eq!(vision.udp, VlessUdpMode::Xudp);
    assert!(
        loaded
            .warnings
            .iter()
            .all(|w| !w.contains("vless-reality-tcp-only"))
    );
    assert!(matches!(
        config.resolve_outbound("[primary]TUIC"),
        Some(Outbound::Tuic(_))
    ));
    assert!(
        loaded
            .warnings
            .iter()
            .any(|w| w.starts_with("1 proxy node(s) enable skip-cert-verify"))
    );
    assert!(
        loaded
            .warnings
            .iter()
            .any(|w| w.starts_with("1 VLESS REALITY Vision proxy node(s)")
                && w.contains("[vless-reality-skip-cert-verify]"))
    );
    let hopping = match config.resolve_outbound("[primary]HY ports") {
        Some(Outbound::Hysteria2(settings)) => settings.hopping.as_ref().expect("hop set"),
        other => panic!("expected Hysteria2, got {other:?}"),
    };
    assert_eq!(hopping.port_spec(), "60000-65530");
    assert_eq!(hopping.interval_secs(), 30..=30);

    let auto = &config.groups["自动选择"];
    assert_eq!(auto.kind, GroupKind::UrlTest);
    assert_eq!(auto.members, provider.nodes);
    assert_eq!(auto.expected_status, Some(204));
    assert_eq!(auto.max_failed_times, Some(2));
    assert_eq!(auto.timeout_ms, Some(5000));
    assert_eq!(auto.tolerance_ms, Some(80));
    assert_eq!(auto.empty_fallback.as_deref(), Some("REJECT"));
    assert_eq!(auto.providers, ["primary"]);

    let manual = &config.groups["手动节点"];
    assert_eq!(manual.default_selected.as_deref(), Some("[primary]HK 01"));

    let stable = &config.groups["稳定优选"];
    assert_eq!(
        stable.members,
        [
            "[primary]JP 01".to_string(),
            "[primary]VM 01".to_string(),
            "[primary]HY ports".to_string(),
            "[primary]JP Reality Vision".to_string(),
            "[primary]TUIC".to_string(),
            "[primary]JP Vision".to_string()
        ]
    );
    let empty = &config.groups["仅美国"];
    assert_eq!(empty.members, ["REJECT".to_string()]);

    assert!(config.rules.iter().any(|rule| matches!(
        rule,
        Rule::IpCidr {
            value: ipnet::IpNet::V6(_),
            no_resolve: true,
            ..
        }
    )));
    assert!(config.rules.iter().any(|rule| matches!(
        rule,
        Rule::ProcessName { value, .. } if value == "udpxy"
    )));
    assert!(
        config
            .rules
            .iter()
            .any(|rule| matches!(rule, Rule::And { .. }))
    );
    assert!(config.rules.iter().any(|rule| matches!(
        rule,
        Rule::GeoSite { code, .. } if code == "STEAM@CN"
    )));
    assert!(config.rules.iter().any(|rule| matches!(
        rule,
        Rule::GeoIp {
            code,
            no_resolve: true,
            ..
        } if code == "CN"
    )));
    assert!(config.rules.iter().any(|rule| matches!(
        rule,
        Rule::RuleSet { name, target, .. }
            if name == "ads" && target == "REJECT"
    )));
    assert!(matches!(
        config.rules.last(),
        Some(Rule::Match { target }) if target == "默认线路"
    ));

    assert!(
        loaded
            .warnings
            .iter()
            .all(|warning| !warning.contains("fixture-secret"))
    );
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("tun.stack"))
    );
    assert!(
        !loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("unsupported kind: `vmess`"))
    );
    assert!(
        loaded.warnings.iter().any(
            |warning| warning.contains("REALITY requires a chrome, safari, or ios fingerprint")
        )
    );
    assert!(
        !loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("port hopping"))
    );
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("geoip.dat"))
    );
}

#[test]
fn deferred_desktop_subscription_recovers_the_same_tls_settings_as_a_cache_load() {
    let fixture = fixture_dir();
    let path = fixture.join("config.yaml");
    let temp = tempfile::tempdir().expect("temporary data directory");
    let data = temp.path();
    fs::create_dir(data.join("ruleset")).expect("rule cache directory");
    fs::copy(
        fixture.join("ruleset/ads.yaml"),
        data.join("ruleset/ads.yaml"),
    )
    .expect("cached rule provider");
    let config = prepare_from_path_with_routes(&path, data, &|_, outbound, _, _| {
        assert_eq!(outbound, "DIRECT");
        Err(ProviderRefreshError::new(
            "fetch-timeout",
            "fixture timeout",
        ))
    })
    .expect("deferred subscription")
    .publish()
    .expect("publish cold start")
    .config;
    let source = ProviderSource::Proxy;
    assert_eq!(
        config
            .provider_source
            .as_ref()
            .unwrap()
            .provider_initial_failure(source, "primary"),
        Some("fetch-timeout")
    );
    let cache = data.join("proxy_provider/primary.yaml");
    let body = fs::read_to_string(fixture.join("proxy_provider/primary.yaml"))
        .expect("subscription fixture");
    let invalid = body.replace(&"ab".repeat(32), "invalid-fixture-pin");
    let rejected = config
        .prepare_provider_update(&config.rules, source, "primary", Some(invalid.into_bytes()))
        .err()
        .expect("invalid pin rejects the update");
    assert_eq!(rejected.code(), "provider-candidate-invalid");
    assert!(!rejected.to_string().contains("invalid-fixture-pin"));
    assert!(!cache.exists());

    let mut prepared = config
        .prepare_provider_update(&config.rules, source, "primary", Some(body.into_bytes()))
        .expect("recover subscription");
    let candidate = prepared.config.take().expect("changed provider");
    let warnings = std::mem::take(&mut prepared.warnings);
    assert!(
        !candidate
            .provider_source
            .as_ref()
            .unwrap()
            .is_provider_deferred(source, "primary")
    );
    assert!(!cache.exists());
    prepared.publish(|| {}).expect("commit the validated cache");
    let reloaded = prepare_from_path_with_routes(&path, data, &|_, _, _, _| {
        panic!("unexpected download with warm caches")
    })
    .expect("load committed cache")
    .publish()
    .expect("publish warm start");
    assert_eq!(candidate.outbounds, reloaded.config.outbounds);
    assert_eq!(candidate.proxy_providers, reloaded.config.proxy_providers);
    assert_eq!(candidate.groups, reloaded.config.groups);
    for name in ["[primary]JP Reality Vision", "[primary]JP WS"] {
        assert!(
            matches!(candidate.resolve_outbound(name), Some(Outbound::Vless(node)) if node.udp == VlessUdpMode::Xudp)
        );
    }
    let tls_warnings = |warnings: Vec<String>| {
        assert!(
            warnings
                .iter()
                .all(|w| !w.contains("vless-reality-tcp-only"))
        );
        warnings
            .into_iter()
            .filter(|w| w.contains("skip-cert-verify") || w.contains("[vless-packetaddr-tcp-only]"))
            .collect::<Vec<_>>()
    };
    assert_eq!(tls_warnings(warnings), tls_warnings(reloaded.warnings));
}

#[test]
fn loads_real_mihomo_config_when_configured() {
    let Some(path) = std::env::var_os("XUDAO_MIHOMO_CONFIG") else {
        return;
    };
    let path = PathBuf::from(path);
    let data = std::env::var_os("XUDAO_MIHOMO_DATA")
        .map(PathBuf::from)
        .or_else(|| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));

    let loaded = load_from_path_with_base(&path, &data).expect("real config should load");
    assert!(!loaded.config.outbounds.is_empty());
    assert!(loaded.config.tun.as_ref().is_some_and(|tun| tun.enable));
    assert!(!loaded.config.proxy_providers.is_empty());
    assert!(!loaded.config.groups.is_empty());
    assert_eq!(loaded.config.dns.mode, DnsMode::FakeIp);
    let auto = loaded
        .config
        .groups
        .get("自动选择")
        .expect("自动选择 group");
    let source = loaded
        .config
        .provider_source
        .as_ref()
        .expect("provider source");
    if auto
        .providers
        .iter()
        .any(|name| source.is_provider_deferred(ProviderSource::Proxy, name))
    {
        assert!(
            !auto.members.is_empty(),
            "expected a surviving member or fallback"
        );
        assert!(auto.members.iter().all(|member| {
            loaded.config.resolve_outbound(member).is_some()
                || loaded
                    .config
                    .groups
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case(member))
        }));
    } else {
        assert!(auto.members.len() >= 50, "members={}", auto.members.len());
    }

    let has_geoip = data.join("GeoIP.dat").exists() || data.join("geoip.dat").exists();
    let has_geosite = data.join("GeoSite.dat").exists() || data.join("geosite.dat").exists();
    if has_geoip && has_geosite {
        assert!(
            !has_unexpanded_geo(&loaded.config.rules),
            "geo rules should expand from the data directory"
        );
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geoip.dat was not found"))
        );
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geosite.dat was not found"))
        );
    }
}

#[test]
fn maps_conventional_and_custom_listeners_with_udp_and_users() {
    let yaml = r#"
mixed-port: 7890
authentication: ['global:pass']
listeners:
  - name: socks-in
    type: socks
    port: 10808
    udp: false
    users:
      - username: local
        password: secret
  - name: mixed-in
    type: mixed
    port: 10809
rules: ['MATCH,DIRECT']
"#;
    let loaded = parse_mihomo(yaml).expect("mapped listeners");
    let config = loaded.config;
    assert!(config.inbound_access.contains_key("mixed"));
    assert!(config.inbound_access.contains_key("socks-in"));
    assert!(config.inbound_access.contains_key("mixed-in"));
    assert!(!config.inbound_udp_enabled("socks-in"));
    assert!(config.inbound_udp_enabled("mixed-in"));

    let xudao_common::inbound::InboundAccess::Authenticate(verifier) =
        config.resolve_inbound_access("socks-in", "127.0.0.1".parse().expect("ip"))
    else {
        panic!("local users should authenticate");
    };
    assert!(verifier.verify(b"local", b"secret"));
    assert!(!verifier.verify(b"global", b"pass"));

    let xudao_common::inbound::InboundAccess::Authenticate(verifier) =
        config.resolve_inbound_access("mixed-in", "127.0.0.1".parse().expect("ip"))
    else {
        panic!("inherited global users should authenticate");
    };
    assert!(verifier.verify(b"global", b"pass"));

    let loaded = parse_mihomo("mixed-port: 7890\nlan-allowed-ips: []\nrules: ['MATCH,DIRECT']\n")
        .expect("explicit empty allow list");
    assert!(matches!(
        loaded
            .config
            .resolve_inbound_access("mixed", "192.0.2.1".parse().expect("ip")),
        xudao_common::inbound::InboundAccess::Deny
    ));
}

#[test]
fn duplicate_listeners_and_field_free_configs_stay_safe() {
    let duplicate = r#"
listeners:
  - {name: same, type: socks, port: 10808}
  - {name: same, type: http, port: 10809}
rules: ['MATCH,DIRECT']
"#;
    let error = parse_mihomo(duplicate).expect_err("duplicate listener name");
    assert!(error.to_string().contains("[mihomo-inbound-access]"));

    let loaded =
        parse_mihomo("mixed-port: 7890\nrules: ['MATCH,DIRECT']\n").expect("no access fields");
    assert!(loaded.config.inbound_access.is_empty());
    assert!(loaded.config.inbound_udp_enabled("mixed"));
}

#[test]
fn anonymous_udp_false_listeners_disable_udp() {
    let yaml = r#"
listeners:
  - {name: anon-socks, type: socks, port: 10808, udp: false}
  - {name: anon-mixed, type: mixed, port: 10809, udp: false, users: []}
rules: ['MATCH,DIRECT']
"#;
    let loaded = parse_mihomo(yaml).expect("anonymous udp-disabled listeners");
    let config = loaded.config;
    for name in ["anon-socks", "anon-mixed"] {
        assert!(config.inbound_access.contains_key(name));
        assert!(!config.inbound_udp_enabled(name));
        assert!(matches!(
            config.resolve_inbound_access(name, "127.0.0.1".parse().expect("ip")),
            xudao_common::inbound::InboundAccess::Exempt
        ));
    }
}

#[test]
fn malformed_listener_exposure_fields_fail_closed() {
    for listener in [
        "{name: bad-udp, type: socks, port: 10808, udp: 'false'}",
        "{name: bad-listen, type: socks, port: 10808, listen: 123}",
        "{name: zero-port, type: socks, port: 0}",
        "{name: http-udp, type: http, port: 10808, udp: false}",
        "{name: \"bad\\nname\", type: socks, port: 10808}",
    ] {
        let yaml = format!("listeners:\n  - {listener}\nrules: ['MATCH,DIRECT']\n");
        let error = parse_mihomo(&yaml).expect_err("malformed listener");
        let message = error.to_string();
        assert!(message.contains("[mihomo-inbound-access]"), "{message}");
        assert!(!message.contains("bad-udp"), "{message}");
        assert!(!message.contains("bad\\nname"), "{message}");
    }

    let duplicate = r#"
listeners:
  - {name: Case, type: socks, port: 10808}
  - {name: case, type: http, port: 10809}
rules: ['MATCH,DIRECT']
"#;
    let error = parse_mihomo(duplicate).expect_err("case-only duplicate name");
    assert!(error.to_string().contains("[mihomo-inbound-access]"));
    assert!(!error.to_string().contains("Case"));
}

#[test]
fn global_credentials_are_validated_even_when_overridden() {
    let yaml = r#"
mixed-port: 7890
authentication: ['user:']
listeners:
  - name: local
    type: socks
    port: 10808
    users:
      - username: local
        password: pass
rules: ['MATCH,DIRECT']
"#;
    let error = parse_mihomo(yaml).expect_err("invalid global credential");
    assert!(error.to_string().contains("[mihomo-inbound-access]"));
    assert!(!error.to_string().contains("user:"));
}

#[test]
fn invalid_cidrs_and_explicit_empty_lists_are_classified() {
    let error = parse_mihomo(
        "mixed-port: 7890\nlan-allowed-ips: ['not-a-cidr']\nrules: ['MATCH,DIRECT']\n",
    )
    .expect_err("invalid CIDR");
    assert!(error.to_string().contains("[mihomo-inbound-access]"));
    assert!(!error.to_string().contains("not-a-cidr"));

    let loaded = parse_mihomo(
        "mixed-port: 7890\nauthentication: []\nlan-disallowed-ips: []\nskip-auth-prefixes: []\nrules: ['MATCH,DIRECT']\n",
    )
    .expect("explicit empty non-restricting lists");
    assert!(loaded.config.inbound_access.is_empty());
    assert!(loaded.config.inbound_udp_enabled("mixed"));

    let loaded = parse_mihomo("mixed-port: 7890\nlan-allowed-ips: []\nrules: ['MATCH,DIRECT']\n")
        .expect("explicit empty allow list");
    assert!(matches!(
        loaded
            .config
            .resolve_inbound_access("mixed", "192.0.2.1".parse().expect("ip")),
        xudao_common::inbound::InboundAccess::Deny
    ));
}
