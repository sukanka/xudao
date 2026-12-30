//! mihomo compatibility corpus.
//!
//! Every fixture under `tests/compat/mihomo/<name>/config.yaml` is loaded
//! through the public `xudao-config` loader and checked against semantic
//! expectations. The fixtures are self-contained: HTTP providers ship a
//! committed cache, so the corpus never touches the network and needs no
//! privileges.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use xudao_common::vless::{ClientFingerprint, VlessTlsProfile};
use xudao_config::{
    DnsMode, EbpfConfig, FakeIpFilterMode, FindProcessMode, GroupKind, LoadedConfig, LogLevel,
    Mode, Outbound, ProxyProviderKind, SmuxProtocol, SnifferProtocol, StreamTransport,
    load_from_path_with_base,
};
use xudao_rules::{Engine, Flow, IntRanges, Network, Rule, RuleSetBehavior, RuleSetMatcher};

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests")
        .join("compat")
        .join("mihomo")
}

fn load(fixture: &str) -> LoadedConfig {
    let directory = corpus_root().join(fixture);
    let path = directory.join("config.yaml");
    load_from_path_with_base(&path, &directory)
        .unwrap_or_else(|error| panic!("fixture `{fixture}` should load: {error}"))
}

fn has_warning(loaded: &LoadedConfig, needle: &str) -> bool {
    loaded
        .warnings
        .iter()
        .any(|warning| warning.contains(needle))
}

fn assert_warning(loaded: &LoadedConfig, needle: &str) {
    assert!(
        has_warning(loaded, needle),
        "missing warning `{needle}`; warnings: {:#?}",
        loaded.warnings
    );
}

fn assert_no_warning(loaded: &LoadedConfig, needle: &str) {
    assert!(
        !has_warning(loaded, needle),
        "unexpected warning `{needle}`; warnings: {:#?}",
        loaded.warnings
    );
}

#[test]
fn inbounds_fixture() {
    let loaded = load("inbounds");
    let config = &loaded.config;

    assert_eq!(config.mode, Mode::Rule);
    assert_eq!(config.log_level, LogLevel::Warn);
    assert!(config.ipv6);
    assert!(config.allow_lan);
    assert_eq!(config.bind_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(config.interface_name.as_deref(), Some("eth0"));
    assert_eq!(config.routing_mark, Some(100));
    assert_warning(&loaded, "`routing-mark` is ignored");
    assert_eq!(config.keep_alive_idle_secs, Some(30));
    assert_eq!(config.keep_alive_interval_secs, Some(15));
    assert_eq!(config.unified_delay, Some(true));
    assert_eq!(config.tcp_concurrent, Some(true));
    assert_eq!(config.find_process_mode, Some(FindProcessMode::Strict));

    let api = config.api.as_ref().expect("external-controller");
    assert_eq!(api.listen, "127.0.0.1:9090".parse().expect("address"));
    assert_eq!(api.secret.as_deref(), Some("fixture-secret"));

    assert_eq!(config.inbounds.len(), 3);
    let mixed = config
        .inbounds
        .iter()
        .find(|inbound| inbound.name == "mixed")
        .expect("mixed inbound");
    assert_eq!(mixed.listen, "127.0.0.1:7890".parse().expect("address"));
    assert!(mixed.protocols.socks);
    assert!(mixed.protocols.http);
    assert!(!mixed.transparent);

    let http = config
        .inbounds
        .iter()
        .find(|inbound| inbound.name == "http")
        .expect("http inbound");
    assert_eq!(http.listen, "127.0.0.1:7891".parse().expect("address"));
    assert!(!http.protocols.socks);
    assert!(http.protocols.http);

    let socks = config
        .inbounds
        .iter()
        .find(|inbound| inbound.name == "socks")
        .expect("socks inbound");
    assert_eq!(socks.listen, "127.0.0.1:7892".parse().expect("address"));
    assert!(socks.protocols.socks);
    assert!(!socks.protocols.http);
}

#[test]
fn proxies_fixture() {
    let loaded = load("proxies");
    let config = &loaded.config;

    // DIRECT and REJECT plus the eleven configured nodes.
    assert_eq!(config.outbounds.len(), 13);

    match config.resolve_outbound("socks-basic") {
        Some(Outbound::Socks5(settings)) => {
            assert_eq!(settings.server, "192.0.2.10");
            assert_eq!(settings.port, 1080);
            assert_eq!(settings.username.as_deref(), Some("fixture-user"));
            assert_eq!(settings.password.as_deref(), Some("fixture-password"));
        }
        other => panic!("expected SOCKS5, got {other:?}"),
    }
    match config.resolve_outbound("http-basic") {
        Some(Outbound::Http(settings)) => {
            assert_eq!(settings.server, "192.0.2.11");
            assert_eq!(settings.port, 8080);
            assert_eq!(settings.username.as_deref(), Some("fixture-user"));
        }
        other => panic!("expected HTTP, got {other:?}"),
    }
    match config.resolve_outbound("ss-legacy") {
        Some(Outbound::Shadowsocks(settings)) => {
            assert_eq!(settings.method, "chacha20-poly1305");
            assert_eq!(settings.server, "192.0.2.12");
            assert_eq!(settings.port, 8388);
        }
        other => panic!("expected Shadowsocks, got {other:?}"),
    }
    match config.resolve_outbound("ss-2022") {
        Some(Outbound::Shadowsocks(settings)) => {
            assert_eq!(settings.method, "2022-blake3-aes-256-gcm");
            assert_eq!(settings.password, "fixture-ss2022-psk");
        }
        other => panic!("expected Shadowsocks 2022, got {other:?}"),
    }
    match config.resolve_outbound("trojan-tcp") {
        Some(Outbound::Trojan(settings)) => {
            assert_eq!(settings.port, 443);
            assert_eq!(settings.sni.as_deref(), Some("trojan.example.invalid"));
            assert!(!settings.skip_cert_verify);
            assert_eq!(settings.transport, StreamTransport::Tcp);
        }
        other => panic!("expected Trojan, got {other:?}"),
    }
    match config.resolve_outbound("trojan-ws") {
        Some(Outbound::Trojan(settings)) => {
            let StreamTransport::WebSocket(ws) = &settings.transport else {
                panic!("expected WebSocket options");
            };
            assert_eq!(ws.path, "/trojan");
            assert_eq!(ws.host.as_deref(), Some("cdn.example.invalid"));
        }
        other => panic!("expected Trojan WebSocket, got {other:?}"),
    }
    match config.resolve_outbound("vless-tcp") {
        Some(Outbound::Vless(settings)) => {
            assert!(settings.tls);
            assert_eq!(settings.sni.as_deref(), Some("vless.example.invalid"));
            assert_eq!(settings.transport, StreamTransport::Tcp);
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
    match config.resolve_outbound("vless-ws") {
        Some(Outbound::Vless(settings)) => {
            assert!(settings.tls);
            let StreamTransport::WebSocket(ws) = &settings.transport else {
                panic!("expected WebSocket options");
            };
            assert_eq!(ws.path, "/vless");
            assert_eq!(ws.host.as_deref(), Some("cdn.example.invalid"));
        }
        other => panic!("expected VLESS WebSocket, got {other:?}"),
    }
    match config.resolve_outbound("vmess-tcp") {
        Some(Outbound::Vmess(settings)) => {
            assert_eq!(settings.cipher, "aes-128-gcm");
            assert_eq!(settings.alter_id, 0);
            assert!(settings.tls);
            assert_eq!(settings.sni.as_deref(), Some("vmess.example.invalid"));
        }
        other => panic!("expected VMess, got {other:?}"),
    }
    match config.resolve_outbound("vmess-ws") {
        Some(Outbound::Vmess(settings)) => {
            assert_eq!(settings.cipher, "chacha20-poly1305");
            let StreamTransport::WebSocket(ws) = &settings.transport else {
                panic!("expected WebSocket options");
            };
            assert_eq!(ws.path, "/vmess");
            assert_eq!(ws.host.as_deref(), Some("cdn.example.invalid"));
            assert_eq!(ws.headers["X-Node"], "fixture");
        }
        other => panic!("expected VMess WebSocket, got {other:?}"),
    }
    match config.resolve_outbound("hysteria2") {
        Some(Outbound::Hysteria2(settings)) => {
            assert_eq!(settings.port, 8443);
            assert_eq!(settings.sni.as_deref(), Some("hy2.example.invalid"));
            assert_eq!(settings.obfs_password.as_deref(), Some("fixture-obfs"));
        }
        other => panic!("expected Hysteria2, got {other:?}"),
    }

    assert_no_warning(&loaded, "skipped");
    assert_no_warning(&loaded, "ignored unsupported proxy fields");
    assert_no_warning(&loaded, "port hopping");
}

#[test]
fn groups_fixture() {
    let loaded = load("groups");
    let config = &loaded.config;

    assert_eq!(config.groups.len(), 10);

    let manual = &config.groups["manual"];
    assert_eq!(manual.kind, GroupKind::Select);
    assert_eq!(manual.members, ["node-a", "node-b"]);
    assert_eq!(manual.default_selected.as_deref(), Some("node-b"));
    assert_eq!(
        manual.icon.as_deref(),
        Some("https://example.invalid/icons/manual.png")
    );

    let fastest = &config.groups["fastest"];
    assert_eq!(fastest.kind, GroupKind::UrlTest);
    assert_eq!(fastest.members, ["node-a", "node-b", "node-c"]);
    assert_eq!(
        fastest.url.as_deref(),
        Some("https://example.invalid/generate_204")
    );
    assert_eq!(fastest.interval_secs, Some(120));
    assert_eq!(fastest.tolerance_ms, Some(50));
    assert_eq!(fastest.expected_status, Some(204));
    assert_eq!(fastest.max_failed_times, Some(3));
    assert_eq!(fastest.timeout_ms, Some(4000));
    assert_eq!(fastest.lazy, Some(true));

    let failover = &config.groups["failover"];
    assert_eq!(failover.kind, GroupKind::Fallback);
    assert_eq!(failover.members, ["node-a", "node-c"]);
    assert_eq!(
        failover.url.as_deref(),
        Some("http://example.invalid/generate_204")
    );
    assert_eq!(failover.interval_secs, Some(60));

    let balanced = &config.groups["balanced"];
    assert_eq!(balanced.kind, GroupKind::LoadBalance);
    assert_eq!(balanced.members, ["node-a", "node-b"]);

    let empty = &config.groups["empty"];
    assert_eq!(empty.kind, GroupKind::Select);
    assert_eq!(empty.members, ["REJECT"]);
    assert_eq!(empty.empty_fallback.as_deref(), Some("REJECT"));

    // include-all: explicit members, sorted top-level proxies, then provider
    // nodes in provider-name order with each provider's file order preserved.
    let all_nodes = &config.groups["all-nodes"];
    assert_eq!(
        all_nodes.members,
        [
            "DIRECT",
            "node-a",
            "node-b",
            "node-c",
            "HK 01",
            "HK 02",
            "HK backup",
            "JP 01",
            "JP 02",
        ]
    );
    assert_eq!(all_nodes.providers, ["hk", "jp"]);

    // include-all-proxies covers top-level proxies only.
    let top_level = &config.groups["top-level"];
    assert_eq!(top_level.members, ["node-a", "node-b", "node-c"]);
    assert!(top_level.providers.is_empty());

    // include-all-providers ignores `use` and applies exclude-type to every
    // provider node.
    let provider_only = &config.groups["provider-only"];
    assert_eq!(provider_only.members, ["HK 01", "HK 02", "JP 01", "JP 02"]);
    assert_eq!(provider_only.providers, ["hk", "jp"]);

    // Region filters only affect provider-derived members. Explicit members
    // are stable-deduped, keep their order, and ignore the name filter.
    let regional = &config.groups["regional"];
    assert_eq!(
        regional.members,
        ["DIRECT", "JP 02", "HK 01", "HK 02", "HK backup"]
    );
    assert_eq!(regional.providers, ["hk", "jp"]);

    // An automatic group filtered to nothing must use empty-fallback, not
    // DIRECT.
    let empty_auto = &config.groups["empty-auto"];
    assert_eq!(empty_auto.members, ["REJECT"]);
    assert_eq!(empty_auto.empty_fallback.as_deref(), Some("REJECT"));
}

#[test]
fn dns_fixture() {
    let loaded = load("dns");
    let config = &loaded.config;

    assert!(config.ipv6);
    let dns = &config.dns;
    assert!(dns.enable);
    assert_eq!(dns.listen, Some("127.0.0.1:1053".parse().expect("address")));
    assert_eq!(dns.mode, DnsMode::FakeIp);
    assert!(dns.ipv6);
    assert_eq!(
        dns.fake_ip_range.expect("fake-IP range").to_string(),
        "198.18.0.1/16"
    );
    assert_eq!(dns.fake_ip_filter_mode, FakeIpFilterMode::Whitelist);
    assert_eq!(
        dns.fake_ip_filter,
        ["geosite:private", "+.lan", "time.*.example.invalid"]
    );
    assert!(!dns.use_hosts);
    assert!(!dns.use_system_hosts);
    assert!(!dns.respect_rules);
    assert_no_warning(&loaded, "respect-rules");

    assert_eq!(dns.nameservers.len(), 4);
    assert_eq!(dns.nameservers[0].value, "https://1.1.1.1/dns-query");
    assert_eq!(dns.nameservers[0].proxy.as_deref(), Some("proxy"));
    assert_eq!(dns.nameservers[1].value, "tls://dns.example.invalid:853");
    assert_eq!(dns.nameservers[1].proxy, None);
    assert_eq!(dns.nameservers[2].value, "udp://223.5.5.5");
    assert_eq!(dns.nameservers[3].value, "system");

    assert_eq!(dns.fallback.len(), 1);
    assert_eq!(dns.fallback[0].value, "tcp://9.9.9.9:53");
    assert_eq!(dns.default_nameservers.len(), 2);
    assert_eq!(dns.default_nameservers[0].value, "223.5.5.5");
    assert_eq!(dns.proxy_server_nameservers.len(), 1);
    assert_eq!(
        dns.proxy_server_nameservers[0].value,
        "https://dns.example.invalid/dns-query"
    );
    assert_eq!(
        dns.proxy_server_nameservers[0].proxy.as_deref(),
        Some("DIRECT")
    );

    assert_eq!(
        dns.nameserver_policy.keys().collect::<Vec<_>>(),
        [
            "+.example.invalid",
            "geosite:private",
            "time.*.example.invalid"
        ]
    );
    assert_eq!(dns.nameserver_policy["geosite:private"][0].value, "system");
    assert_eq!(
        dns.nameserver_policy["time.*.example.invalid"][0].value,
        "223.5.5.5"
    );

    assert_eq!(dns.direct_nameservers.len(), 1);
    assert_eq!(
        dns.direct_nameservers[0].value,
        "https://223.5.5.5/dns-query"
    );
    assert!(dns.direct_nameserver_follow_policy);
    assert_eq!(dns.prefer_h3, Some(false));
}

#[test]
fn tun_fixture() {
    let loaded = load("tun");
    let config = &loaded.config;

    let tun = config.tun.as_ref().expect("tun");
    assert!(tun.enable);
    assert_eq!(tun.device.as_deref(), Some("xudao-test"));
    assert_eq!(tun.stack.as_deref(), Some("system"));
    assert_eq!(tun.auto_route, Some(true));
    assert_eq!(tun.auto_redirect, Some(false));
    assert_eq!(tun.auto_detect_interface, Some(false));
    assert_eq!(tun.strict_route, Some(true));
    assert_eq!(tun.dns_hijack, ["any:53", "tcp://any:53"]);
    assert_eq!(
        tun.route_exclude_address
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.0/8", "2001:db8::/32"]
    );
    assert_eq!(tun.mtu, Some(9000));

    assert_warning(&loaded, "tun.stack `system` is ignored");
    assert_warning(&loaded, "tun.auto-redirect=false is approximated");
    assert_warning(&loaded, "tun.strict-route is not enforced");
    assert_no_warning(&loaded, "tun.auto-detect-interface");
    assert!(tun.hijacks_dns(Network::Tcp));
    assert!(tun.hijacks_dns(Network::Udp));
    assert!(!has_warning(&loaded, "TCP DNS hijack"));
}

#[test]
fn rule_providers_fixture() {
    let loaded = load("rule-providers");
    let config = &loaded.config;

    assert_eq!(config.rules.len(), 7);
    match &config.rules[0] {
        Rule::RuleSet {
            name,
            behavior,
            matcher,
            target,
        } => {
            assert_eq!(name, "local-domain");
            assert_eq!(*behavior, RuleSetBehavior::Domain);
            assert!(matches!(matcher, RuleSetMatcher::Domain(_)));
            assert_eq!(target, "REJECT");
        }
        other => panic!("expected domain rule set, got {other:?}"),
    }
    match &config.rules[1] {
        Rule::RuleSet {
            name,
            behavior,
            matcher,
            target,
        } => {
            assert_eq!(name, "local-ip");
            assert_eq!(*behavior, RuleSetBehavior::IpCidr);
            assert!(matches!(matcher, RuleSetMatcher::Ip(_)));
            assert_eq!(target, "DIRECT");
        }
        other => panic!("expected IP rule set, got {other:?}"),
    }
    assert_eq!(
        config.rules[2],
        Rule::DomainSuffix {
            value: "classical.example.invalid".to_string(),
            target: "REJECT".to_string(),
        }
    );
    match &config.rules[3] {
        Rule::IpCidr {
            value,
            target,
            no_resolve,
        } => {
            assert_eq!(value.to_string(), "198.51.100.0/24");
            assert_eq!(target, "REJECT");
            assert!(no_resolve);
        }
        other => panic!("expected expanded classical IP rule, got {other:?}"),
    }
    match &config.rules[4] {
        Rule::RuleSet { name, target, .. } => {
            assert_eq!(name, "remote-domain");
            assert_eq!(target, "REJECT");
        }
        other => panic!("expected cached HTTP rule set, got {other:?}"),
    }
    match &config.rules[5] {
        Rule::RuleSet { name, target, .. } => {
            assert_eq!(name, "local-text");
            assert_eq!(target, "DIRECT");
        }
        other => panic!("expected text rule set, got {other:?}"),
    }
    assert_eq!(
        config.rules[6],
        Rule::Match {
            target: "DIRECT".to_string(),
        }
    );

    assert_eq!(config.rule_providers["local-domain"].rule_count, 3);
    assert_eq!(config.rule_providers["local-domain"].behavior, "domain");
    assert_eq!(
        config.rule_providers["local-domain"].kind,
        ProxyProviderKind::File
    );
    assert_eq!(config.rule_providers["local-ip"].rule_count, 2);
    assert_eq!(config.rule_providers["local-ip"].behavior, "ipcidr");
    assert_eq!(config.rule_providers["local-classical"].rule_count, 2);
    assert_eq!(config.rule_providers["local-text"].rule_count, 2);
    assert_eq!(config.rule_providers["local-text"].format, "text");

    assert_eq!(config.rule_providers["remote-domain"].rule_count, 2);
    assert_eq!(
        config.rule_providers["remote-domain"].kind,
        ProxyProviderKind::Http
    );
    let cache = &config.rule_provider_caches["remote-domain"];
    assert_eq!(
        cache.url.as_deref(),
        Some("https://example.invalid/rules/remote.yaml")
    );
    assert_eq!(cache.interval_secs, Some(300));
    assert_eq!(
        cache.path,
        corpus_root().join("rule-providers/rules/http-cache.yaml")
    );
    assert_eq!(cache.headers["User-Agent"], ["xudao-test"]);
    assert_no_warning(&loaded, "failed to");
}

#[test]
fn proxy_providers_fixture() {
    let loaded = load("proxy-providers");
    let config = &loaded.config;

    let local = &config.proxy_providers["local"];
    assert_eq!(local.kind, ProxyProviderKind::File);
    assert_eq!(
        local.nodes,
        ["[local] HK 01", "[local] JP 01", "[local] US 01"]
    );
    assert_eq!(local.additional_prefix.as_deref(), Some("[local] "));
    assert_eq!(local.filter.as_deref(), Some("^(?!.*backup)"));
    assert!(local.health_check.enabled);
    assert_eq!(local.health_check.expected_status, Some(204));
    assert_eq!(local.health_check.timeout_ms, Some(5000));

    let remote = &config.proxy_providers["remote"];
    assert_eq!(remote.kind, ProxyProviderKind::Http);
    assert_eq!(remote.nodes, ["[remote] SG 01"]);
    assert_eq!(remote.interval_secs, Some(3600));
    assert_eq!(
        remote.url.as_deref(),
        Some("https://example.invalid/subscription")
    );
    assert_eq!(remote.proxy.as_deref(), Some("DIRECT"));
    assert_eq!(
        remote.path,
        corpus_root().join("proxy-providers/providers/http.yaml")
    );

    assert!(matches!(
        config.resolve_outbound("[local] JP 01"),
        Some(Outbound::Shadowsocks(_))
    ));
    assert!(matches!(
        config.resolve_outbound("[remote] SG 01"),
        Some(Outbound::Trojan(_))
    ));

    let all = &config.groups["all"];
    assert_eq!(
        all.members,
        [
            "[local] HK 01",
            "[local] JP 01",
            "[local] US 01",
            "[remote] SG 01"
        ]
    );

    let fastest = &config.groups["fastest"];
    assert_eq!(fastest.members, ["[local] HK 01"]);
    assert_eq!(
        fastest.url.as_deref(),
        Some("https://example.invalid/generate_204")
    );
    assert_eq!(fastest.interval_secs, Some(300));
    assert_eq!(fastest.timeout_ms, Some(5000));
    assert_eq!(fastest.expected_status, Some(204));

    assert_eq!(config.groups["rejected"].members, ["REJECT"]);
    assert!(config.groups["manual"].default_selected.is_none());

    assert_warning(
        &loaded,
        "default-selected `[local] missing` is not a member",
    );
    assert_warning(&loaded, "adopting settings from proxy provider `local`");
    assert_eq!(remote.proxy.as_deref(), Some("DIRECT"));
}

#[test]
fn rules_fixture() {
    let loaded = load("rules");
    let config = &loaded.config;

    assert_eq!(config.find_process_mode, Some(FindProcessMode::Strict));
    let kinds: Vec<&str> = config.rules.iter().map(Rule::kind).collect();
    assert_eq!(
        kinds,
        [
            "Domain",
            "DomainSuffix",
            "DomainKeyword",
            "IPCIDR",
            "IPCIDR",
            "SrcIPCIDR",
            "SrcIPCIDR",
            "DstPort",
            "SrcPort",
            "InPort",
            "InName",
            "Network",
            "ProcessName",
            "ProcessPath",
            "Uid",
            "And",
            "Or",
            "Not",
            "GeoIP",
            "GeoIP",
            "GeoSite",
            "Match",
        ]
    );

    assert_eq!(
        config.rules[0],
        Rule::Domain {
            value: "exact.example.invalid".to_string(),
            target: "DIRECT".to_string(),
        }
    );
    assert_eq!(
        config.rules[1],
        Rule::DomainSuffix {
            value: "suffix.example.invalid".to_string(),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[2],
        Rule::DomainKeyword {
            value: "keyword".to_string(),
            target: "proxy".to_string(),
        }
    );
    match &config.rules[3] {
        Rule::IpCidr {
            value,
            target,
            no_resolve,
        } => {
            assert_eq!(value.to_string(), "192.0.2.0/24");
            assert_eq!(target, "DIRECT");
            assert!(no_resolve);
        }
        other => panic!("expected IPv4 CIDR, got {other:?}"),
    }
    match &config.rules[4] {
        Rule::IpCidr { value, .. } => assert_eq!(value.to_string(), "2001:db8::/32"),
        other => panic!("expected IPv6 CIDR, got {other:?}"),
    }
    match &config.rules[5] {
        Rule::SrcIpCidr { value, target } => {
            assert_eq!(value.to_string(), "198.51.100.0/24");
            assert_eq!(target, "proxy");
        }
        other => panic!("expected source IPv4 CIDR, got {other:?}"),
    }
    match &config.rules[6] {
        Rule::SrcIpCidr { value, target } => {
            assert_eq!(value.to_string(), "2001:db8:1::/48");
            assert_eq!(target, "proxy");
        }
        other => panic!("expected source IPv6 CIDR, got {other:?}"),
    }
    assert_eq!(
        config.rules[7],
        Rule::DstPort {
            value: IntRanges::ports("443").expect("ports"),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[8],
        Rule::SrcPort {
            value: IntRanges::ports("1024").expect("ports"),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[9],
        Rule::InPort {
            value: IntRanges::ports("7890").expect("ports"),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[10],
        Rule::InName {
            value: "mixed".to_string(),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[11],
        Rule::Network {
            value: Network::Udp,
            target: "DIRECT".to_string(),
        }
    );
    assert_eq!(
        config.rules[12],
        Rule::ProcessName {
            value: "curl".to_string(),
            target: "proxy".to_string(),
        }
    );
    assert_eq!(
        config.rules[13],
        Rule::ProcessPath {
            value: "/usr/bin/curl".to_string(),
            target: "REJECT".to_string(),
        }
    );
    assert_eq!(
        config.rules[14],
        Rule::Uid {
            value: IntRanges::uids("1000").expect("uids"),
            target: "REJECT".to_string(),
        }
    );
    match &config.rules[15] {
        Rule::And { rules, target } => {
            assert_eq!(target, "proxy");
            assert_eq!(rules.len(), 2);
            assert!(matches!(rules[0], Rule::DomainSuffix { .. }));
            assert!(matches!(&rules[1], Rule::DstPort { value, .. } if value.contains(443)));
        }
        other => panic!("expected AND rule, got {other:?}"),
    }
    match &config.rules[16] {
        Rule::Or { rules, target } => {
            assert_eq!(target, "DIRECT");
            assert_eq!(rules.len(), 2);
            assert!(matches!(rules[0], Rule::Network { .. }));
            assert!(matches!(rules[1], Rule::ProcessName { .. }));
        }
        other => panic!("expected OR rule, got {other:?}"),
    }
    match &config.rules[17] {
        Rule::Not { rules, target } => {
            assert_eq!(target, "media");
            assert_eq!(rules.len(), 1);
            assert!(matches!(rules[0], Rule::InName { .. }));
        }
        other => panic!("expected NOT rule, got {other:?}"),
    }
    match &config.rules[18] {
        Rule::GeoIpSet {
            code, no_resolve, ..
        } => {
            assert_eq!(code, "PRIVATE");
            assert!(!no_resolve);
        }
        other => panic!("GEOIP,PRIVATE should use built-in private ranges, got {other:?}"),
    }
    match &config.rules[19] {
        Rule::GeoIp {
            code,
            no_resolve,
            target,
        } => {
            assert_eq!(code, "CN");
            assert!(*no_resolve);
            assert_eq!(target, "DIRECT");
            assert_warning(&loaded, "geoip.dat was not found");
        }
        Rule::GeoIpSet { code, .. } => {
            assert_eq!(code, "CN");
            assert_no_warning(&loaded, "geoip.dat was not found");
        }
        other => panic!("expected GEOIP, got {other:?}"),
    }
    match &config.rules[20] {
        Rule::GeoSite { code, target } => {
            assert_eq!(code, "PRIVATE@CN");
            assert_eq!(target, "DIRECT");
            assert_warning(&loaded, "geosite.dat was not found");
        }
        Rule::GeoSiteSet { code, .. } => {
            assert_eq!(code, "PRIVATE@CN");
            assert_no_warning(&loaded, "geosite.dat was not found");
        }
        other => panic!("expected GEOSITE, got {other:?}"),
    }
    assert_eq!(
        config.rules[21],
        Rule::Match {
            target: "proxy".to_string(),
        }
    );
}

#[test]
fn geo_fixture() {
    let loaded = load("geo");
    let config = &loaded.config;

    assert_eq!(config.rules.len(), 4);
    let geoip_missing = has_warning(&loaded, "geoip.dat was not found");
    match &config.rules[0] {
        Rule::GeoIp {
            code,
            no_resolve,
            target,
        } => {
            assert!(geoip_missing, "unexpanded GEOIP should warn");
            assert_eq!(code, "CN");
            assert!(*no_resolve);
            assert_eq!(target, "DIRECT");
        }
        Rule::GeoIpSet { code, .. } => {
            assert!(!geoip_missing, "expanded GEOIP should not warn");
            assert_eq!(code, "CN");
        }
        other => panic!("expected GEOIP, got {other:?}"),
    }

    let geosite_missing = has_warning(&loaded, "geosite.dat was not found");
    match &config.rules[1] {
        Rule::GeoSite { code, target } => {
            assert!(geosite_missing, "unexpanded GEOSITE should warn");
            assert_eq!(code, "GEOLOCATION-!CN");
            assert_eq!(target, "DIRECT");
        }
        Rule::GeoSiteSet { code, .. } => {
            assert!(!geosite_missing, "expanded GEOSITE should not warn");
            assert_eq!(code, "GEOLOCATION-!CN");
        }
        other => panic!("expected GEOSITE, got {other:?}"),
    }

    match &config.rules[2] {
        Rule::GeoIpSet { code, .. } => assert_eq!(code, "PRIVATE"),
        other => panic!("GEOIP,PRIVATE should use built-in private ranges, got {other:?}"),
    }
    assert_eq!(
        config.rules[3],
        Rule::Match {
            target: "DIRECT".to_string(),
        }
    );

    if geoip_missing {
        assert_warning(&loaded, "1 GEOIP rule(s) are kept unexpanded");
    }
    if geosite_missing {
        assert_warning(&loaded, "1 GEOSITE rule(s) are kept unexpanded");
    }
}

#[test]
fn geosite_regex_fixture() {
    let loaded = load("geosite-regex");
    let config = &loaded.config;

    // The committed data is discovered next to the configuration, and the
    // invalid `GEOSITE-BAD` group stays dormant because no rule selects it.
    assert_no_warning(&loaded, "geosite.dat was not found");
    assert!(
        config
            .geosite_path
            .as_ref()
            .is_some_and(|path| path.ends_with("GeoSite.dat")),
        "geosite path: {:?}",
        config.geosite_path
    );
    assert_eq!(config.rules.len(), 4);

    let Rule::GeoSiteSet {
        code,
        matcher,
        target,
    } = &config.rules[1]
    else {
        panic!("expected expanded GEOSITE, got {:?}", config.rules[1]);
    };
    assert!(code.eq_ignore_ascii_case("geosite-test@CN"), "code={code}");
    assert_eq!(target, "proxy");
    assert!(matcher.matches("images-7.gog-statics.com"));
    assert!(matcher.matches("IMAGES-7.GOG-STATICS.COM."));
    // Inline flags survive while the hostname is ASCII-lowercased.
    assert!(matcher.matches("upper-insensitive.test"));
    // The `@CN` attribute excludes the unattributed regex.
    assert!(!matcher.matches("cdn12.downloads.test"));

    let Rule::GeoSiteSet {
        code,
        matcher,
        target,
    } = &config.rules[2]
    else {
        panic!("expected expanded GEOSITE, got {:?}", config.rules[2]);
    };
    assert!(code.eq_ignore_ascii_case("GEOSITE-TEST"), "code={code}");
    assert_eq!(target, "node");
    assert!(matcher.matches("cdn12.downloads.test"));
    assert!(matcher.matches("www.suffix.test"));
    assert!(matcher.matches("exact.test"));
    assert!(matcher.matches("www.keywordtest.test"));

    // Configured rule order is preserved: the literal domain wins before the
    // regex set, which wins before MATCH.
    let engine = Engine::new(config.rules.clone());
    for (host, expected) in [
        ("images.gog-statics.com", "DIRECT"),
        ("images-7.gog-statics.com", "proxy"),
        ("cdn12.downloads.test", "node"),
        ("unmatched.example", "DIRECT"),
    ] {
        let flow = Flow {
            ingress: Default::default(),
            domain: Some(host),
            dst_ip: None,
            dst_port: 443,
            src_ip: None,
            src_port: 0,
            inbound: None,
            inbound_port: 0,
            network: Network::Tcp,
            process_name: None,
            process_path: None,
            uid: None,
        };
        assert_eq!(engine.route(&flow), Some(expected), "host {host}");
    }
}

#[test]
fn ebpf_fixture() {
    let loaded = load("ebpf");
    let config = &loaded.config;

    assert_eq!(config.ebpf.enable, EbpfConfig::DEFAULT_ENABLE);
    assert_eq!(
        config.ebpf.attachment_requested(),
        EbpfConfig::DEFAULT_ENABLE
    );
    assert_eq!(config.ebpf.interfaces, ["lan0", "eth1.100"]);
    assert!(config.ebpf.require);
    assert_eq!(config.ebpf.max_rules, 4096);
    assert_eq!(
        config.tun.as_ref().and_then(|tun| tun.device.as_deref()),
        Some("xudao0")
    );
    if EbpfConfig::DEFAULT_ENABLE {
        assert_no_warning(&loaded, "inert");
    } else {
        assert_warning(&loaded, "inert");
    }
}

#[test]
fn vless_reality_and_flow_fixture() {
    let loaded = load("deviation-vless-reality-flow");
    let config = &loaded.config;

    let Some(Outbound::Vless(reality)) = config.resolve_outbound("vless-reality") else {
        panic!("expected VLESS REALITY Vision");
    };
    assert!(reality.tls);
    assert_eq!(reality.transport, StreamTransport::Tcp);
    let VlessTlsProfile::RealityVision {
        fingerprint,
        short_id,
        ..
    } = reality.tls_profile
    else {
        panic!("expected a REALITY Vision profile");
    };
    assert_eq!(fingerprint, ClientFingerprint::Safari);
    assert_eq!(short_id, [0xab, 0xcd, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert!(config.resolve_outbound("vless-vision").is_none());
    assert!(config.resolve_outbound("vless-pinned").is_none());
    match config.resolve_outbound("vless-browser") {
        Some(Outbound::Vless(settings)) => {
            assert!(settings.tls);
            assert_eq!(settings.sni.as_deref(), Some("example.invalid"));
            assert_eq!(
                settings.tls_profile,
                VlessTlsProfile::Browser(ClientFingerprint::Chrome)
            );
            assert_eq!(
                settings.transport,
                StreamTransport::WebSocket(xudao_config::WsOptions::new("/tls"))
            );
        }
        other => panic!("expected VLESS with browser TLS, got {other:?}"),
    }

    assert_warning(&loaded, "XTLS flow requires REALITY Vision");
    assert_warning(&loaded, "VLESS option `fingerprint` is unsupported");
    for warning in &loaded.warnings {
        assert!(!warning.contains("00000000-0000"));
        assert!(!warning.contains("fixture-"));
        assert!(!warning.contains("vless-reality"));
        assert!(!warning.contains("abcd001122334455"));
        assert!(!warning.contains("hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"));
    }
}

#[test]
fn vmess_legacy_fixture() {
    let loaded = load("deviation-vmess-legacy");
    let config = &loaded.config;

    assert!(config.resolve_outbound("vmess-legacy").is_none());
    assert!(config.resolve_outbound("vmess-bad-cipher").is_none());
    match config.resolve_outbound("vmess-aead") {
        Some(Outbound::Vmess(settings)) => {
            assert_eq!(settings.alter_id, 0);
            assert_eq!(settings.cipher, "aes-128-gcm");
        }
        other => panic!("expected VMess AEAD, got {other:?}"),
    }

    assert_warning(&loaded, "`vmess` with nonzero alterId");
    assert_warning(&loaded, "`vmess` with cipher `zero`");
}

#[test]
fn multiplexing_fixture() {
    let loaded = load("multiplexing");
    let config = &loaded.config;

    match config.resolve_outbound("vmess-smux") {
        Some(Outbound::Vmess(settings)) => {
            assert_eq!(settings.transport, StreamTransport::Tcp);
            let smux = settings.smux.expect("smux settings");
            assert_eq!(smux.protocol, SmuxProtocol::Smux);
            assert_eq!(smux.max_connections, 4);
            assert_eq!(smux.min_streams, 2);
            assert_eq!(smux.max_streams, 8);
            assert!(smux.padding);
        }
        other => panic!("expected VMess with smux, got {other:?}"),
    }
    assert!(matches!(
        config.resolve_outbound("trojan-smux-disabled"),
        Some(Outbound::Trojan(settings)) if settings.smux.is_none()
    ));
    assert!(matches!(
        config.resolve_outbound("trojan-smux-ws"),
        Some(Outbound::Trojan(settings)) if settings.smux.is_some()
            && matches!(&settings.transport, StreamTransport::WebSocket(ws) if ws.path == "/mux")
    ));
    for (node, network) in [
        ("vless-smux-http", "http"),
        ("vless-smux-h2", "h2"),
        ("trojan-smux-grpc", "grpc"),
    ] {
        assert!(config.resolve_outbound(node).is_none());
        assert_warning(
            &loaded,
            &format!("smux with `{network}` transport requires TCP or WebSocket"),
        );
    }
    assert!(matches!(
        config.resolve_outbound("vmess-h2mux"),
        Some(Outbound::Vmess(settings)) if settings.transport == StreamTransport::Tcp
            && settings.smux.is_some_and(|smux| smux.protocol == SmuxProtocol::H2mux && smux.padding)
    ));
    for (name, websocket) in [
        ("smux-default-protocol", false),
        ("smux-empty-protocol", true),
    ] {
        let Some(Outbound::Vless(settings)) = config.resolve_outbound(name) else {
            panic!("missing VLESS outbound `{name}`");
        };
        assert_eq!(
            settings.transport,
            if websocket {
                StreamTransport::WebSocket(xudao_config::WsOptions::new("/mux"))
            } else {
                StreamTransport::Tcp
            }
        );
        let smux = settings.smux.expect("smux settings");
        assert_eq!(smux.protocol, SmuxProtocol::H2mux);
        assert_eq!(smux.max_connections, 16);
        assert_eq!(smux.min_streams, 1);
        assert_eq!(smux.max_streams, 64);
        assert!(!smux.padding);
    }
    assert!(
        config
            .resolve_outbound("smux-unsupported-protocol")
            .is_none()
    );
    assert_warning(&loaded, "unsupported smux.protocol `unknown`");
    let Some(Outbound::Vless(settings)) = config.resolve_outbound("vless-yamux-ws") else {
        panic!("missing VLESS Yamux outbound");
    };
    assert!(matches!(&settings.transport, StreamTransport::WebSocket(ws) if ws.path == "/mux"));
    let yamux = settings.smux.expect("Yamux settings");
    assert_eq!(yamux.protocol, SmuxProtocol::Yamux);
    assert_eq!(yamux.max_connections, 1);
    assert_eq!(yamux.max_streams, 2);
    assert!(yamux.padding);

    for (name, threshold, limit) in [
        ("vless-smux-default-limits", 1, 64),
        ("vless-smux-stream-limit", 8, 8),
    ] {
        match config.resolve_outbound(name) {
            Some(Outbound::Vless(settings)) => {
                let smux = settings.smux.expect("smux settings");
                assert_eq!(smux.protocol, SmuxProtocol::Smux);
                assert_eq!(smux.max_connections, 16);
                assert_eq!(smux.min_streams, threshold);
                assert_eq!(smux.max_streams, limit);
                assert!(!smux.padding);
            }
            other => panic!("expected VLESS with smux, got {other:?}"),
        }
    }
    assert_warning(
        &loaded,
        "smux.only-tcp=false requests unsupported UDP multiplexing",
    );
}

#[test]
fn hysteria2_port_hopping_fixture() {
    let loaded = load("hysteria2-port-hopping");
    let config = &loaded.config;

    match config.resolve_outbound("hy2-hopping") {
        Some(Outbound::Hysteria2(settings)) => {
            assert_eq!(settings.port, 8443);
            let hopping = settings.hopping.as_ref().expect("hop set");
            assert_eq!(hopping.port_spec(), "1000-2000,3000");
            assert_eq!(hopping.interval_secs(), 20..=20);
            assert_eq!(settings.sni.as_deref(), Some("hy2.example.invalid"));
            assert!(settings.skip_cert_verify);
            assert_eq!(settings.obfs_password.as_deref(), Some("fixture-obfs"));
        }
        other => panic!("expected Hysteria2, got {other:?}"),
    }

    assert_no_warning(&loaded, "port hopping");
    assert_warning(&loaded, "skip-cert-verify");
}

#[test]
fn http_udp_fixture() {
    let loaded = load("deviation-http-udp");
    let config = &loaded.config;

    assert!(matches!(
        config.resolve_outbound("http-udp"),
        Some(Outbound::Http(_))
    ));
    assert_warning(&loaded, "TCP CONNECT only");
}

#[test]
fn quic_sniffing_fixture() {
    let loaded = load("quic-sniffing");
    let config = &loaded.config;

    assert!(config.sniffer.enable);
    assert!(config.sniffer.parse_pure_ip);
    assert!(config.sniffer.override_destination);
    assert_eq!(
        config.sniffer.protocols[&SnifferProtocol::Http],
        vec![xudao_config::PortRange::new(80, 80).expect("port")]
    );
    assert_eq!(
        config.sniffer.protocols[&SnifferProtocol::Tls],
        vec![xudao_config::PortRange::new(443, 443).expect("port")]
    );
    assert_eq!(
        config.sniffer.protocols[&SnifferProtocol::Quic],
        vec![
            xudao_config::PortRange::new(443, 443).expect("port"),
            xudao_config::PortRange::new(8443, 8444).expect("range"),
        ]
    );
    assert_no_warning(&loaded, "QUIC sniffing");
}

#[test]
fn dns_hosts_fixture() {
    let loaded = load("dns-hosts");
    let config = &loaded.config;

    assert!(config.dns.enable);
    assert_eq!(config.dns.mode, DnsMode::RedirHost);
    assert!(config.dns.use_hosts);
    assert!(!config.dns.use_system_hosts);

    assert_eq!(config.dns.hosts.len(), 7);
    assert_eq!(
        config.dns.hosts["router.example.invalid"],
        ["192.0.2.1".parse::<IpAddr>().expect("IP address")]
    );
    assert_eq!(
        config.dns.hosts["nas.example.invalid"],
        [
            "192.0.2.2".parse::<IpAddr>().expect("IP address"),
            "2001:db8::2".parse::<IpAddr>().expect("IP address"),
        ]
    );

    assert!(config.dns.hosts.contains_key("*.example.invalid"));
    assert!(config.dns.hosts.contains_key(".example.invalid"));
    assert!(config.dns.hosts.contains_key("+.branch.invalid"));
    assert_eq!(
        config.dns.host_aliases["office.example.invalid"],
        "node.branch.invalid"
    );
    assert_no_warning(&loaded, "unsupported keys: hosts");
}

#[test]
fn corpus_inventory_is_fully_asserted() {
    let mut names: Vec<String> = std::fs::read_dir(corpus_root())
        .expect("corpus directory")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let name = entry.file_name().into_string().ok()?;
            entry.path().join("config.yaml").is_file().then_some(name)
        })
        .collect();
    names.sort();

    let expected = [
        "deviation-http-udp",
        "deviation-vless-reality-flow",
        "deviation-vmess-legacy",
        "dns",
        "dns-hosts",
        "ebpf",
        "geo",
        "geosite-regex",
        "groups",
        "hysteria2-port-hopping",
        "inbounds",
        "multiplexing",
        "proxies",
        "proxy-providers",
        "quic-sniffing",
        "rule-providers",
        "rules",
        "stream-transports",
        "tuic-v5",
        "tun",
    ];
    assert_eq!(
        names, expected,
        "every corpus fixture needs a matching assertion test"
    );
}

#[test]
fn tuic_v5_fixture() {
    let loaded = load("tuic-v5");
    let members = &loaded.config.groups["relay"].members;
    assert_eq!(members.len(), 3);
    for name in ["inline", "file-peer", "cached-peer"] {
        assert!(members.iter().any(|member| member == name));
        let Some(Outbound::Tuic(node)) = loaded.config.resolve_outbound(name) else {
            panic!("expected a TUIC v5 outbound for {name}");
        };
        assert_eq!(node.server, "127.0.0.1");
        assert_eq!(node.port, 10443);
        assert_eq!(node.sni.as_deref(), Some("peer.example.invalid"));
        assert_eq!(
            uuid::Uuid::from_bytes(node.uuid).to_string(),
            "11111111-1111-4111-8111-111111111111"
        );
    }
    assert_no_warning(&loaded, "tuic");
}

#[test]
fn stream_transports_fixture() {
    use xudao_common::http_transport::Http2Options;

    let loaded = load("stream-transports");
    let config = &loaded.config;
    let members = &config.groups["transports"].members;
    assert_eq!(members.len(), 7);
    for name in members {
        let (transport, tls, sni, insecure, smux) = match config.resolve_outbound(name) {
            Some(Outbound::Vmess(settings)) if name.starts_with("vmess-") => (
                &settings.transport,
                settings.tls,
                settings.sni.as_deref(),
                settings.skip_cert_verify,
                settings.smux,
            ),
            Some(Outbound::Vless(settings)) if name.starts_with("vless-") => (
                &settings.transport,
                settings.tls,
                settings.sni.as_deref(),
                settings.skip_cert_verify,
                settings.smux,
            ),
            Some(Outbound::Trojan(settings)) if name.starts_with("trojan-") => (
                &settings.transport,
                true,
                settings.sni.as_deref(),
                settings.skip_cert_verify,
                settings.smux,
            ),
            other => panic!("unexpected {name} outbound: {other:?}"),
        };
        assert!(smux.is_none());
        assert_eq!(
            tls,
            !matches!(name.as_str(), "vless-http" | "vless-h2" | "vmess-grpc")
        );
        assert_eq!(insecure, name == "vless-grpc");
        assert_eq!(
            sni,
            match name.as_str() {
                "vless-grpc" | "vmess-http" => Some("tls.example.invalid"),
                "trojan-grpc" => Some("trojan.example.invalid"),
                _ => None,
            }
        );
        match transport {
            StreamTransport::HttpCamouflage(options) if name.ends_with("-http") => {
                let paths: Vec<_> = options.paths().iter().map(|path| path.as_str()).collect();
                let hosts: Vec<_> = options.hosts().iter().map(|host| host.as_str()).collect();
                if name == "vmess-http" {
                    assert_eq!(options.method().as_str(), "POST");
                    assert_eq!(paths, ["/upload", "/stream%3Fnode=1"]);
                    assert_eq!(hosts, ["web.example.invalid", "mirror.example.invalid"]);
                    let (_, choices) = options
                        .headers()
                        .find(|(header, _)| *header == "x-node")
                        .expect("X-Node");
                    assert_eq!(choices, ["first", "second"]);
                    let (_, choices) = options
                        .headers()
                        .find(|(header, _)| *header == "connection")
                        .expect("Connection");
                    assert_eq!(choices, ["keep-alive"]);
                } else {
                    assert_eq!(options.method().as_str(), "GET");
                    assert_eq!(paths, ["/vless"]);
                    assert!(hosts.is_empty());
                }
            }
            StreamTransport::Http2(Http2Options::H2(options)) if name.ends_with("-h2") => {
                let hosts: Vec<_> = options.hosts().iter().map(|host| host.as_str()).collect();
                if name == "vmess-h2" {
                    assert_eq!(
                        hosts,
                        ["h2.example.invalid", "alternate.example.invalid:8443"]
                    );
                    assert_eq!(options.path().as_str(), "/h2");
                } else {
                    assert_eq!(hosts, ["www.example.com"]);
                    assert_eq!(options.path().as_str(), "/");
                }
            }
            StreamTransport::Http2(Http2Options::Grpc(options)) if name.ends_with("-grpc") => {
                assert_eq!(
                    options.path().as_str(),
                    match name.as_str() {
                        "vmess-grpc" => "/GunService/Tun",
                        "vless-grpc" => "/fixture.Service/Tun",
                        _ => "/custom/Method",
                    }
                );
                assert_eq!(
                    options.user_agent(),
                    if name == "vless-grpc" {
                        "fixture-grpc"
                    } else {
                        "grpc-go/1.36.0"
                    }
                );
            }
            other => panic!("unexpected {name} transport: {other:?}"),
        }
    }
    assert_no_warning(&loaded, "skipped");
    assert_warning(&loaded, "http-opts.example-unknown");
    assert_warning(&loaded, "h2-opts.example-unknown");
    assert_warning(&loaded, "grpc-opts.ping-interval");
    assert_warning(&loaded, "TLS certificate verification is disabled");
}
