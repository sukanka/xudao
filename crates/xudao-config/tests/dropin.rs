use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use xudao_config::{FakeIpFilterMode, LoadedConfig, Outbound, load_from_path};
use xudao_rules::Rule;

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    fs::write(dir.join(name), text).expect("write fixture");
    dir.join(name)
}

fn load(dir: &Path, include: &str, body: &str) -> LoadedConfig {
    let text = format!("version = 1\ninclude = {include:?}\n{body}");
    load_from_path(&write(dir, "config.toml", &text)).expect("compose include")
}

#[test]
fn include_accepts_relative_and_absolute_yaml_and_yml() {
    let dir = tempfile::tempdir().expect("temp dir");
    for (name, port, absolute) in [
        ("relative.yaml", 7890, false),
        ("relative.yml", 7891, false),
        ("absolute.yaml", 7892, true),
        ("absolute.yml", 7893, true),
    ] {
        let profile = write(
            dir.path(),
            name,
            &format!("mixed-port: {port}\nrules: ['MATCH,DIRECT']\n"),
        );
        let include = if absolute {
            profile.to_str().expect("utf-8 path")
        } else {
            name
        };
        let config = load(dir.path(), include, "").config;
        assert_eq!(config.inbounds[0].listen.port(), port);
    }
}

#[test]
fn native_groups_keep_max_failed_times_when_composed_with_yaml() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        r"
mixed-port: 7890
proxy-groups:
  - {name: Auto, type: url-test, proxies: [DIRECT], url: 'https://example.com/generate_204', interval: 300}
rules: ['MATCH,Auto']
",
    );
    for key in ["max-failed-times", "max_failed_times"] {
        let body = format!(
            r"
[proxy-groups.Auto]
type = 'url-test'
proxies = ['DIRECT']
url = 'https://example.com/generate_204'
interval = 300
{key} = 2"
        );
        let loaded = load(dir.path(), "profile.yaml", &body);
        assert_eq!(loaded.config.groups["Auto"].max_failed_times, Some(2));
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    }
}

#[test]
fn max_tcp_connections_only_overrides_an_included_limit_when_explicit() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\nmax-tcp-connections: 42\nrules: ['MATCH,DIRECT']\n",
    );
    for (setting, expected) in [
        ("mode = 'rule'", 42),
        ("max_tcp_connections = 1", 1),
        ("max-tcp-connections = 8192", 8192),
    ] {
        let loaded = load(dir.path(), "profile.yaml", &format!("[general]\n{setting}"));
        assert_eq!(loaded.config.max_tcp_connections, Some(expected));
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    }
    let path = write(
        dir.path(),
        "config.toml",
        "version = 1\ninclude = 'profile.yaml'\n[general]\nmax_tcp_connections = 0\n",
    );
    let error = load_from_path(&path).expect_err("explicit zero must not inherit 42");
    assert!(error.to_string().contains("[max-tcp-connections]"));
}

#[test]
fn max_tcp_connections_checks_the_effective_range_but_rejects_null_during_decode() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = write(
        dir.path(),
        "config.toml",
        "version = 1\ninclude = 'profile.yaml'\n[general]\nmax_tcp_connections = 64\n",
    );
    let with_yaml_limit = |value: &str| {
        write(
            dir.path(),
            "profile.yaml",
            &format!("mixed-port: 7890\nmax-tcp-connections: {value}\nrules: ['MATCH,DIRECT']\n"),
        );
        load_from_path(&path)
    };
    let loaded = with_yaml_limit("0").expect("TOML sets the effective limit");
    assert_eq!(loaded.config.max_tcp_connections, Some(64));
    let error = with_yaml_limit("null").expect_err("included YAML must be well typed");
    assert!(error.to_string().contains("[config-parse]"));
}

#[test]
fn interface_name_can_inherit_replace_or_clear_a_pin_with_detection_off() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ninterface-name: wan0\ntun: {enable: true, auto-detect-interface: false}\nrules: ['MATCH,DIRECT']\n",
    );
    for (setting, expected) in [
        ("mode = 'rule'", Some("wan0")),
        ("interface-name = 'wan1'", Some("wan1")),
        ("interface_name = ''", None),
    ] {
        let loaded = load(dir.path(), "profile.yaml", &format!("[general]\n{setting}"));
        assert_eq!(loaded.config.interface_name.as_deref(), expected);
        assert_eq!(
            loaded.config.tun.unwrap().auto_detect_interface,
            Some(false)
        );
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    }
}

#[test]
fn interface_name_validates_only_the_effective_pin() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ninterface-name: bad/name\nrules: ['MATCH,DIRECT']\n",
    );
    let loaded = load(dir.path(), "profile.yaml", "[general]\ninterface-name = ''");
    assert!(loaded.config.interface_name.is_none());
    assert!(loaded.warnings.is_empty());

    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ninterface-name: wan0\nrules: ['MATCH,DIRECT']\n",
    );
    let path = write(
        dir.path(),
        "config.toml",
        "version = 1\ninclude = 'profile.yaml'\n[general]\ninterface_name = 'wan/0'\n",
    );
    let error = load_from_path(&path).expect_err("invalid TOML pin");
    assert!(error.to_string().contains("[interface-name]"));
}

#[test]
fn native_named_entries_replace_or_add_and_rules_keep_order() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        r#"mixed-port: 7890
proxies:
  - {name: yaml-node, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Proxy, type: select, proxies: [yaml-node, DIRECT]}
  - {name: inherited, type: select, proxies: [DIRECT]}
rules: ['DOMAIN,old.test,DIRECT', 'MATCH,PROXY']
"#,
    );
    let config = load(
        dir.path(),
        "profile.yaml",
        r#"rules = [
  { type = 'domain', value = 'native.test', target = 'DIRECT' },
  { type = 'match', target = 'PROXY' },
]

[inbounds]
mixed = { listen = '127.0.0.1:7000' }
extra = { listen = '127.0.0.1:7001' }
[outbounds]
yaml-node = { type = 'direct' }
extra-node = { type = 'direct' }
[proxy-groups]
PROXY = { type = 'select', proxies = ['extra-node', 'yaml-node'] }
EXTRA = { type = 'select', proxies = ['extra-node', 'DIRECT'] }
"#,
    )
    .config;

    let port = |name: &str| {
        config
            .inbounds
            .iter()
            .find(|inbound| inbound.name == name)
            .expect("inbound")
            .listen
            .port()
    };
    assert_eq!((port("mixed"), port("extra")), (7000, 7001));
    assert!(matches!(config.outbounds["yaml-node"], Outbound::Direct));
    assert!(matches!(config.outbounds["extra-node"], Outbound::Direct));
    assert_eq!(config.group_order, ["PROXY", "inherited", "EXTRA"]);
    assert_eq!(config.groups["PROXY"].members, ["extra-node", "yaml-node"]);
    assert_eq!(config.groups["EXTRA"].members, ["extra-node", "DIRECT"]);
    assert!(matches!(
        &config.rules[0],
        Rule::Domain { value, target } if value == "native.test" && target == "DIRECT"
    ));
    assert!(matches!(&config.rules[1], Rule::Match { target } if target == "PROXY"));
}

#[cfg(target_os = "linux")]
#[test]
fn native_policy_uses_effective_paths_without_changing_included_yaml_routing() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = write(
        dir.path(),
        "profile.yaml",
        r"
mixed-port: 7890
proxies:
  - {name: Japan, type: socks5, server: 192.0.2.1, port: 1080}
proxy-groups:
  - {name: Auto, type: select, proxies: [DIRECT, Japan]}
rules: ['MATCH,DIRECT']
",
    );
    let policy = "[policy.work]\nallowed_paths = ['JAPAN', 'auto']\ncosts = { japan = 3 }";
    let mut loaded = load(dir.path(), "profile.yaml", policy);
    assert_eq!(loaded.config.policies["work"].costs["japan"], 3);
    loaded.config.policies.clear();
    let plain = load_from_path(&yaml).unwrap();
    assert_eq!(loaded.config, plain.config);
    assert_eq!(loaded.warnings, plain.warnings);

    let path = write(
        dir.path(),
        "config.toml",
        &format!(
            "version = 1\ninclude = 'profile.yaml'\noutbounds.Japan.type = 'direct'\n{policy}"
        ),
    );
    let error = load_from_path(&path).unwrap_err();
    assert!(error.to_string().contains("[policy-path]"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn routing_validates_included_groups_on_load_reload_and_offline_check() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = "mixed-port: 7890\nrules: ['MATCH,DIRECT']\n";
    let profile = write(
        dir.path(),
        "mihomo.yaml",
        &format!("{yaml}proxy-groups: [{{name: Pool, type: select, proxies: [DIRECT]}}]"),
    );
    let path = write(
        dir.path(),
        "config.toml",
        "version = 1\ninclude = 'mihomo.yaml'\n\
        [routing]\nstrict = true\nunknown_domain = 'POOL'",
    );
    let check = || {
        xudao_config::prepare_offline_config(&path, dir.path(), &|| Ok(Default::default()))
            .map(|prepared| prepared.loaded)
    };
    let loaded = load_from_path(&path).expect("included group");
    assert!(loaded.warnings.is_empty());
    let routing = &loaded.config.routing;
    assert!(routing.strict);
    assert_eq!(routing.unknown_domain.as_deref(), Some("POOL"));
    assert_eq!(check().unwrap().config.routing, *routing);

    let mut config = loaded.config;
    config.groups.remove("Pool");
    let error = config.validate_routing().expect_err("removed group");
    assert!(error.to_string().contains("[routing-target]"), "{error}");

    fs::write(profile, yaml).unwrap();
    for result in [load_from_path(&path), check()] {
        assert_eq!(
            result.expect_err("removed group").to_string(),
            error.to_string()
        );
    }
}

#[test]
fn dns_protection_checks_the_composed_flags_and_preserves_explicit_false() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\ndns: {strict: true, respect-rules: true, listen: '127.0.0.1:1053'}\n",
    );
    for (setting, strict, respect) in [
        ("enable = true", true, true),
        ("strict = false", false, true),
        ("respect_rules = false", true, false),
        (
            "strict = false\nrespect-rules = false\nenable = false",
            false,
            false,
        ),
    ] {
        let loaded = load(dir.path(), "profile.yaml", &format!("[dns]\n{setting}"));
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        let dns = loaded.config.dns;
        assert_eq!((dns.strict, dns.respect_rules), (strict, respect));
    }
    let path = write(
        dir.path(),
        "config.toml",
        "version = 1\ninclude = 'profile.yaml'\n[dns]\nenable = false\n",
    );
    let error = load_from_path(&path).expect_err("inherited strict requires enabled DNS");
    assert!(error.to_string().contains("[dns-strict-disabled]"));

    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ndns: {enable: false}\n",
    );
    let dns = load(
        dir.path(),
        "profile.yaml",
        "[dns]\nenable = true\nstrict = true\nrespect_rules = true",
    )
    .config
    .dns;
    assert!(dns.enable && dns.strict && dns.respect_rules);
}

#[test]
fn invalid_dns_flags_cannot_be_masked_by_an_overlay() {
    let dir = tempfile::tempdir().expect("temp dir");
    for (yaml, native) in [
        ("strict: null", "strict = false"),
        ("respect-rules: 'true'", "respect_rules = true"),
        ("strict: true", "strict = 0"),
        ("respect-rules: true", "respect-rules = 'false'"),
    ] {
        write(
            dir.path(),
            "profile.yaml",
            &format!("mixed-port: 7890\ndns: {{{yaml}}}\n"),
        );
        let path = write(
            dir.path(),
            "config.toml",
            &format!("version = 1\ninclude = 'profile.yaml'\n[dns]\n{native}\n"),
        );
        load_from_path(&path).expect_err("DNS flags must be booleans in both inputs");
    }
}

#[test]
fn dns_infrastructure_and_filters_inherit_replace_and_clear_independently() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        r#"mixed-port: 7890
rules: ['MATCH,DIRECT']
dns:
  listen: 127.0.0.1:1053
  default-nameserver: ['192.0.2.1']
  proxy-server-nameserver: ['192.0.2.2']
  direct-nameserver: ['192.0.2.3']
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['+.old.test']
"#,
    );
    let inherited = load(dir.path(), "profile.yaml", "[dns]\nstrict = true")
        .config
        .dns;
    assert_eq!(inherited.default_nameservers[0].value, "192.0.2.1");
    assert_eq!(inherited.proxy_server_nameservers[0].value, "192.0.2.2");
    assert_eq!(inherited.direct_nameservers[0].value, "192.0.2.3");
    assert_eq!(inherited.fake_ip_filter_mode, FakeIpFilterMode::Whitelist);
    assert_eq!(inherited.fake_ip_filter, ["+.old.test"]);

    let loaded = load(
        dir.path(),
        "profile.yaml",
        r#"[dns]
strict = true
default_nameservers = []
proxy-server-nameserver = ['192.0.2.4']
direct_nameservers = []
fake-ip-filter-mode = 'blacklist'
fake_ip_filter = []
"#,
    );
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    let dns = loaded.config.dns;
    assert!(dns.strict && dns.default_nameservers.is_empty() && dns.direct_nameservers.is_empty());
    assert_eq!(dns.proxy_server_nameservers.len(), 1);
    assert_eq!(dns.proxy_server_nameservers[0].value, "192.0.2.4");
    assert_eq!(dns.fake_ip_filter_mode, FakeIpFilterMode::Blacklist);
    assert!(dns.fake_ip_filter.is_empty());
}

#[test]
fn top_level_hosts_and_partial_nested_values_overlay_explicit_defaults() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        r#"mixed-port: 7890
dns:
  enable: true
  fallback: ['8.8.8.8']
hosts:
  alias.test: old-alias.test
  keep.test: [192.0.2.20]
tun:
  enable: true
  device: yaml-tun
  auto-route: true
  mtu: 1500
"#,
    );
    let config = load(
        dir.path(),
        "profile.yaml",
        r#"[dns]
enable = false
fallback = []
[dns.hosts]
'alias.test' = 'new-alias.test'
[tun]
enable = false
device = 'toml-tun'
mtu = 1400
"#,
    )
    .config;

    let dns = &config.dns;
    assert!(!dns.enable && dns.fallback.is_empty());
    let ip = |value: &str| vec![value.parse::<IpAddr>().expect("ip")];
    assert_eq!(dns.host_aliases["alias.test"], "new-alias.test");
    assert_eq!(dns.hosts["keep.test"], ip("192.0.2.20"));
    let tun = config.tun.as_ref().expect("tun");
    assert!(!tun.enable);
    assert_eq!(tun.device.as_deref(), Some("toml-tun"));
    assert_eq!((tun.auto_route, tun.mtu), (Some(true), Some(1400)));
}

#[test]
fn empty_rules_and_yaml_only_values_survive_with_warnings() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        r#"mixed-port: 7890
ipv6: true
unified-delay: true
external-controller: '0.0.0.0:9090'
mystery-option: true
rules: ['MATCH,DIRECT']
"#,
    );
    let loaded = load(dir.path(), "profile.yaml", "rules = []\n");
    assert!(loaded.config.rules.is_empty());
    assert!(loaded.config.ipv6 && loaded.config.unified_delay == Some(true));
    let warned = |needle: &str| loaded.warnings.iter().any(|w| w.contains(needle));
    assert!(warned("mystery-option"));
    assert!(warned("[api-secret-blank]"));
}

#[test]
fn geo_update_follow_mode_defaults_direct_and_native_false_clears_yaml_true() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ngeo-update-follow-mode: true\nrules: ['MATCH,DIRECT']\n",
    );
    let config = load(dir.path(), "profile.yaml", "").config;
    assert!(config.geo_update_follow_mode);

    for body in [
        "[general]\ngeo_update_follow_mode = false\n",
        "[general]\ngeo-update-follow-mode = false\n",
    ] {
        let config = load(dir.path(), "profile.yaml", body).config;
        assert!(!config.geo_update_follow_mode, "{body}");
    }
}

#[test]
fn geo_update_follow_mode_is_opt_in_and_accepts_the_kebab_alias() {
    let dir = tempfile::tempdir().expect("temp dir");
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\n",
    );
    let config = load(dir.path(), "profile.yaml", "").config;
    assert!(!config.geo_update_follow_mode);

    for body in [
        "[general]\ngeo_update_follow_mode = true\n",
        "[general]\ngeo-update-follow-mode = true\n",
    ] {
        let config = load(dir.path(), "profile.yaml", body).config;
        assert!(config.geo_update_follow_mode, "{body}");
    }
    write(
        dir.path(),
        "profile.yaml",
        "mixed-port: 7890\ngeo-update-follow-mode: false\nrules: ['MATCH,DIRECT']\n",
    );
    assert!(
        !load(dir.path(), "profile.yaml", "")
            .config
            .geo_update_follow_mode
    );
}
