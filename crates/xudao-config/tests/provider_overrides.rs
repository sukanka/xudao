use std::fs;
use std::path::Path;

use xudao_common::vless::VlessUdpMode;
use xudao_config::{Outbound, ProviderSource, load_from_path};

fn write(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write fixture");
    path
}

fn config_yaml(provider: &str, groups: &str) -> String {
    format!(
        "mixed-port: 7890\nproxy-providers:\n{provider}proxy-groups:\n{groups}rules: ['MATCH,g']\n"
    )
}

const NODE_TYPES: &str = r#"proxies:
  - {name: off, type: socks5, server: 127.0.0.1, port: 1080, udp: false}
  - {name: plain, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: on, type: socks5, server: 127.0.0.1, port: 1082, udp: true}
  - {name: vlessoff, type: vless, server: 127.0.0.1, port: 1083, uuid: 11111111-1111-1111-1111-111111111111, udp: false}
  - {name: vlesson, type: vless, server: 127.0.0.1, port: 1084, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: web, type: http, server: 127.0.0.1, port: 1085}
"#;

fn vless_udp(config: &xudao_config::Config, name: &str) -> VlessUdpMode {
    match &config.outbounds[name] {
        Outbound::Vless(node) => node.udp,
        other => panic!("{name} is not a VLESS outbound: {other:?}"),
    }
}

fn http_udp_warnings(loaded: &xudao_config::LoadedConfig) -> usize {
    loaded
        .warnings
        .iter()
        .filter(|warning| warning.contains("HTTP proxy node(s) set udp: true"))
        .count()
}

#[test]
fn override_udp_replaces_each_declared_udp_value() {
    let dir = tempfile::tempdir().expect("directory");
    write(dir.path(), "nodes.yaml", NODE_TYPES);

    let load = |override_yaml: &str| {
        let path = write(
            dir.path(),
            "config.yaml",
            &config_yaml(
                &format!("  p: {{type: file, path: nodes.yaml, override: {{{override_yaml}}}}}\n"),
                "  - {name: g, type: select, use: [p]}\n",
            ),
        );
        load_from_path(&path).expect("provider with override")
    };

    let forced_on = load("udp: true");
    assert_eq!(
        forced_on.config.groups["g"].members,
        ["off", "plain", "on", "vlessoff", "vlesson", "web"]
    );
    assert_eq!(vless_udp(&forced_on.config, "vlessoff"), VlessUdpMode::Xudp);
    assert_eq!(vless_udp(&forced_on.config, "vlesson"), VlessUdpMode::Xudp);
    // HTTP has no UDP transport; the override declares a wish, not a capability.
    assert!(matches!(
        forced_on.config.outbounds["web"],
        Outbound::Http(_)
    ));
    assert_eq!(http_udp_warnings(&forced_on), 1);
    assert!(
        !forced_on
            .warnings
            .iter()
            .any(|warning| warning.contains("has unsupported keys"))
    );

    let unknown = load("udp: true, unsupported-flag: 1");
    assert!(unknown.warnings.iter().any(|warning| {
        warning.contains("proxy provider `p` override has unsupported keys: unsupported-flag")
    }));

    let forced_off = load("udp: false");
    assert_eq!(
        vless_udp(&forced_off.config, "vlesson"),
        VlessUdpMode::Disabled
    );
    assert_eq!(http_udp_warnings(&forced_off), 0);
    assert!(forced_on.config.isolated_udp_disabled.is_empty());
    assert_eq!(
        forced_off.config.isolated_udp_disabled,
        ["off", "plain", "on", "vlessoff", "vlesson", "web"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    let inherited = load("additional-prefix: 'x-'");
    assert_eq!(
        inherited.config.groups["g"].members,
        [
            "x-off",
            "x-plain",
            "x-on",
            "x-vlessoff",
            "x-vlesson",
            "x-web"
        ]
    );
    assert_eq!(
        vless_udp(&inherited.config, "x-vlesson"),
        VlessUdpMode::Xudp
    );
    assert_eq!(
        vless_udp(&inherited.config, "x-vlessoff"),
        VlessUdpMode::Disabled
    );
    assert_eq!(
        inherited.config.isolated_udp_disabled,
        ["x-off", "x-vlessoff"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn offline_snapshot_records_provider_udp_overrides() {
    let dir = tempfile::tempdir().expect("directory");
    write(dir.path(), "nodes.yaml", NODE_TYPES);

    let offline = |override_yaml: &str| {
        let path = write(
            dir.path(),
            "config.yaml",
            &config_yaml(
                &format!("  p: {{type: file, path: nodes.yaml, override: {{{override_yaml}}}}}\n"),
                "  - {name: g, type: select, use: [p]}\n",
            ),
        );
        xudao_config::prepare_offline_config(&path, dir.path(), &|| {
            Ok(std::collections::BTreeMap::new())
        })
        .expect("offline snapshot")
        .loaded
        .config
    };

    let forced_on = offline("udp: true");
    assert!(forced_on.isolated_udp_disabled.is_empty());
    let forced_off = offline("udp: false");
    assert_eq!(
        forced_off.isolated_udp_disabled,
        ["off", "plain", "on", "vlessoff", "vlesson", "web"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
    let inherited = offline("additional-prefix: 'x-'");
    assert_eq!(
        inherited.isolated_udp_disabled,
        ["x-off", "x-vlessoff"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
}

#[test]
fn exclude_type_matches_declared_tokens_before_validation_and_conflicts() {
    let dir = tempfile::tempdir().expect("directory");
    write(
        dir.path(),
        "nodes.yaml",
        r#"proxies:
  - {name: broken, type: ss, port: 1080}
  - {name: taken, type: ss, server: 127.0.0.1, port: 1081, cipher: aes-128-gcm, password: x}
  - {name: mutual, type: ss, server: 127.0.0.1, port: 1082, cipher: aes-128-gcm, password: x}
  - {name: keep, type: socks5, server: 127.0.0.1, port: 1083}
  - {name: web, type: http, server: 127.0.0.1, port: 1084}
"#,
    );
    write(
        dir.path(),
        "peer.yaml",
        "proxies: [{name: mutual, type: socks5, server: 127.0.0.1, port: 1085}]\n",
    );
    let path = write(
        dir.path(),
        "config.yaml",
        r#"mixed-port: 7890
proxies: [{name: taken, type: socks5, server: 127.0.0.1, port: 1099}]
proxy-providers:
  p: {type: file, path: nodes.yaml, exclude-type: 'SS|Http', override: {udp: true, additional-prefix: 'p-'}}
  q: {type: file, path: peer.yaml}
proxy-groups:
  - {name: g, type: select, use: [p, q], proxies: [taken]}
rules: ['MATCH,g']
"#,
    );
    let loaded = load_from_path(&path).expect("excluded invalid node and name conflict stay inert");
    assert_eq!(loaded.config.proxy_providers["p"].nodes, ["p-keep"]);
    assert_eq!(loaded.config.proxy_providers["q"].nodes, ["mutual"]);
    assert_eq!(
        loaded.config.groups["g"].members,
        ["taken", "p-keep", "mutual"]
    );
    assert!(!loaded.config.outbounds.contains_key("p-taken"));
    assert!(!loaded.config.outbounds.contains_key("p-mutual"));
    assert!(!loaded.config.outbounds.contains_key("p-broken"));
    // The filtered HTTP node must not produce a capability warning either.
    assert_eq!(http_udp_warnings(&loaded), 0);
}

#[test]
fn exclude_type_keeps_group_token_rules_for_declared_types() {
    let dir = tempfile::tempdir().expect("directory");
    write(
        dir.path(),
        "nodes.yaml",
        r#"proxies:
  - {name: a, type: ss, server: 127.0.0.1, port: 1080, cipher: aes-128-gcm, password: x}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: c, type: http, server: 127.0.0.1, port: 1082}
"#,
    );
    let members = |exclude: &str| {
        let path = write(
            dir.path(),
            "config.yaml",
            &config_yaml(
                &format!("  p: {{type: file, path: nodes.yaml, exclude-type: '{exclude}'}}\n"),
                "  - {name: g, type: select, use: [p]}\n",
            ),
        );
        load_from_path(&path)
            .expect("valid provider nodes")
            .config
            .groups["g"]
            .members
            .clone()
    };
    // The declared token is matched ignoring ASCII case, without trimming.
    assert_eq!(members("SoCkS5"), ["a", "c"]);
    // Whitespace is significant, and the value is not a regular expression.
    assert_eq!(members("socks5 | http"), ["a", "b", "c"]);
    assert_eq!(members("sock.*"), ["a", "b", "c"]);
    // Provider exclusion matches the declared `type`, unlike group exclusion,
    // which matches the resolved outbound type name.
    assert_eq!(members("Shadowsocks"), ["a", "b", "c"]);
    assert_eq!(members("ss"), ["b", "c"]);
}

#[test]
fn provider_update_reapplies_override_udp_and_exclude_type() {
    let dir = tempfile::tempdir().expect("directory");
    write(
        dir.path(),
        "p.yaml",
        r#"proxies:
  - {name: old, type: ss, server: 127.0.0.1, port: 1080, cipher: aes-128-gcm, password: x}
  - {name: keep, type: socks5, server: 127.0.0.1, port: 1081}
"#,
    );
    write(
        dir.path(),
        "q.yaml",
        "proxies: [{name: peer, type: socks5, server: 127.0.0.1, port: 1082}]\n",
    );
    let path = write(
        dir.path(),
        "config.yaml",
        &config_yaml(
            "  p: {type: file, path: p.yaml, exclude-type: 'ss', override: {udp: false, additional-prefix: 'p-'}}\n  q: {type: file, path: q.yaml}\n",
            "  - {name: g, type: select, use: [p, q]}\n",
        ),
    );
    let loaded = load_from_path(&path).expect("initial providers");
    assert_eq!(loaded.config.groups["g"].members, ["p-keep", "peer"]);
    assert!(!loaded.config.outbounds.contains_key("p-old"));
    assert_eq!(
        loaded.config.isolated_udp_disabled,
        ["p-keep"].into_iter().map(str::to_owned).collect()
    );

    write(
        dir.path(),
        "p.yaml",
        r#"proxies:
  - {name: new, type: ss, server: 127.0.0.1, port: 1083, cipher: aes-128-gcm, password: x}
  - {name: keep2, type: socks5, server: 127.0.0.1, port: 1084}
  - {name: vlessb, type: vless, server: 127.0.0.1, port: 1085, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
"#,
    );
    let prepared = loaded
        .config
        .prepare_provider_update(&loaded.config.rules, ProviderSource::Proxy, "p", None)
        .expect("provider-only update");
    assert!(
        !prepared
            .warnings
            .iter()
            .any(|warning| warning.contains("HTTP proxy node(s) set udp: true"))
    );
    let updated = prepared.config.expect("changed provider body");
    assert_eq!(updated.groups["g"].members, ["p-keep2", "p-vlessb", "peer"]);
    assert!(!updated.outbounds.contains_key("p-old"));
    assert!(!updated.outbounds.contains_key("p-keep"));
    assert!(!updated.outbounds.contains_key("p-new"));
    assert_eq!(vless_udp(&updated, "p-vlessb"), VlessUdpMode::Disabled);
    assert_eq!(updated.outbounds["peer"], loaded.config.outbounds["peer"]);
    assert_eq!(
        updated.isolated_udp_disabled,
        ["p-keep2", "p-vlessb"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        "old provider flags must be replaced without touching unrelated names"
    );

    // An invalid refreshed body must leave the prior flags untouched.
    write(dir.path(), "p.yaml", "proxies: [");
    let invalid = loaded
        .config
        .prepare_provider_update(&loaded.config.rules, ProviderSource::Proxy, "p", None)
        .is_err();
    assert!(invalid, "invalid provider body must be rejected");
    assert_eq!(
        loaded.config.isolated_udp_disabled,
        ["p-keep"].into_iter().map(str::to_owned).collect()
    );
}

#[test]
fn explicit_udp_off_preserves_case_and_overlay_true_clears_previous_false() {
    let dir = tempfile::tempdir().expect("directory");
    write(
        dir.path(),
        "case.yaml",
        "mixed-port: 7890\nproxies:\n  - {name: MiXeD, type: socks5, server: 127.0.0.1, port: 1081, udp: false}\n  - {name: Other, type: socks5, server: 127.0.0.1, port: 1082, udp: true}\nrules: ['MATCH,MiXeD']\n",
    );
    let loaded = load_from_path(&dir.path().join("case.yaml")).expect("case profile");
    assert_eq!(
        loaded.config.isolated_udp_disabled,
        ["MiXeD"].into_iter().map(str::to_owned).collect()
    );

    write(
        dir.path(),
        "overlay.yaml",
        "mixed-port: 7890\nproxies: [{name: edge, type: socks5, server: 127.0.0.1, port: 1081, udp: false}]\nrules: ['MATCH,edge']\n",
    );
    write(
        dir.path(),
        "overlay.toml",
        "version = 1\ninclude = 'overlay.yaml'\n[outbounds.edge]\ntype = 'socks5'\nserver = '127.0.0.1'\nport = 1081\n",
    );
    let replaced = load_from_path(&dir.path().join("overlay.toml")).expect("omitted native udp");
    assert!(
        replaced.config.isolated_udp_disabled.is_empty(),
        "omitted overlay udp must clear the earlier explicit false"
    );

    write(
        dir.path(),
        "overlay.toml",
        "version = 1\ninclude = 'overlay.yaml'\n[outbounds.edge]\ntype = 'socks5'\nserver = '127.0.0.1'\nport = 1081\nudp = false\n",
    );
    let kept = load_from_path(&dir.path().join("overlay.toml")).expect("native udp false");
    assert_eq!(
        kept.config.isolated_udp_disabled,
        ["edge"].into_iter().map(str::to_owned).collect()
    );
}
