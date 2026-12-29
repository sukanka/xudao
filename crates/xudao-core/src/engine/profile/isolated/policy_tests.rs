use std::fs;
use std::path::Path;

use xudao_config::{PathObjective, PathPolicy};
use xudao_rules::Network;

use super::policy::freeze;
use super::*;
use crate::engine::profile::SELECTED;
use crate::prepare_config_offline;

const YAML: &str = r#"
mixed-port: 7890
mode: direct
max-tcp-connections: 2
profile: {store-selected: true}
proxies:
  - {name: Tokyo, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Osaka, type: socks5, server: '::1', port: 1081}
  - {name: Seoul, type: socks5, server: 127.0.0.1, port: 1082}
  - {name: Costly, type: socks5, server: 127.0.0.1, port: 1083}
  - {name: Unpriced, type: socks5, server: 127.0.0.1, port: 1084}
  - {name: Unlocated, type: socks5, server: 127.0.0.1, port: 1085}
  - {name: Bypass, type: direct}
  - {name: Block, type: reject}
  - {name: Web, type: http, server: 127.0.0.1, port: 8080}
  - {name: Disabled, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-0000-0000-000000000000, udp: false}
  - {name: Named, type: socks5, server: private.invalid, port: 1086, username: sensitive}
proxy-groups:
  - {name: Pick, type: select, proxies: [DIRECT, REJECT, Bypass, Block, Web, Disabled, Named, Nested]}
  - {name: Nested, type: select, proxies: [Block, tOKyo], default-selected: Tokyo}
  - {name: Dropped, type: select, proxies: [Tokyo, Osaka], default-selected: removed}
  - {name: Backup, type: fallback, proxies: [oSaKa, Seoul]}
  - {name: Rotate, type: load-balance, proxies: [Backup, Tokyo, Costly]}
  - {name: Auto, type: url-test, proxies: [pICK, Rotate, Unpriced, Unlocated]}
hosts: {private.invalid: 127.0.0.1}
dns: {nameserver: [192.0.2.53]}
rules: ['MATCH,DIRECT']
"#;

async fn offline(base: &Path, policy: &str) -> PreparedConfig {
    fs::write(base.join("profile.yaml"), YAML).unwrap();
    let path = base.join("config.toml");
    fs::write(
        &path,
        format!("version = 1\ninclude = 'profile.yaml'\n[policy.Work]\n{policy}"),
    )
    .unwrap();
    prepare_config_offline(path, base.into()).await.unwrap()
}

async fn offline_profile(base: &Path, policy: &str, profile: &str) -> PreparedConfig {
    fs::write(base.join("profile.yaml"), profile).unwrap();
    let path = base.join("config.toml");
    fs::write(
        &path,
        format!("version = 1\ninclude = 'profile.yaml'\n[policy.Work]\n{policy}"),
    )
    .unwrap();
    prepare_config_offline(path, base.into()).await.unwrap()
}

fn work(prepared: &mut PreparedConfig) -> &mut PathPolicy {
    prepared.loaded.config.policies.get_mut("Work").unwrap()
}

fn rejects<T>(result: Result<T, CoreError>, code: &str) {
    let error = result.err().expect("must fail closed").to_string();
    assert!(error.contains(code), "expected {code}, got {error}");
    assert!(!error.contains("sensitive") && !error.contains("private.invalid"));
}

#[tokio::test]
async fn freezes_only_eligible_leaves_in_first_seen_order_from_the_offline_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    store
        .write(SELECTED, &[("PICK", "nested"), ("Auto", "Rotate")])
        .unwrap();
    let prepared = offline(
        dir.path(),
        r#"
allowed_paths = ["aUto", "OSAKA"]
objective = "lowest-cost"
required_region = "jp"
max_cost = 5
regions = { tOKyo = "JP", OSAKA = "Jp", Seoul = "KR", Costly = "JP", Unpriced = "JP" }
costs = { TOKYO = 5, osaka = 0, Seoul = 0, Costly = 6, Unlocated = 1 }
"#,
    )
    .await;
    store.write(SELECTED, &[("Pick", "Bypass")]).unwrap();
    let frozen = freeze(&prepared, "WORK").unwrap();
    assert_eq!(frozen.objective, PathObjective::LowestCost);
    assert_eq!(
        frozen.candidates,
        [("Tokyo".into(), 5), ("Osaka".into(), 0)]
    );
    assert_eq!(
        frozen.config.rules,
        [Rule::Match {
            target: "Tokyo".into()
        }]
    );
    assert_eq!(frozen.config.mode, Mode::Rule);
    assert!(frozen.config.dns.strict && !frozen.config.dns.use_hosts);
    assert!(frozen.config.policies.is_empty());
    let handler = frozen.build().unwrap();
    assert!(handler.state.groups.is_empty());
    assert_eq!(
        handler.state.outbounds.keys().collect::<Vec<_>>(),
        ["Osaka", "Tokyo"]
    );
    assert_eq!(handler.admission.snapshot().limit, 2);
    let dns = Target::parse_authority("192.0.2.53:53").unwrap();
    for network in [Network::Tcp, Network::Udp] {
        let route = handler
            .state
            .resolve_policy(Mode::Rule, &dns, network, Some(("Tokyo", "Match".into())))
            .unwrap();
        assert_eq!(route.outbound_name, "Osaka");
    }
}

#[tokio::test]
async fn policy_handler_uses_the_isolated_dns_and_admission_rules() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let prepared = offline(dir.path(), "allowed_paths = ['Backup']").await;
    let (handler, dns) = store
        .build_isolated_policy(&prepared, "work", None)
        .unwrap();
    assert_eq!(dns, IpAddr::from([192, 0, 2, 53]));
    assert_eq!(handler.tcp_admission().unwrap().snapshot().limit, 2);
    assert!(handler.queued_udp().is_some());
    rejects(
        store.build_isolated_policy(&prepared, "work", Some(Ipv4Addr::LOCALHOST.into())),
        "[exec-dns-invalid]",
    );
    assert!(!dir.path().join("profile").exists());
}

#[tokio::test]
async fn only_required_labels_gate_eligibility_and_missing_cost_is_never_free() {
    let dir = tempfile::tempdir().unwrap();
    let prepared = offline(
        dir.path(),
        r#"
allowed_paths = ["backup", "Rotate", "unpriced"]
objective = "availability"
[policy.Cheap]
allowed_paths = ["Backup"]
objective = "lowest-cost"
costs = { seoul = 3 }
[policy.Budget]
allowed_paths = ["Backup"]
max_cost = 0
costs = { osaka = 0 }
[policy.Empty]
allowed_paths = ["Backup"]
required_region = "JP"
"#,
    )
    .await;
    assert_eq!(
        freeze(&prepared, "work").unwrap().candidates,
        [
            ("Osaka".into(), 0),
            ("Seoul".into(), 0),
            ("Tokyo".into(), 0),
            ("Costly".into(), 0),
            ("Unpriced".into(), 0),
        ]
    );
    assert_eq!(
        freeze(&prepared, "cheap").unwrap().candidates,
        [("Seoul".into(), 3)]
    );
    assert_eq!(
        freeze(&prepared, "budget").unwrap().candidates,
        [("Osaka".into(), 0)]
    );
    rejects(freeze(&prepared, "empty"), "[exec-policy-empty]");
    rejects(freeze(&prepared, "absent"), "[exec-policy-missing]");
}

#[tokio::test]
async fn filtering_cannot_mask_forbidden_or_unsupported_paths() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    for (choice, code) in [
        ("DIRECT", "forbidden"),
        ("reject", "forbidden"),
        ("Bypass", "forbidden"),
        ("Block", "forbidden"),
        ("Web", "udp"),
        ("Disabled", "udp"),
        ("Named", "endpoint"),
        ("Tokyo", "missing"),
    ] {
        store.write(SELECTED, &[("Pick", choice)]).unwrap();
        let prepared = offline(
            dir.path(),
            "allowed_paths = ['Tokyo', 'Auto']\nmax_cost = 1\ncosts = { Tokyo = 1 }",
        )
        .await;
        rejects(freeze(&prepared, "work"), &format!("[exec-proxy-{code}]"));
    }
    let prepared = offline(dir.path(), "allowed_paths = ['Tokyo', 'Disabled']").await;
    rejects(freeze(&prepared, "work"), "[exec-proxy-udp]");
}

#[tokio::test]
async fn reached_disabled_udp_groups_fail_before_freezing_paths() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let profile = r#"
mixed-port: 7890
mode: direct
max-tcp-connections: 2
profile: {store-selected: true}
proxies:
  - {name: Tokyo, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Osaka, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - {name: OffGroup, type: select, proxies: [Tokyo], disable-udp: true}
  - {name: NestedOff, type: select, proxies: [OffGroup, Tokyo], default-selected: OffGroup}
  - {name: Outer, type: select, proxies: [NestedOff, Tokyo], default-selected: Tokyo}
  - {name: AutoMix, type: fallback, proxies: [NestedOff, Tokyo]}
dns: {nameserver: [192.0.2.53]}
rules: ['MATCH,DIRECT']
"#;
    let mut prepared = offline_profile(dir.path(), "allowed_paths = ['Tokyo']", profile).await;

    // Explicit exec follows only its selected path: a reached disabled group
    // fails, while an unselected disabled branch does not.
    rejects(
        store.build_isolated(&prepared, "NestedOff", None),
        "[exec-proxy-udp]",
    );
    rejects(
        store.build_isolated(&prepared, "OffGroup", None),
        "[exec-proxy-udp]",
    );
    store
        .build_isolated(&prepared, "outer", None)
        .expect("unselected disabled branch must not break exec");

    // Policy expansion reaches the disabled group through both the select and
    // automatic forms, before dedup/region/cost filtering can discard it.
    for allowed in [["NestedOff"], ["AutoMix"], ["OffGroup"]] {
        work(&mut prepared).allowed_paths = allowed.iter().map(|name| (*name).into()).collect();
        rejects(freeze(&prepared, "work"), "[exec-proxy-udp]");
    }

    // An enabled duplicate leaf remains admitted once after first-seen dedup,
    // and an unrelated disabled-free branch stays usable.
    work(&mut prepared).allowed_paths = vec!["OUTER".into(), "tokyo".into()];
    let frozen = freeze(&prepared, "work").expect("enabled policy");
    assert_eq!(frozen.candidates, [("Tokyo".into(), 0)]);
}

#[tokio::test]
async fn isolated_udp_opt_out_follows_replacements_and_prefixed_provider_names() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let store = ProfileStore::new(base);
    fs::write(
        base.join("nodes.yaml"),
        "proxies: [{name: Edge, type: socks5, server: 127.0.0.1, port: 1080, udp: false}]",
    )
    .unwrap();
    fs::write(
        base.join("profile.yaml"),
        r#"
mixed-port: 7890
proxies:
  - {name: Edge, type: socks5, server: 127.0.0.1, port: 1081, udp: true}
  - {name: Off, type: socks5, server: 127.0.0.1, port: 1082, udp: false}
  - {name: Reset, type: socks5, server: 127.0.0.1, port: 1083, udp: false}
  - {name: Override, type: socks5, server: 127.0.0.1, port: 1084, udp: true}
proxy-providers:
  local: {type: file, path: nodes.yaml, override: {additional-prefix: 'Sub-'}}
proxy-groups:
  - {name: Pick, type: select, use: [local]}
dns: {nameserver: [192.0.2.53]}
rules: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let path = base.join("config.toml");
    fs::write(
        &path,
        r#"
version = 1
include = 'profile.yaml'
outbounds.RESET = { type = 'socks5', server = '127.0.0.1', port = 1085 }
outbounds.override = { type = 'socks5', server = '127.0.0.1', port = 1086, udp = false }
policy.included = { allowed_paths = ['Edge', 'oFF'], max_cost = 1, costs = { Edge = 1 } }
policy.replaced.allowed_paths = ['OVERRIDE']
policy.provider.allowed_paths = ['pICK']
policy.usable.allowed_paths = ['edge', 'reset']
"#,
    )
    .unwrap();
    let prepared = prepare_config_offline(path, base.into()).await.unwrap();
    fs::remove_file(base.join("nodes.yaml")).unwrap();
    let daemon = store.build_engine(&prepared).unwrap();
    assert!(daemon.current().outbounds["Off"].udp.is_some());
    for selector in ["off", "Override", "sUB-eDGE", "pick"] {
        rejects(
            store.build_isolated(&prepared, selector, None),
            "[exec-proxy-udp]",
        );
    }
    for policy in ["included", "replaced", "provider"] {
        rejects(
            store.build_isolated_policy(&prepared, policy, None),
            "[exec-proxy-udp]",
        );
    }
    assert_eq!(
        freeze(&prepared, "usable").unwrap().candidates,
        [("Edge".into(), 0), ("RESET".into(), 0)]
    );
}

#[tokio::test]
async fn unreadable_selections_and_dropped_defaults_do_not_fall_back_to_first() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let policy = "allowed_paths = ['Dropped']";
    let prepared = offline(dir.path(), policy).await;
    assert!(prepared.ignored_group_defaults.contains("Dropped"));
    rejects(freeze(&prepared, "work"), "[exec-proxy-missing]");
    store.write(SELECTED, &"sensitive").unwrap();
    let mut prepared = offline(dir.path(), policy).await;
    rejects(freeze(&prepared, "work"), "[profile-selected-invalid]");
    work(&mut prepared).allowed_paths = vec!["Tokyo".into()];
    rejects(freeze(&prepared, "work"), "[profile-selected-invalid]");
    store.build_isolated(&prepared, "Tokyo", None).unwrap();
    store.write(SELECTED, &[("dropped", "osaka")]).unwrap();
    let prepared = offline(dir.path(), policy).await;
    assert_eq!(
        freeze(&prepared, "work").unwrap().candidates,
        [("Osaka".into(), 0)]
    );
}

#[tokio::test]
async fn native_select_defaults_and_saved_choices_apply_to_pins_and_policies() {
    for (header, key) in [
        (
            "inbounds.mixed.listen = '127.0.0.1:7890'",
            "default-selected",
        ),
        ("include = 'profile.yaml'", "default_selected"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let store = ProfileStore::new(base);
        fs::write(base.join("profile.yaml"), YAML).unwrap();
        let path = base.join("config.toml");
        fs::write(
            &path,
            format!(
                r#"
version = 1
{header}
profile.store-selected = true
outbounds.First = {{ type = 'socks5', server = '127.0.0.1', port = 1080 }}
outbounds.Chosen = {{ type = 'socks5', server = '127.0.0.1', port = 1081 }}
proxy-groups.PICK = {{ type = 'select', proxies = ['First', 'cHosen'], {key} = 'CHOSEN' }}
proxy-groups.Stale = {{ type = 'select', proxies = ['First', 'Chosen'], {key} = 'sensitive' }}
policy.work.allowed_paths = ['pICK']
policy.stale.allowed_paths = ['STALE']
rules = [{{ type = 'match', target = 'DIRECT' }}]
"#
            ),
        )
        .unwrap();
        let prepared = prepare_config_offline(path.clone(), base.into())
            .await
            .unwrap();
        assert!(prepared.ignored_group_defaults.contains("Stale"));
        assert!(
            !prepared
                .loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("sensitive"))
        );
        assert_eq!(selected_proxy(&prepared, "pick").unwrap().0, "Chosen");
        assert_eq!(
            freeze(&prepared, "work").unwrap().candidates,
            [("Chosen".into(), 0)]
        );
        rejects(selected_proxy(&prepared, "stale"), "[exec-proxy-missing]");
        rejects(freeze(&prepared, "stale"), "[exec-proxy-missing]");

        store
            .write(SELECTED, &[("pick", "first"), ("STALE", "chosen")])
            .unwrap();
        let saved = prepare_config_offline(path, base.into()).await.unwrap();
        assert_eq!(selected_proxy(&saved, "Pick").unwrap().0, "First");
        assert_eq!(
            freeze(&saved, "stale").unwrap().candidates,
            [("Chosen".into(), 0)]
        );
    }
}

#[tokio::test]
async fn rejects_invalid_references_and_cycles_in_a_changed_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut prepared = offline(dir.path(), "allowed_paths = ['Backup']").await;
    work(&mut prepared).allow_direct = true;
    rejects(freeze(&prepared, "work"), "[policy-direct]");
    work(&mut prepared).allow_direct = false;
    prepared.loaded.config.routing.unknown_domain = Some("missing".into());
    rejects(freeze(&prepared, "work"), "[routing-target]");
    prepared.loaded.config.routing.unknown_domain = None;
    for label in ["missing", "Rotate", "Bypass", "Block"] {
        work(&mut prepared).costs = [(label.into(), 1)].into();
        rejects(freeze(&prepared, "work"), "[policy-metadata]");
    }
    work(&mut prepared).costs.clear();
    for (path, code) in [
        ("missing", "[exec-proxy-missing]"),
        ("GLOBAL", "[exec-proxy-missing]"),
        ("rOtAtE", "[exec-proxy-depth]"),
    ] {
        let config = &mut prepared.loaded.config;
        config.groups.get_mut("Backup").unwrap().members[1] = path.into();
        rejects(freeze(&prepared, "work"), code);
    }
}

#[tokio::test]
async fn bounds_names_of_each_group_and_leaf_reached_during_expansion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let limit = "é".repeat(2048);
    fs::write(
        &path,
        format!(
            r#"
version = 1
inbounds.mixed.listen = '127.0.0.1:7890'
outbounds.'{limit}' = {{ type = 'socks5', server = '127.0.0.1', port = 1080 }}
outbounds.'{limit}x' = {{ type = 'socks5', server = '127.0.0.1', port = 1081 }}
proxy-groups.'g{limit}' = {{ type = 'select', proxies = ['{limit}'] }}
proxy-groups.Pick = {{ type = 'select', proxies = ['{limit}', 'g{limit}'] }}
proxy-groups.Nested = {{ type = 'select', proxies = ['g{limit}'] }}
proxy-groups.Pool = {{ type = 'fallback', proxies = ['{limit}x'] }}
policy.valid.allowed_paths = ['pick']
policy.group.allowed_paths = ['nested']
policy.leaf.allowed_paths = ['pool']
rules = [{{ type = 'match', target = 'DIRECT' }}]
"#
        ),
    )
    .unwrap();
    let prepared = prepare_config_offline(path, dir.path().into())
        .await
        .unwrap();
    assert_eq!(freeze(&prepared, "valid").unwrap().candidates, [(limit, 0)]);
    rejects(freeze(&prepared, "group"), "[exec-policy-limit]");
    rejects(freeze(&prepared, "leaf"), "[exec-policy-limit]");
}

#[tokio::test]
async fn bounds_group_depth_and_counts_every_visit_including_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let mut prepared = offline(dir.path(), "allowed_paths = ['Backup']").await;
    let mut path = "Tokyo".to_owned();
    for i in 1..=17 {
        let name = format!("g{i}");
        let group = ProxyGroup::new(&name, GroupKind::UrlTest, vec![path]);
        prepared.loaded.config.groups.insert(name.clone(), group);
        path = name;
    }
    work(&mut prepared).allowed_paths = vec!["g16".into()];
    freeze(&prepared, "work").unwrap();
    work(&mut prepared).allowed_paths = vec![path];
    rejects(freeze(&prepared, "work"), "[exec-proxy-depth]");

    work(&mut prepared).allowed_paths = vec!["Backup".into(), "tOKyo".into()];
    let config = &mut prepared.loaded.config;
    config.groups.get_mut("Backup").unwrap().members = vec!["Tokyo".into(); 4094];
    assert_eq!(freeze(&prepared, "work").unwrap().candidates.len(), 1);
    work(&mut prepared).allowed_paths.push("Seoul".into());
    rejects(freeze(&prepared, "work"), "[exec-policy-limit]");
}

#[tokio::test]
async fn bounds_distinct_eligible_leaves_without_truncating_the_pool() {
    let dir = tempfile::tempdir().unwrap();
    let mut prepared = offline(dir.path(), "allowed_paths = ['Backup']").await;
    let config = &mut prepared.loaded.config;
    let members = &mut config.groups.get_mut("Backup").unwrap().members;
    for i in 0..63 {
        let name = format!("node{i}");
        config
            .outbounds
            .insert(name.clone(), config.outbounds["Tokyo"].clone());
        members.push(name);
    }
    rejects(freeze(&prepared, "work"), "[exec-policy-limit]");
    let config = &mut prepared.loaded.config;
    let policy = config.policies.get_mut("Work").unwrap();
    policy.required_region = Some("JP".into());
    for name in &config.groups["Backup"].members[..64] {
        policy.regions.insert(name.clone(), "jp".into());
    }
    assert_eq!(freeze(&prepared, "work").unwrap().candidates.len(), 64);
}
