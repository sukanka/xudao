use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use super::*;
use crate::{prepare_config, prepare_config_for_reload};

const YAML: &str = "mixed-port: 7890\nprofile: {store-selected: true, store-fake-ip: true}\nproxy-groups: [{name: Manual, type: select, proxies: [DIRECT, REJECT]}]\ndns: {enable: true, listen: '127.0.0.1:1053', enhanced-mode: fake-ip, fake-ip-range: 198.18.0.0/24}\nrules: ['MATCH,Manual']\n";

async fn prepare(base: &Path) -> PreparedConfig {
    prepare_config(base.join("config.yaml"), base.to_owned())
        .await
        .expect("prepare CLI configuration")
}

#[tokio::test]
async fn deferred_choices_recover_once_and_yield_to_manual_changes_and_rotation() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    let path = base.join("config.yaml");
    fs::write(base.join("rules.txt"), "blocked.example\n").unwrap();
    fs::write(
        &path,
        r#"
mixed-port: 7890
profile: {store-selected: true}
proxy-providers:
  p: {type: http, proxy: DIRECT, path: p.yaml, url: 'http://127.0.0.1:1/provider'}
proxy-groups:
  - {name: Manual, type: select, proxies: [DIRECT], use: [p]}
  - {name: Saved, type: select, proxies: [DIRECT], use: [p]}
  - {name: Default, type: select, proxies: [DIRECT], use: [p], default-selected: missing-node}
rule-providers:
  r: {type: http, proxy: Default, path: rules.txt, url: 'http://127.0.0.1:1/r', behavior: domain, format: text}
rules: ['MATCH,Manual']
"#,
    )
    .expect("configure saved selector");
    let store = ProfileStore::new(base);
    store
        .write(
            SELECTED,
            &[("Manual", "missing-node"), ("Saved", "MISSING-NODE")],
        )
        .expect("save fixture");
    let prepared = xudao_config::prepare_daemon_config_with_profile(
        &path,
        base,
        &|_, _, _, _| {
            Err(xudao_config::ProviderRefreshError::new(
                "fetch-timeout",
                "synthetic timeout",
            ))
        },
        Some(&|| store.load_selections()),
        &|_, _| panic!("unexpected geo fetch"),
    )
    .expect("prepare during outage");
    let engine = Arc::new(
        store
            .build_engine(&prepared)
            .expect("build deferred selector"),
    );
    for group in ["Manual", "Saved", "Default"] {
        assert_eq!(engine.group_now(group).as_deref(), Some("REJECT"));
    }
    engine
        .checkpoint_profile()
        .await
        .expect("checkpoint during outage");
    assert_eq!(store.load_selections().unwrap()["manual"], "missing-node");

    engine
        .select_group("Manual", "DIRECT")
        .expect("select available member");
    engine
        .checkpoint_profile()
        .await
        .expect("checkpoint explicit choice");
    assert_eq!(store.load_selections().unwrap()["manual"], "DIRECT");

    let server = crate::engine::tests::server_without_listeners(&engine);
    let publish = |node: &str| {
        let body = format!("proxies: [{{name: {node}, type: direct}}]\n");
        let current = engine.current();
        let (prepared, candidate) = current
            .stage_provider(
                xudao_config::ProviderSource::Proxy,
                "p",
                Some(body.into_bytes().into()),
            )
            .unwrap();
        server
            .generation
            .lock()
            .unwrap()
            .install_provider(&current, prepared, candidate)
            .unwrap();
    };
    publish("missing-node");
    assert_eq!(engine.group_fixed("Manual").as_deref(), Some("DIRECT"));
    assert_eq!(engine.group_fixed("Saved").as_deref(), Some("missing-node"));
    assert_eq!(engine.group_now("Default").as_deref(), Some("missing-node"));
    assert_eq!(engine.group_fixed("Default"), None);

    // The dependency through Default must remain viable after the recovered node leaves.
    publish("rotated");
    for group in ["Manual", "Saved", "Default"] {
        assert_eq!(engine.group_now(group).as_deref(), Some("DIRECT"));
        assert_eq!(engine.config().groups[group].members, ["DIRECT", "rotated"]);
    }
    engine.checkpoint_profile().await.unwrap();
    assert_eq!(
        store.load_selections().unwrap(),
        BTreeMap::from([("manual".into(), "DIRECT".into())])
    );
}

#[test]
fn guarded_provider_route_advances_round_robin_once_per_attempt() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    let path = base.join("config.yaml");
    fs::write(
        &path,
        r#"
mixed-port: 7890
proxy-providers:
  p: {type: http, proxy: DIRECT, path: p.yaml, url: 'http://127.0.0.1:1/provider'}
proxy-groups:
  - {name: download, type: load-balance, proxies: [waiting, DIRECT]}
  - {name: waiting, type: select, use: [p], empty-fallback: DIRECT}
rules: ['MATCH,waiting']
"#,
    )
    .expect("configure waiting branch");
    let prepared = xudao_config::prepare_from_path_with_routes(&path, base, &|_, _, _, _| {
        Err(ProviderRefreshError::http_status(503))
    })
    .expect("prepare during outage");
    let engine = Engine::new(prepared.loaded.config).expect("engine");
    let state = engine.current();
    assert_eq!(
        state.resolve_route("waiting", 0).map(|route| route.0),
        Some("DIRECT")
    );
    assert_eq!(
        state
            .live_provider_route("download")
            .err()
            .expect("selected fallback was guarded")
            .code(),
        "provider-route-unavailable"
    );
    assert_eq!(state.group_now("download").as_deref(), Some("DIRECT"));
    let (outbound, _) = state
        .live_provider_route("download")
        .expect("explicit DIRECT member");
    assert!(matches!(outbound, Outbound::Direct));
    assert_eq!(state.group_now("download").as_deref(), Some("waiting"));
    state.retire();
    assert_eq!(
        state
            .live_provider_route("download")
            .err()
            .expect("retired state")
            .code(),
        "provider-refresh-retired"
    );
}

#[tokio::test]
async fn orderly_restart_restores_valid_choices_and_both_fake_ip_indexes() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    let path = base.join("config.yaml");
    fs::write(&path, YAML).expect("config");
    let store = ProfileStore::new(base);
    let engine = Arc::new(store.build_engine(&prepare(base).await).expect("build"));
    assert!(!base.join("profile").exists());
    let writer = engine.start_profile_writer().expect("start");
    engine.select_group("manual", "reject").expect("select");
    let resolver = engine.enabled_dns_resolver().expect("DNS");
    let ip = resolver.fake_ip_for("persist.example").expect("allocate");
    drop(writer);
    for file in ["selected.json", "fake-ip.json"] {
        assert_eq!(
            fs::metadata(base.join("profile").join(file))
                .expect("snapshot")
                .mode()
                & 0o777,
            0o600
        );
    }
    assert_eq!(
        fs::metadata(base.join("profile"))
            .expect("profile dir")
            .mode()
            & 0o777,
        0o700
    );

    let engine = Arc::new(store.build_engine(&prepare(base).await).expect("restart"));
    assert_eq!(engine.group_now("Manual").as_deref(), Some("REJECT"));
    let resolver = engine.enabled_dns_resolver().expect("restored DNS");
    assert_eq!(
        resolver.domain_for_ip(ip).as_deref(),
        Some("persist.example")
    );
    assert_eq!(resolver.fake_ip_for("persist.example"), Some(ip));
    let writer = engine.start_profile_writer().expect("start");
    engine.flush_fake_ip().expect("flush");
    let immediately = store
        .build_engine(&prepare(base).await)
        .expect("read acknowledged flush");
    assert_eq!(
        immediately
            .enabled_dns_resolver()
            .expect("DNS")
            .domain_for_ip(ip),
        None
    );
    drop(writer);
    fs::write(&path, YAML.replace("[DIRECT, REJECT]", "[DIRECT]")).expect("remove choice");
    let engine = store
        .build_engine(&prepare(base).await)
        .expect("restart after flush");
    assert_eq!(engine.group_now("Manual").as_deref(), Some("DIRECT"));
    let resolver = engine.enabled_dns_resolver().expect("DNS after flush");
    assert_eq!(resolver.domain_for_ip(ip), None);
    assert_ne!(resolver.fake_ip_for("next.example"), Some(ip));
}

#[tokio::test]
async fn automatic_groups_restore_only_valid_overrides_and_forget_cleared_choices() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    fs::write(
        base.join("config.yaml"),
        r#"
mixed-port: 7890
profile: {store-selected: true}
proxy-groups:
  - {name: Fast, type: url-test, proxies: [DIRECT, REJECT]}
  - {name: Backup, type: fallback, proxies: [DIRECT, REJECT]}
  - {name: Stale, type: url-test, proxies: [DIRECT]}
  - {name: Pool, type: load-balance, proxies: [DIRECT, REJECT]}
rules: ['MATCH,Fast']
"#,
    )
    .expect("config");
    let store = ProfileStore::new(base);
    let choices = ["fast", "Backup", "Stale", "Pool"].map(|name| (name, "reject"));
    store.write(SELECTED, &choices).expect("saved choices");
    let engine = Arc::new(store.build_engine(&prepare(base).await).expect("restart"));
    for name in ["Fast", "Backup"] {
        assert_eq!(engine.group_fixed(name).as_deref(), Some("REJECT"));
    }
    assert_eq!(engine.group_fixed("Stale"), None);
    assert_eq!(engine.group_fixed("Pool"), None);
    engine.checkpoint_profile().await.expect("save overrides");
    assert_eq!(
        store.load_selections().unwrap(),
        BTreeMap::from([
            ("fast".into(), "REJECT".into()),
            ("backup".into(), "REJECT".into())
        ])
    );

    for name in ["Fast", "Backup"] {
        engine.clear_group_selection(name).expect("clear override");
        assert_eq!(engine.group_now(name).as_deref(), Some("DIRECT"));
    }
    engine
        .checkpoint_profile()
        .await
        .expect("save cleared choices");
    assert!(store.load_selections().unwrap().is_empty());
}

#[tokio::test]
async fn reload_transfers_live_state_and_only_accepted_disables_remove_files() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    fs::write(base.join("config.yaml"), YAML).expect("config");
    let store = ProfileStore::new(base);
    let mut prepared = prepare(base).await;
    let config = &mut prepared.loaded.config;
    config.inbounds[0].listen.set_port(0);
    config.dns.listen.as_mut().expect("DNS").set_port(0);
    let config = config.clone();
    let engine = Arc::new(store.build_engine(&prepared).expect("engine"));
    let mut server = Arc::clone(&engine).start().await.expect("start listeners");
    engine.select_group("Manual", "REJECT").expect("choose");
    let resolver = engine.enabled_dns_resolver().expect("DNS");
    let kept = resolver.fake_ip_for("kept.test").expect("allocate");
    let removed = resolver.fake_ip_for("removed.test").expect("allocate");
    engine.checkpoint_profile().await.expect("checkpoint");

    let mut changed = config.clone();
    changed.dns.fake_ip_filter.push("removed.test".into());
    server.reload(changed.clone()).expect("change filter");
    assert_eq!(resolver.fake_ip_for("late.test"), None);
    let current = engine.enabled_dns_resolver().expect("current DNS");
    assert_eq!(current.domain_for_ip(kept).as_deref(), Some("kept.test"));
    assert_eq!(current.domain_for_ip(removed), None);
    engine.flush_fake_ip().expect("flush active generation");
    assert!(resolver.domain_for_ip(kept).is_some());
    server.reload(changed.clone()).expect("reload after flush");
    assert_eq!(
        engine
            .enabled_dns_resolver()
            .expect("DNS")
            .domain_for_ip(kept),
        None
    );

    changed.profile = ProfileConfig::default();
    let mut rejected = changed.clone();
    rejected.dns.listen = None;
    assert!(server.reload(rejected).is_err());
    engine
        .checkpoint_profile()
        .await
        .expect("save accepted generation");
    assert!(base.join("profile/fake-ip.json").is_file());
    server
        .reload(changed.clone())
        .expect("disable both sections");
    engine.checkpoint_profile().await.expect("remove snapshots");
    assert!(!base.join("profile/fake-ip.json").exists());
    assert!(!base.join("profile/selected.json").exists());
    assert_eq!(engine.group_now("Manual").as_deref(), Some("REJECT"));
    let live = engine
        .enabled_dns_resolver()
        .expect("live DNS while persistence disabled")
        .fake_ip_for("adopt.test")
        .expect("allocate");
    server.reload(changed).expect("keep persistence disabled");
    assert_eq!(
        engine
            .enabled_dns_resolver()
            .expect("DNS")
            .domain_for_ip(live)
            .as_deref(),
        Some("adopt.test")
    );
    server
        .reload(config)
        .expect("enable persistence from memory");
    assert_eq!(
        engine
            .enabled_dns_resolver()
            .expect("DNS")
            .domain_for_ip(live)
            .as_deref(),
        Some("adopt.test")
    );
    engine
        .checkpoint_profile()
        .await
        .expect("persist current memory");
    assert!(base.join("profile/fake-ip.json").is_file());
    server.shutdown();
}

#[tokio::test]
async fn cold_downloads_follow_nested_saved_routes_and_reject_an_unreadable_profile() {
    let dir = tempfile::tempdir().expect("data directory");
    let base = dir.path();
    let path = base.join("config.yaml");
    let store = ProfileStore::new(base);
    let yaml = "mixed-port: 7890\nprofile: {store-selected: true}\nproxy-groups:\n  - {name: outer, type: select, proxies: [DIRECT, inner]}\n  - {name: inner, type: select, proxies: [DIRECT, REJECT], use: [nodes]}\nproxy-providers:\n  nodes: {type: file, path: nodes.yaml}\nrule-providers:\n  rules: {type: http, path: rules.txt, url: http://127.0.0.1:9/rules, proxy: outer, behavior: domain, format: text}\nrules: ['RULE-SET,rules,REJECT', 'MATCH,DIRECT']\n";
    fs::write(
        base.join("nodes.yaml"),
        "proxies: [{name: derived, type: http, server: 127.0.0.1, port: 9}]\n",
    )
    .expect("subscription");
    fs::write(&path, yaml).expect("config");
    // Record the exact transport before any I/O for the rule provider.
    let routed = std::cell::RefCell::new(Vec::new());
    let fetch = |_: &xudao_config::Config, name: &str, _, _| {
        routed.borrow_mut().push(name.to_owned());
        Ok(b"blocked.test\n".to_vec())
    };
    let read = || store.load_selections();
    let load = || xudao_config::prepare_from_path_with_profile(&path, base, &fetch, Some(&read));
    store
        .write(SELECTED, &[("OUTER", "inner"), ("Inner", "reject")])
        .expect("saved choices");
    let error = prepare_config(path.clone(), base.to_owned())
        .await
        .err()
        .expect("selected REJECT fails the real cold download");
    assert!(error.to_string().contains("[fetch-dial]"), "{error}");
    assert!(!base.join("rules.txt").exists());
    let prepared = load().expect("static choice");
    assert_eq!(&*routed.borrow(), &["REJECT"]);
    let engine = store
        .build_engine(&prepared)
        .expect("build expanded routes");
    assert_eq!(engine.group_now("inner").as_deref(), Some("REJECT"));
    assert!(
        prepare_config_for_reload(path.clone(), base.to_owned())
            .await
            .is_err()
    );
    store
        .write(SELECTED, &[("outer", "inner"), ("inner", "derived")])
        .expect("provider choice");
    let prepared = load().expect("saved provider-derived selection is locally available");
    assert_eq!(&*routed.borrow(), &["REJECT", "derived"]);
    assert!(!base.join("rules.txt").exists());
    let engine = store
        .build_engine(&prepared)
        .expect("build prepared routes");
    assert_eq!(engine.group_now("outer").as_deref(), Some("inner"));
    assert_eq!(engine.group_now("inner").as_deref(), Some("derived"));
    assert_eq!(engine.config().rule_providers["rules"].rule_count, 1);
    prepared.publish().expect("publish downloaded rules");
    assert_eq!(
        fs::read(base.join("rules.txt")).expect("rule cache"),
        b"blocked.test\n"
    );
    let reloaded = prepare_config_for_reload(path.clone(), base.to_owned())
        .await
        .expect("reload from published cache");
    assert_eq!(reloaded.loaded.config.rule_providers["rules"].rule_count, 1);

    fs::remove_file(base.join("rules.txt")).expect("remove seed");
    fs::write(base.join("profile/selected.json"), b"invalid").expect("damage selector snapshot");
    let error = load()
        .err()
        .expect("unreadable choices require the missing seed");
    assert!(
        error.to_string().contains("[profile-selected-invalid]"),
        "{error}"
    );
    assert_eq!(routed.borrow().len(), 2);
    fs::write(
        &path,
        yaml.replace("store-selected: true", "store-selected: false"),
    )
    .expect("disable selector restore");
    load().expect("disabled selections use the configured route");
    assert_eq!(&*routed.borrow(), &["REJECT", "derived", "DIRECT"]);
}

#[test]
fn storage_bounds_permissions_version_and_atomic_replacement() {
    let dir = tempfile::tempdir().expect("data directory");
    let store = ProfileStore::new(dir.path());
    store
        .write(SELECTED, &[("Manual", "DIRECT")])
        .expect("initial snapshot");
    let path = dir.path().join("profile/selected.json");
    let old = fs::read(&path).expect("complete file");
    assert!(store.write(SELECTED, &"x".repeat(9 << 20)).is_err());
    assert_eq!(fs::read(&path).expect("preserved snapshot"), old);
    assert_eq!(
        fs::read_dir(path.parent().expect("parent"))
            .expect("entries")
            .count(),
        1
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("expose file");
    assert!(store.load_selections().is_err());
    store
        .write(SELECTED, &[("Manual", "DIRECT"), ("manual", "REJECT")])
        .expect("duplicate");
    assert!(store.load_selections().is_err());
    fs::write(&path, br#"{"version":2,"data":[]}"#).expect("unknown version");
    assert!(store.load_selections().is_err());
    fs::File::options()
        .write(true)
        .open(&path)
        .expect("oversized file")
        .set_len((8 << 20) + 1)
        .expect("size");
    assert!(store.load_selections().is_err());
    fs::remove_file(&path).expect("remove file");
    symlink(dir.path().join("elsewhere"), &path).expect("symlink snapshot");
    assert!(store.load_selections().is_err());
    store
        .write(SELECTED, &[("Manual", "REJECT")])
        .expect("replace link");
    assert!(!dir.path().join("elsewhere").exists());
    fs::set_permissions(
        dir.path().join("profile"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("expose directory");
    assert!(store.load_selections().is_err());
    assert!(store.write(SELECTED, &[("Manual", "DIRECT")]).is_err());
}

#[tokio::test]
async fn native_flags_are_independent_and_invalid_fake_ip_keeps_valid_selection() {
    let dir = tempfile::tempdir().expect("data directory");
    let store = ProfileStore::new(dir.path());
    let path = dir.path().join("config.toml");
    let toml = r#"version = 1
[profile]
store_selected = true
store-fake-ip = false
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.Manual]
type = "select"
proxies = ["DIRECT", "REJECT"]
[[rules]]
type = "match"
target = "Manual"
"#;
    fs::write(&path, toml).expect("native profile");
    store
        .write(SELECTED, &[("mANUAL", "rEJECT")])
        .expect("seed selection");
    let prepared = prepare_config(path, dir.path().into())
        .await
        .expect("prepare native");
    assert!(prepared.loaded.config.profile.store_selected);
    assert!(!prepared.loaded.config.profile.store_fake_ip);
    assert_eq!(
        store
            .build_engine(&prepared)
            .expect("native engine")
            .group_now("manual")
            .as_deref(),
        Some("REJECT")
    );
    fs::write(dir.path().join("config.yaml"), YAML).expect("enable fake IP");
    store
        .write(FAKE_IP, &"malformed")
        .expect("damaged fake-IP snapshot");
    let engine = store
        .build_engine(&prepare(dir.path()).await)
        .expect("recover from corruption");
    assert_eq!(engine.group_now("Manual").as_deref(), Some("REJECT"));
    assert!(
        engine
            .enabled_dns_resolver()
            .expect("DNS")
            .fake_ip_for("new.test")
            .is_some()
    );
}
