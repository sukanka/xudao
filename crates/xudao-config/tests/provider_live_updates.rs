use std::fs;

use xudao_config::{ProviderRefreshError, ProviderSource, load_from_path, prepare_from_path};

const PROXY_BODY: &str = "proxies: [{name: cached, type: http, server: 127.0.0.1, port: 80}]\n";

fn offline_transport(
    _: url::Url,
    _: http::HeaderMap,
    _: bool,
) -> Result<Vec<u8>, ProviderRefreshError> {
    Err(ProviderRefreshError::new(
        "fetch-transport",
        "synthetic transport detail",
    ))
}

#[test]
fn deferred_mihomo_providers_keep_peers_and_use_only_configured_or_reject_fallbacks() {
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("config.yaml");
    fs::write(dir.path().join("peer.yaml"), PROXY_BODY).expect("cached peer");
    fs::write(&path, r#"
mixed-port: 7890
proxy-providers:
  shared: {type: http, proxy: DIRECT, path: missing.yaml, url: 'http://127.0.0.1:1/example?fixture=synthetic'}
  peer: {type: http, proxy: DIRECT, path: peer.yaml, url: 'http://127.0.0.1:1/peer'}
rule-providers:
  shared: {type: http, proxy: DIRECT, path: missing.txt, url: 'http://127.0.0.1:1/rules', behavior: classical, format: text}
proxy-groups:
  - {name: implicit, type: select, use: [shared, peer], exclude-filter: '^cached$'}
  - {name: explicit, type: select, use: [shared], empty-fallback: DIRECT}
  - {name: surviving, type: select, use: [shared, peer]}
rules: ['RULE-SET,shared,implicit', 'MATCH,REJECT']
"#).expect("configuration");
    let loaded = prepare_from_path(&path, dir.path(), Some(&offline_transport))
        .expect("prepare with deferred providers")
        .publish()
        .expect("publish configuration");
    let config = loaded.config;
    assert!(config.proxy_providers["shared"].nodes.is_empty());
    assert_eq!(config.rule_providers["shared"].rule_count, 0);
    assert_eq!(config.rules.len(), 1);
    assert_eq!(config.groups["implicit"].members, ["REJECT"]);
    assert_eq!(config.groups["explicit"].members, ["DIRECT"]);
    assert_eq!(config.groups["surviving"].members, ["cached"]);
    let source = config.provider_source.as_ref().expect("provider source");
    for source in [ProviderSource::Proxy, ProviderSource::Rule] {
        assert!(loaded.warnings.iter().any(|warning| {
            warning.contains(source.label())
                && warning.contains("shared")
                && warning.contains("fetch-transport")
        }));
    }
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Proxy, "shared"),
        Some("fetch-transport")
    );
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Proxy, "peer"),
        None
    );
    assert!(!loaded.warnings.join(" ").contains("synthetic"));
    assert!(!dir.path().join("missing.yaml").exists());
    assert!(!dir.path().join("missing.txt").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join("peer.yaml")).unwrap(),
        PROXY_BODY
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deferred_group_replay_reuses_staged_subscriptions_and_one_profile_snapshot() {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use xudao_config::{Config, prepare_daemon_config_with_profile};

    const TEMPLATE: &str = r#"
mixed-port: 7890
profile: {store-selected: true}
proxy-providers:
  a: {type: http, proxy: DIRECT, path: a.yaml, url: 'http://127.0.0.1:1/a'}
  b: {type: http, proxy: DIRECT, path: b.yaml, url: 'http://127.0.0.1:1/b'}
  c: {type: http, proxy: DIRECT, path: c.yaml, url: 'http://127.0.0.1:1/c'}
  d: {type: http, proxy: DIRECT, path: d.yaml, url: 'http://127.0.0.1:1/d'}
proxy-groups:
  - {name: empty, type: select, use: [c, d]}
  - {name: configured, type: select, proxies: [DIRECT], use: [a, c, d], default-selected: restored}
  - {name: persisted, type: select, proxies: [DIRECT], use: [b, c, d]}
  - {name: available, type: select, proxies: [DIRECT], use: [a, c]}
rule-providers:
  pending: {type: http, proxy: DIRECT, path: pending.txt, url: 'http://127.0.0.1:1/rule', behavior: classical, format: text}
rules: ['RULE-SET,pending,empty', 'MATCH,configured']
"#;
    const SECOND: &str = "proxies: [{name: other, type: direct}]\n";
    let dir = tempfile::tempdir().expect("directory");
    let base = dir.path();
    let path = base.join("config.yaml");
    let calls = RefCell::new(Vec::new());
    let profile_reads = Cell::new(0);
    let saved = || {
        profile_reads.set(profile_reads.get() + 1);
        Ok(BTreeMap::from([
            ("persisted".to_owned(), "RESTORED".to_owned()),
            ("available".to_owned(), "cached".to_owned()),
        ]))
    };
    let fetch = |_: &Config, outbound: &str, url: url::Url, _| {
        assert_eq!(outbound, "DIRECT");
        calls.borrow_mut().push(url.path().to_owned());
        match url.path() {
            "/a" => Ok(PROXY_BODY.as_bytes().to_vec()),
            "/b" => Ok(SECOND.as_bytes().to_vec()),
            "/c" | "/d" | "/rule" => Err(ProviderRefreshError::new(
                "fetch-timeout",
                "synthetic timeout",
            )),
            "/fatal" => Err(ProviderRefreshError::http_status(403)),
            _ => panic!("unexpected fetch"),
        }
    };
    let prepare = || {
        calls.borrow_mut().clear();
        profile_reads.set(0);
        prepare_daemon_config_with_profile(&path, base, &fetch, Some(&saved), &|_, _| {
            panic!("unexpected geo fetch")
        })
    };
    let assert_unpublished = || {
        for file in ["a.yaml", "b.yaml", "c.yaml", "d.yaml", "pending.txt"] {
            assert!(!base.join(file).exists(), "{file}");
        }
    };
    let fatal = TEMPLATE.replace("127.0.0.1:1/d", "127.0.0.1:1/fatal");
    fs::write(&path, fatal).expect("fatal provider config");
    let error = prepare().err().expect("fatal fetch aborts");
    assert!(error.to_string().contains("fetch-http-status"), "{error}");
    assert_eq!(&*calls.borrow(), &["/a", "/b", "/c", "/fatal"]);
    assert_eq!(profile_reads.get(), 1);
    assert_unpublished();

    let invalid = TEMPLATE.replace(
        "name: configured, type: select, proxies: [DIRECT]",
        "name: configured, type: select, proxies: [DIRECT, typo]",
    );
    fs::write(&path, invalid).expect("invalid explicit member");
    let error = prepare().err().expect("unknown member aborts");
    assert!(
        error.to_string().contains("unknown member `typo`"),
        "{error}"
    );
    assert_unpublished();

    fs::write(&path, TEMPLATE).expect("valid configuration");
    let prepared = prepare().expect("validate staged peers");
    assert_eq!(&*calls.borrow(), &["/a", "/b", "/c", "/d", "/rule"]);
    assert_eq!(profile_reads.get(), 1);
    assert_eq!(prepared.selections["available"], "cached");
    assert_eq!(prepared.loaded.config.groups["empty"].members, ["REJECT"]);
    for (group, peer) in [("configured", "cached"), ("persisted", "other")] {
        let group = &prepared.loaded.config.groups[group];
        assert_eq!(group.members, ["DIRECT", peer, "REJECT"]);
        assert_eq!(group.default_member().map(String::as_str), Some("REJECT"));
    }
    assert_unpublished();
    assert!(
        prepared.begin_publication().is_err(),
        "a live reload needs all provider bodies"
    );
    assert_unpublished();
    let config = prepared.publish().expect("commit valid peers").config;
    assert_eq!(fs::read_to_string(base.join("a.yaml")).unwrap(), PROXY_BODY);
    assert_eq!(fs::read_to_string(base.join("b.yaml")).unwrap(), SECOND);
    assert!(!base.join("c.yaml").exists());
    assert!(!base.join("pending.txt").exists());

    let updated = config
        .prepare_provider_update(
            &config.rules,
            ProviderSource::Proxy,
            "c",
            Some(b"proxies: [{name: restored, type: direct}]\n".to_vec()),
        )
        .expect("recover against active peers");
    let next = updated.config.as_ref().expect("updated configuration");
    for group in ["configured", "persisted"] {
        assert_eq!(
            next.groups[group].default_member().map(String::as_str),
            Some("restored")
        );
        assert!(
            !next.groups[group]
                .members
                .iter()
                .any(|member| member == "REJECT")
        );
    }
    assert_eq!(next.groups["empty"].members, ["restored"]);
    let source = next.provider_source.as_ref().expect("provider source");
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Proxy, "c"),
        None
    );
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Proxy, "d"),
        Some("fetch-timeout")
    );
    assert_eq!(
        source.provider_initial_failure(ProviderSource::Rule, "pending"),
        Some("fetch-timeout")
    );
    assert!(!base.join("c.yaml").exists());
    updated.publish(|| {}).expect("commit recovery");
    assert!(base.join("c.yaml").exists());
    assert!(!base.join("d.yaml").exists());
    assert!(!base.join("pending.txt").exists());
}

#[test]
fn transport_failure_does_not_hide_static_policy_or_supplied_body_errors() {
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("config.yaml");
    let template = r#"
mixed-port: 7890
proxy-providers:
  missing: {type: http, proxy: DIRECT, path: missing.yaml, url: 'http://127.0.0.1:1/subscription'}
rule-providers:
  missing: {type: http, proxy: DIRECT, path: missing.txt, url: 'http://127.0.0.1:1/rules', behavior: classical, format: text}
proxy-groups:
  - {name: deferred, type: select, use: [missing]}
  - {name: healthy, type: select, proxies: [REJECT]}
rules: ['RULE-SET,missing,deferred', 'MATCH,REJECT']
"#;
    for (old, new, expected) in [
        (
            "RULE-SET,missing,deferred",
            "RULE-SET,missing,unknown",
            "targets unknown",
        ),
        (
            "proxies: [REJECT]",
            "proxies: [REJECT], empty-fallback: deferred",
            "provider-empty-fallback",
        ),
        (
            "proxies: [REJECT]",
            "proxies: [REJECT], empty-fallback: unknown",
            "provider-empty-fallback",
        ),
        (
            "path: missing.txt",
            "path: missing.txt, header: {Host: bad}",
            "provider-route-header",
        ),
        (
            "http://127.0.0.1:1/rules",
            "http:///rules",
            "invalid HTTP URL",
        ),
    ] {
        fs::write(&path, template.replace(old, new)).expect("configuration");
        let error = prepare_from_path(&path, dir.path(), Some(&offline_transport))
            .err()
            .expect("invalid configuration");
        assert!(error.to_string().contains(expected), "{error}");
    }
    fs::write(&path, template).expect("configuration");
    for code in ["fetch-tls", "fetch-http-status", "E_PROTECT", "fetch-dial"] {
        let fetch = |_, _, _| {
            Err(ProviderRefreshError::new(
                code,
                "discarded transport detail",
            ))
        };
        let error = prepare_from_path(&path, dir.path(), Some(&fetch))
            .err()
            .expect("hard download failure");
        assert!(error.to_string().contains(code), "{error}");
        assert!(!error.to_string().contains("discarded transport detail"));
    }
    let fetch = |url: url::Url, headers, capture| match url.path() {
        "/rules" => Ok(b"MATCH\n".to_vec()),
        _ => offline_transport(url, headers, capture),
    };
    let error = prepare_from_path(&path, dir.path(), Some(&fetch))
        .err()
        .expect("malformed supplied rule body");
    assert!(
        error.to_string().contains("must not contain MATCH"),
        "{error}"
    );
    assert!(!dir.path().join("missing.yaml").exists());
    assert!(!dir.path().join("missing.txt").exists());
}

#[test]
fn direct_http_refusal_defers_both_provider_types() {
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("config.yaml");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve address");
    let address = listener.local_addr().expect("loopback address");
    drop(listener);
    fs::write(
        &path,
        format!(
            r#"
mixed-port: 7890
proxy-providers:
  p: {{type: http, path: proxy.yaml, url: 'http://{address}/proxies'}}
rule-providers:
  r: {{type: http, path: rule.yaml, url: 'http://{address}/rules', behavior: domain}}
proxy-groups:
  - {{name: exit, type: select, use: [p]}}
rules: ['RULE-SET,r,exit', 'MATCH,REJECT']
"#
        ),
    )
    .expect("configuration");
    let loaded = load_from_path(&path).expect("load during transport failure");
    let source = loaded
        .config
        .provider_source
        .as_ref()
        .expect("provider source");
    assert!(source.is_provider_deferred(ProviderSource::Proxy, "p"));
    assert!(source.is_provider_deferred(ProviderSource::Rule, "r"));
    assert_eq!(loaded.config.groups["exit"].members, ["REJECT"]);
    assert_eq!(loaded.config.rules.len(), 1);
    assert!(!dir.path().join("proxy.yaml").exists());
    assert!(!dir.path().join("rule.yaml").exists());
}

#[test]
fn replace_empty_and_repeated_classical_uses_without_opening_peer_sources() {
    let dir = tempfile::tempdir().expect("directory");
    let local = dir.path().join("local.txt");
    let other = dir.path().join("other.txt");
    fs::write(&local, "").expect("empty classical set");
    fs::write(&other, "peer.example\n").expect("peer set");
    let path = dir.path().join("config.yaml");
    fs::write(
        &path,
        r#"
mixed-port: 7890
rule-providers:
  local: {type: file, behavior: classical, format: text, path: local.txt}
  other: {type: file, behavior: domain, format: text, path: other.txt}
rules: ['RULE-SET,local,DIRECT', 'RULE-SET,other,REJECT', 'RULE-SET,local,REJECT', 'MATCH,DIRECT']
"#,
    )
    .expect("configuration");
    let mut config = load_from_path(&path).expect("load").config;
    fs::remove_file(&other).expect("take peer offline");
    fs::remove_file(&path).expect("take configuration source offline");
    for (content, targets) in [
        (
            "DOMAIN,a.example\nDOMAIN,b.example\n",
            vec!["DIRECT", "DIRECT", "REJECT", "REJECT", "REJECT", "DIRECT"],
        ),
        ("", vec!["REJECT", "DIRECT"]),
        (
            "DOMAIN,new.example\n",
            vec!["DIRECT", "REJECT", "REJECT", "DIRECT"],
        ),
    ] {
        fs::write(&local, content).expect("change local set");
        let mut prepared = config
            .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
            .expect("prepare");
        let updated = prepared.config.take().expect("changed");
        prepared.publish(|| config = updated).expect("publish");
        assert_eq!(
            config
                .rules
                .iter()
                .map(|rule| rule.target())
                .collect::<Vec<_>>(),
            targets
        );
        assert_eq!(
            config.rule_providers["local"].rule_count,
            content.lines().count()
        );
    }
    fs::write(&local, "GEOIP,PRIVATE\n").expect("classical geo entry");
    let prepared = config
        .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
        .expect("prepare shared geo matcher");
    let updated = prepared.config.as_ref().expect("candidate");
    match (&updated.rules[0], &updated.rules[2]) {
        (
            xudao_rules::Rule::GeoIpSet { matcher: first, .. },
            xudao_rules::Rule::GeoIpSet {
                matcher: second, ..
            },
        ) => assert!(std::sync::Arc::ptr_eq(first, second)),
        _ => panic!("expected both uses to share a compiled GeoIP matcher"),
    }
    fs::write(&local, "DOMAIN,prepared.example\n").expect("candidate");
    let prepared = config
        .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
        .expect("prepare");
    fs::write(&local, "MATCH\n").expect("concurrent file edit");
    assert_eq!(
        prepared
            .publish(|| panic!("stale candidate installed"))
            .expect_err("conflict")
            .code(),
        "provider-cache-conflict"
    );
    assert_eq!(
        config
            .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
            .err()
            .expect("invalid classical entry")
            .code(),
        "provider-candidate-invalid"
    );
}
