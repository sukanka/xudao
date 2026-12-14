use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;

use tempfile::tempdir;
use xudao_config::load_from_path;

#[test]
fn offline_options_reject_a_direct_seed_before_invoking_the_bootstrap_fetcher() {
    use std::cell::Cell;
    use xudao_config::{ConfigError, ConfigLoadOptions, prepare_from_path_with_options};

    let directory = tempdir().unwrap();
    let config = directory.path().join("config.toml");
    let cache = directory.path().join("rules.yaml");
    fs::write(&config, "version = 1\n[inbounds.http]\nlisten = '127.0.0.1:7890'\n[rule-providers.r]\ntype = 'http'\nbehavior = 'domain'\npath = 'rules.yaml'\nurl = 'http://127.0.0.1/rules'\nproxy = 'DIRECT'\n").unwrap();
    let calls = Cell::new(0);
    let bootstrap = |_, _, _| {
        calls.set(calls.get() + 1);
        Ok(b"payload: [example.org]\n".to_vec())
    };
    let prepare = |options| {
        prepare_from_path_with_options(&config, directory.path(), Some(&bootstrap), options)
    };
    let offline = ConfigLoadOptions {
        allow_network: false,
    };
    assert!(matches!(prepare(offline), Err(ConfigError::Unsupported(_))));
    assert_eq!(calls.get(), 0);
    assert!(!cache.exists());
    assert_eq!(
        ConfigLoadOptions::default().allow_network,
        !cfg!(target_os = "android")
    );
    prepare(ConfigLoadOptions {
        allow_network: true,
    })
    .unwrap()
    .publish()
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert!(cache.exists());
    assert!(matches!(prepare(offline), Err(ConfigError::Unsupported(_))));
    assert_eq!(calls.get(), 1);
}

#[test]
fn strict_untagged_seeds_need_a_routed_fetcher_or_cache_in_both_frontends() {
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let url = format!("http://{}/private?token=secret", peer.local_addr().unwrap());
    for (file, kind, text, body) in [
        (
            "config.toml",
            "rule provider",
            format!(
                r#"version = 1
[inbounds.http]
listen = '127.0.0.1:7890'
[dns]
enable = true
strict = true
[rule-providers.remote]
type = 'http'
behavior = 'domain'
path = 'seed.yaml'
url = '{url}'
"#
            ),
            "payload: [example.org]\n",
        ),
        (
            "config.yaml",
            "proxy provider",
            format!(
                "mixed-port: 7890\ndns: {{strict: true}}\nproxy-providers:\n  remote: {{type: http, path: seed.yaml, url: '{url}'}}\nrules: ['MATCH,DIRECT']\n"
            ),
            "proxies: []\n",
        ),
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join(file);
        fs::write(&path, text).unwrap();
        let error = load_from_path(&path).unwrap_err().to_string();
        assert!(error.contains("[dns-strict-provider]"), "{error}");
        assert!(error.contains(kind) && error.contains("remote"), "{error}");
        assert!(!error.contains("private") && !error.contains("secret"));
        assert_eq!(peer.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

        xudao_config::prepare_from_path_with_routes(&path, dir.path(), &|config, route, _, _| {
            assert!(config.dns.strict);
            assert_eq!(route, "DIRECT");
            Ok(body.as_bytes().to_vec())
        })
        .unwrap()
        .publish()
        .unwrap();
        load_from_path(&path).expect("strict mode still accepts the cache without a fetcher");
    }
}

#[test]
fn explicit_selectors_require_seed_caches_and_never_fetch_during_load() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let proxy_cache = directory.path().join("proxy.yaml");
    let rule_cache = directory.path().join("rule.yaml");
    let peer = TcpListener::bind("127.0.0.1:0").expect("bind trap");
    peer.set_nonblocking(true).expect("nonblocking");
    let peer_addr = peer.local_addr().expect("trap address");
    fs::write(
        &config,
        format!(
            r#"
allow-lan: false
mixed-port: 7890
proxy-providers:
  remote:
    type: http
    url: http://{peer_addr}/private-token
    path: proxy.yaml
    proxy: download
rule-providers:
  remote:
    type: http
    behavior: domain
    url: http://{peer_addr}/another-token
    path: rule.yaml
    proxy: DiReCt
proxy-groups:
  - name: download
    type: select
    proxies: [DIRECT]
rules: ['RULE-SET,remote,REJECT']
"#
        ),
    )
    .expect("write config");

    let error = load_from_path(&config)
        .expect_err("missing proxy cache")
        .to_string();
    assert!(error.contains("proxy provider `remote`"), "{error}");
    assert!(error.contains("[provider-route-cache-required]"), "{error}");
    assert!(!error.contains("private-token"));
    assert!(!proxy_cache.exists());
    assert_eq!(
        peer.accept().expect_err("no connection").kind(),
        ErrorKind::WouldBlock
    );

    fs::write(&proxy_cache, "proxies: []\n").expect("seed proxies");
    let error = load_from_path(&config)
        .expect_err("missing rule cache")
        .to_string();
    assert!(error.contains("rule provider `remote`"), "{error}");
    assert!(error.contains("[provider-route-cache-required]"), "{error}");
    assert!(!error.contains("another-token"));
    assert!(!rule_cache.exists());
    assert_eq!(
        peer.accept().expect_err("no connection").kind(),
        ErrorKind::WouldBlock
    );

    fs::write(&rule_cache, "payload: [ads.example]\n").expect("seed rules");
    let loaded = load_from_path(&config).expect("offline load");
    assert_eq!(
        loaded.config.proxy_providers["remote"].proxy.as_deref(),
        Some("download")
    );
    assert_eq!(
        loaded.config.rule_provider_caches["remote"]
            .proxy
            .as_deref(),
        Some("DiReCt")
    );
    assert_eq!(loaded.config.rule_providers["remote"].rule_count, 1);
    assert_eq!(
        peer.accept().expect_err("no connection").kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn rejects_unknown_selectors_and_provider_dependency_cycles_with_cached_nodes() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    for name in ["a", "b"] {
        fs::write(
            directory.path().join(format!("{name}.yaml")),
            format!("proxies: [{{name: node-{name}, type: http, server: 127.0.0.1, port: 80}}]\n"),
        )
        .expect("seed proxies");
    }
    for (a, b, code) in [
        ("unknown", "DIRECT", "provider-route-unknown"),
        ("NODE-A", "DIRECT", "provider-route-cycle"),
        ("nested", "DIRECT", "provider-route-cycle"),
        ("node-b", "node-a", "provider-route-cycle"),
    ] {
        fs::write(
            &config,
            format!(
                r#"
mixed-port: 7890
proxy-providers:
  a: {{type: http, url: http://127.0.0.1:1/a, path: a.yaml, proxy: {a}}}
  b: {{type: http, url: http://127.0.0.1:1/b, path: b.yaml, proxy: {b}}}
proxy-groups:
  - {{name: nested, type: select, proxies: [child]}}
  - {{name: child, type: select, use: [a]}}
rules: ['MATCH,DIRECT']
"#
            ),
        )
        .expect("write config");
        let error = load_from_path(&config)
            .expect_err("invalid selector")
            .to_string();
        assert!(error.contains(code), "{error}");
        assert!(error.contains("proxy provider `a`"), "{error}");
    }
}

#[test]
fn cold_select_bootstrap_rejects_unrooted_provider_cycles() {
    use xudao_config::{Config, prepare_from_path_with_routes};

    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let fetch = |_: &Config, _: &str, _, _| panic!("unavailable selection must not fetch");
    for (default, code) in [
        ("derived", "provider-route-cycle"),
        ("node-a", "provider-route-cycle"),
        ("nested", "provider-route-cycle"),
    ] {
        fs::write(&config, format!(r#"
mixed-port: 7890
proxy-providers:
  a: {{type: http, url: 'http://origin.test/subscription', path: a.yaml, proxy: downloads}}
proxy-groups:
  - {{name: downloads, type: select, proxies: [DIRECT, derived, nested], use: [a], default-selected: {default}}}
  - {{name: derived, type: select, use: [a], empty-fallback: DIRECT}}
  - {{name: nested, type: select, proxies: [derived]}}
rules: ['MATCH,DIRECT']
"#)).expect("write config");
        let error = prepare_from_path_with_routes(&config, directory.path(), &fetch)
            .err()
            .expect("unavailable bootstrap route")
            .to_string();
        assert!(error.contains(code), "{error}");
        assert!(!directory.path().join("a.yaml").exists());
    }
}

#[test]
fn cold_bootstrap_rejects_group_cycles_even_when_unselected() {
    use xudao_config::{Config, prepare_from_path_with_routes};

    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    fs::write(
        &config,
        r#"
mixed-port: 7890
proxy-groups:
  - {name: downloads, type: select, proxies: [DIRECT, nested]}
  - {name: nested, type: select, proxies: [DOWNLOADS]}
rules: ['MATCH,DIRECT']
"#,
    )
    .expect("write config");
    let fetch = |_: &Config, _: &str, _, _| panic!("group cycle has no provider to fetch");
    let error = prepare_from_path_with_routes(&config, directory.path(), &fetch)
        .err()
        .expect("invalid group graph")
        .to_string();
    assert!(error.contains("proxy group cycle involving"), "{error}");
}

#[test]
fn cold_routed_seeds_follow_expanded_selects_through_file_and_staged_members() {
    use std::cell::RefCell;
    use xudao_config::{Config, prepare_from_path_with_routes};

    let directory = tempdir().expect("data directory");
    let base = directory.path();
    let path = base.join("config.yaml");
    fs::write(
        base.join("local.yaml"),
        "proxies: [{name: skip, type: direct}, {name: keep, type: direct}]\n",
    )
    .expect("local nodes");
    fs::write(
        &path,
        r#"
mixed-port: 7890
proxy-providers:
  a: {type: http, url: 'http://origin.test/a', proxy: file-exit, path: a.yaml}
  b: {type: http, url: 'http://origin.test/b', proxy: a-exit, path: b.yaml}
  local: {type: file, path: local.yaml, override: {additional-prefix: 'file-'}}
rule-providers:
  r: {type: http, url: 'http://origin.test/r', proxy: b-exit, path: r.yaml, behavior: domain}
proxy-groups:
  - {name: file-exit, type: select, use: [local], filter: '^file-keep$'}
  - {name: a-exit, type: select, use: [a], empty-fallback: DIRECT}
  - {name: b-exit, type: select, proxies: [DIRECT], use: [b], default-selected: node-b}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
"#,
    )
    .expect("config");
    let calls = RefCell::new(Vec::new());
    let fetch = |config: &Config, outbound: &str, url: url::Url, _| {
        assert!(config.outbounds.contains_key(outbound));
        calls
            .borrow_mut()
            .push((url.path().to_owned(), outbound.to_owned()));
        let body = match url.path() {
            "/a" => "proxies: [{name: node-a, type: direct}]\n",
            "/b" => "proxies: [{name: node-b, type: direct}]\n",
            "/r" => "payload: [blocked.example]\n",
            _ => panic!("unexpected provider"),
        };
        Ok(body.as_bytes().to_vec())
    };
    let prepared = prepare_from_path_with_routes(&path, base, &fetch).expect("load routed seeds");
    let calls = calls.borrow();
    let routes: Vec<_> = calls
        .iter()
        .map(|(path, outbound)| (path.as_str(), outbound.as_str()))
        .collect();
    assert_eq!(
        routes,
        [("/a", "file-keep"), ("/b", "node-a"), ("/r", "node-b")]
    );
    assert_eq!(prepared.loaded.config.rule_providers["r"].rule_count, 1);
    for name in ["a.yaml", "b.yaml", "r.yaml"] {
        assert!(!base.join(name).exists());
    }
}

#[test]
fn deferred_health_selectors_need_an_independent_branch_after_expansion() {
    use xudao_config::{
        Config, ProviderRefreshError, ProviderSource, prepare_from_path_with_routes,
    };

    let directory = tempdir().expect("data directory");
    let base = directory.path();
    let path = base.join("config.yaml");
    let template = r#"
mixed-port: 7890
proxy-providers:
  a: {type: http, url: 'http://origin.test/a', path: a.yaml, proxy: SELECTOR}
  b: {type: http, url: 'http://origin.test/b', path: b.yaml, proxy: PEER}
proxy-groups:
  - {name: auto, type: url-test, use: [MEMBERS], empty-fallback: DIRECT}
rules: ['MATCH,DIRECT']
"#;
    for (selector, peer, members, fetch_peer, expected) in [
        ("auto", "DIRECT", "a", false, Some("provider-route-cycle")),
        ("auto", "auto", "a, b", false, Some("provider-route-cycle")),
        (
            "typo",
            "DIRECT",
            "a, b",
            false,
            Some("provider-route-unknown"),
        ),
        ("auto", "DIRECT", "a, b", false, None),
        ("auto", "DIRECT", "a, b", true, None),
    ] {
        fs::write(
            &path,
            template
                .replace("SELECTOR", selector)
                .replace("PEER", peer)
                .replace("MEMBERS", members),
        )
        .expect("config");
        let fetch = |_: &Config, outbound: &str, url: url::Url, _| {
            assert_eq!((outbound, url.path()), ("DIRECT", "/b"));
            if fetch_peer {
                Ok(
                    b"proxies: [{name: independent, type: http, server: 127.0.0.1, port: 9}]\n"
                        .to_vec(),
                )
            } else {
                Err(ProviderRefreshError::new(
                    "fetch-timeout",
                    "synthetic failure",
                ))
            }
        };
        let result = prepare_from_path_with_routes(&path, base, &fetch);
        if let Some(code) = expected {
            let error = result.err().expect("reject invalid dependency").to_string();
            assert!(error.contains(code), "{error}");
        } else {
            let prepared = result.expect("independent route can recover");
            let source = prepared
                .loaded
                .config
                .provider_source
                .as_ref()
                .expect("provider source");
            assert_eq!(
                source.temporary_group_fallbacks().contains("auto"),
                !fetch_peer
            );
            assert!(source.provider_initialization_pending(ProviderSource::Proxy, "a"));
            assert_eq!(
                source.provider_initial_failure(ProviderSource::Proxy, "a"),
                None
            );
            assert_eq!(
                source.provider_initial_failure(ProviderSource::Proxy, "b"),
                (!fetch_peer).then_some("fetch-timeout")
            );
        }
        assert!(!base.join("a.yaml").exists() && !base.join("b.yaml").exists());
    }
}

#[test]
fn cached_select_dependency_follows_configured_default_after_expansion() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    fs::write(
        directory.path().join("a.yaml"),
        "proxies: [{name: node-a, type: http, server: 127.0.0.1, port: 80}]\n",
    )
    .expect("seed subscription");
    let yaml = r#"
mixed-port: 7890
proxy-providers:
  a: {type: http, url: 'http://origin.test/subscription', path: a.yaml, proxy: downloads}
proxy-groups:
  - {name: downloads, type: select, proxies: [DIRECT], use: [a], default-selected: DEFAULT}
rules: ['MATCH,DIRECT']
"#;
    fs::write(&config, yaml.replace("DEFAULT", "DiReCt")).expect("write safe default");
    load_from_path(&config).expect("unselected provider-backed branch is allowed");
    fs::write(&config, yaml.replace("DEFAULT", "NODE-A"))
        .expect("change to provider-backed default");
    let error = load_from_path(&config)
        .expect_err("reject cyclic default")
        .to_string();
    assert!(error.contains("provider-route-cycle"), "{error}");
}

#[test]
fn native_rule_providers_validate_cached_selectors_and_request_headers() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.toml");
    fs::write(
        directory.path().join("rule.yaml"),
        "payload: [ads.example]\n",
    )
    .expect("seed rules");
    for (kind, selector, extra, error_code) in [
        ("http", "DIRECT", "", None),
        ("http", "missing", "", Some("provider-route-unknown")),
        ("http", " ", "", Some("provider-route-empty")),
        ("file", "DIRECT", "", Some("provider-route-file")),
        (
            "http",
            "DIRECT",
            "header = { Host = 'other.example' }",
            Some("provider-route-header"),
        ),
    ] {
        fs::write(
            &config,
            format!(
                r#"
version = 1
[inbounds.mixed]
listen = '127.0.0.1:7890'

[rule-providers.remote]
type = '{kind}'
behavior = 'domain'
path = 'rule.yaml'
url = 'https://example.invalid/rules'
proxy = '{selector}'
{extra}

[[rules]]
type = 'rule-set'
provider = 'remote'
target = 'REJECT'
"#
            ),
        )
        .expect("write config");
        let loaded = load_from_path(&config);
        if let Some(code) = error_code {
            let error = loaded.expect_err("invalid provider").to_string();
            assert!(error.contains(code), "{error}");
        } else {
            let loaded = loaded.expect("offline native load");
            assert_eq!(
                loaded.config.rule_provider_caches["remote"]
                    .proxy
                    .as_deref(),
                Some(selector)
            );
        }
    }
}

#[test]
fn candidate_validation_serializes_writers_and_rejects_a_stale_prepared_load() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let a = directory.path().join("a.yaml");
    let b = directory.path().join("b.yaml");
    let seed = "proxies: []\n";
    fs::write(&a, seed).expect("seed a");
    fs::write(&b, seed).expect("seed b");
    fs::write(
        &config,
        r#"
mixed-port: 7890
proxy-providers:
  a: {type: http, url: 'http://127.0.0.1:1/a', path: a.yaml, proxy: DIRECT}
  b: {type: http, url: 'http://127.0.0.1:1/b', path: b.yaml, proxy: DIRECT}
rules: ['MATCH,DIRECT']
"#,
    )
    .expect("write config");
    let staged =
        xudao_config::prepare_from_path(&config, directory.path(), None).expect("prepare load");
    let source = staged
        .loaded
        .config
        .provider_source
        .clone()
        .expect("source");
    let bytes = b"proxies: [{name: duplicate, type: http, server: 127.0.0.1, port: 80}]\n";
    let barrier = std::sync::Barrier::new(2);
    let update = |path: &std::path::Path| {
        barrier.wait();
        source.publish_candidate(path, bytes.to_vec(), |_| Ok(()))
    };
    std::thread::scope(|scope| {
        let first = scope.spawn(|| update(&a));
        let second = update(&b);
        let first = first.join().expect("first writer");
        let failure = match (first, second) {
            (Ok(xudao_config::ProviderCacheStatus::Changed), Err(error)) => error,
            (Err(error), Ok(xudao_config::ProviderCacheStatus::Changed)) => error,
            result => panic!("one publication must fail: {result:?}"),
        };
        assert_eq!(failure.code(), "provider-candidate-invalid");
    });
    assert_eq!(
        [a, b]
            .into_iter()
            .filter(|path| fs::read(path).expect("read cache") == bytes)
            .count(),
        1
    );
    let conflict = staged.publish().expect_err("reject stale load");
    assert!(conflict.to_string().contains("provider-cache-conflict"));
    assert!(
        load_from_path(&config)
            .expect("restart from consistent caches")
            .config
            .resolve_outbound("duplicate")
            .is_some()
    );
}

#[test]
fn seed_publication_leaves_a_concurrently_created_cache_intact() {
    let directory = tempdir().expect("data directory");
    let config = directory.path().join("config.yaml");
    let proxy_cache = directory.path().join("proxy.yaml");
    let rule_cache = directory.path().join("rule.yaml");
    fs::write(
        &config,
        r#"
mixed-port: 7890
proxy-providers:
  remote: {type: http, url: 'http://127.0.0.1:1/proxy', path: proxy.yaml, proxy: DIRECT}
rule-providers:
  remote: {type: http, behavior: domain, url: 'http://127.0.0.1:1/rule', path: rule.yaml, proxy: DIRECT}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#,
    )
    .expect("write config");
    let fetch = |url: url::Url, _, _| match url.path() {
        "/proxy" => Ok(b"proxies: []\n".to_vec()),
        "/rule" => Ok(b"payload: [candidate.example]\n".to_vec()),
        _ => panic!("unexpected provider URL"),
    };
    let staged = xudao_config::prepare_from_path(&config, directory.path(), Some(&fetch))
        .expect("prepare both seeds");
    assert!(!proxy_cache.exists() && !rule_cache.exists());
    let concurrent = "payload: [concurrent.example]\n";
    fs::write(&rule_cache, concurrent).expect("create winner's cache");
    let error = staged
        .publish()
        .expect_err("seed conflicts with the existing cache");
    assert!(error.to_string().contains("provider-cache-conflict"));
    assert!(!proxy_cache.exists());
    assert_eq!(
        fs::read_to_string(rule_cache).expect("winner's cache"),
        concurrent
    );
}
