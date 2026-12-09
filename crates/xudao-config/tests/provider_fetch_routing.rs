use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;

use tempfile::tempdir;
use xudao_config::load_from_path;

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
