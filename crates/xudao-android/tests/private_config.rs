#![cfg(any(target_os = "linux", target_os = "android"))]

use std::ffi::OsStr;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

use tempfile::tempdir;
use xudao_android::config::{AndroidConfigError, load};
use xudao_config::{
    EbpfConfig, FindProcessMode, GeoSiteData, ProviderCachePublication, ProviderSource,
    load_from_path,
};

fn write_private(path: &Path, bytes: impl AsRef<[u8]>) {
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes.as_ref())
        .unwrap();
}

fn rule_config(path: &str) -> String {
    format!(
        "version = 1\n[rule-providers.ads]\ntype = 'file'\nbehavior = 'domain'\npath = '{path}'\n[[rules]]\ntype = 'rule-set'\nprovider = 'ads'\ntarget = 'REJECT'\n"
    )
}

#[test]
fn native_config_uses_vpn_topology_and_expands_local_rules() {
    let root = tempdir().unwrap();
    let configs = root.path().join("profiles");
    fs::create_dir(&configs).unwrap();
    let path = configs.join("active.toml");
    write_private(&configs.join("ads.yaml"), "payload: [ad.example]\n");
    let text = rule_config("./ads.yaml")
        + r#"
[general]
find_process_mode = 'always'
[inbounds.capture]
listen = '0.0.0.0:5000'
transparent = true
[api]
listen = '127.0.0.1:9090'
[tun]
enable = true
device = 'tun0'
stack = 'system'
auto_route = true
auto_redirect = true
strict_route = true
auto_detect_interface = false
dns_hijack = ['tcp://any:53']
[dns]
enable = true
listen = '0.0.0.0:1053'
"#;
    write_private(&path, text);
    let loaded = load(root.path(), &path, 1500).unwrap();
    let config = &loaded.config;
    let tun = config.tun.as_ref().unwrap();
    assert!(!tun.enable);
    assert_eq!(tun.mtu, Some(1500));
    assert_eq!(tun.device.as_deref(), Some("tun0"));
    assert_eq!(tun.strict_route, Some(true));
    assert_eq!(tun.dns_hijack, ["tcp://any:53"]);
    assert!(config.inbounds.is_empty() && config.api.is_none() && config.routing_mark.is_none());
    assert_eq!(config.ebpf, EbpfConfig::default());
    assert_eq!(config.find_process_mode, Some(FindProcessMode::Always));
    assert!(config.dns.enable);
    assert_eq!(
        config.dns.listen,
        Some(SocketAddr::from(([127, 0, 0, 1], 0)))
    );
    assert_eq!(config.rule_providers["ads"].rule_count, 1);
    assert_eq!(config.rules[0].target(), "REJECT");
    for field in ["TUN", "dns-hijack", "inbound", "control API"] {
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains(field))
        );
    }

    let linux = load_from_path(&path).unwrap().config;
    assert!(linux.tun.unwrap().enable && linux.inbounds[0].transparent);
    assert!(linux.api.is_some());
    assert_eq!(linux.dns.listen.unwrap().port(), 1053);
}

#[test]
fn mihomo_without_listeners_expands_private_proxy_and_rule_providers() {
    let root = tempdir().unwrap();
    let path = root.path().join("config.yml");
    write_private(
        &root.path().join("node.yaml"),
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 8080}]\n",
    );
    write_private(&root.path().join("domains"), "example.org\n");
    write_private(
        &path,
        r#"
proxy-providers:
  nodes: {type: file, path: ./node.yaml}
rule-providers:
  ads: {type: file, behavior: domain, format: text, path: domains}
proxy-groups:
  - {name: chosen, type: select, use: [nodes]}
rules: ['RULE-SET,ads,chosen', 'MATCH,DIRECT']
tun: {mtu: 1450}
dns: {enable: false, listen: '[::]:0'}
"#,
    );
    let config = load(root.path(), &path, 1450).unwrap().config;
    assert!(config.inbounds.is_empty());
    assert!(!config.dns.enable);
    assert_eq!(
        config.dns.listen,
        Some(SocketAddr::from(([127, 0, 0, 1], 0)))
    );
    assert_eq!(config.tun.as_ref().unwrap().mtu, Some(1450));
    assert!(config.outbounds.contains_key("local"));
    assert_eq!(config.groups["chosen"].members, ["local"]);
    assert_eq!(config.rule_providers["ads"].rule_count, 1);
    assert_eq!(config.rules[0].target(), "chosen");
    write_private(
        &root.path().join("node.yaml"),
        "proxies: [{name: replacement, type: http, server: 127.0.0.1, port: 8080}]\n",
    );
    let refreshed = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "nodes", None)
        .unwrap()
        .config
        .unwrap();
    assert_eq!(refreshed.groups["chosen"].members, ["replacement"]);
    assert!(refreshed.inbounds.is_empty());
    assert!(load_from_path(&path).is_err());

    write_private(
        &path,
        "mixed-port: 7890\ndns: {listen: '127.0.0.1:0'}\nrules: ['MATCH,DIRECT']\n",
    );
    assert!(
        load(root.path(), &path, 1500)
            .unwrap()
            .config
            .inbounds
            .is_empty()
    );
    assert!(load_from_path(&path).is_err());
}

#[test]
fn remote_definitions_never_contact_the_loopback_origin_or_create_a_cache() {
    let trap = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("http://{}/private-token", trap.local_addr().unwrap());
    let root = tempdir().unwrap();
    let local = root.path().join("local.yaml");
    write_private(
        &root.path().join("nodes"),
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 80}]\n",
    );
    write_private(
        &local,
        format!(
            "proxy-providers:\n  p: {{type: file, path: nodes, health-check: {{enable: true, url: '{url}'}}}}\nproxy-groups:\n  - {{name: automatic, type: url-test, use: [p], url: '{url}'}}\nrules: ['MATCH,automatic']\n"
        ),
    );
    assert!(load(root.path(), &local, 1500).is_ok());
    assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

    let cache = root.path().join("seed");
    for seeded in [false, true] {
        if seeded {
            write_private(&cache, "payload: [ad.example]\nproxies: []\n");
        }
        for kind in ["HtTp", "file"] {
            for (extension, text) in [
                (
                    "toml",
                    format!(
                        "version = 1\n[rule-providers.ads]\ntype = '{kind}'\nurl = '{url}'\npath = 'seed'\nbehavior = 'domain'\n"
                    ),
                ),
                (
                    "toml",
                    format!(
                        "version = 1\n[proxy-providers.nodes]\ntype = '{kind}'\nurl = '{url}'\npath = 'seed'\n"
                    ),
                ),
                (
                    "yaml",
                    format!(
                        "proxy-providers:\n  nodes: {{type: {kind}, url: '{url}', path: seed}}\n"
                    ),
                ),
                (
                    "yaml",
                    format!(
                        "rule-providers:\n  ads: {{type: {kind}, behavior: domain, path: seed, url: '{url}'}}\n"
                    ),
                ),
            ] {
                let path = root.path().join(format!("config.{extension}"));
                // Give the standalone loader a valid listener too, so either legacy
                // cache-miss path would reach the listening origin if invoked.
                let text = if extension == "toml" {
                    text + "\n[inbounds.http]\nlisten = '127.0.0.1:7890'\n"
                } else {
                    text + "mixed-port: 7890\n"
                };
                write_private(&path, text);
                let result = load(root.path(), &path, 1500);
                assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                let error = result.unwrap_err();
                assert_eq!(error.code(), 10);
                assert!(!error.to_string().contains("private-token"));
                assert_eq!(cache.exists(), seeded);
            }
        }
    }
}

#[test]
fn reports_stable_argument_config_and_unsupported_errors() {
    let root = tempdir().unwrap();
    let path = root.path().join("config.toml");
    write_private(&path, "version = 1\n");
    for mtu in [-1, 0, 575, 65536] {
        assert_eq!(load(root.path(), &path, mtu).unwrap_err().code(), 1);
    }
    for invalid in [
        Path::new("config.toml").to_owned(),
        root.path().join("a".repeat(4096)),
        root.path().join(OsStr::from_bytes(b"a\xff.toml")),
        root.path().join("bad\0.toml"),
    ] {
        assert_eq!(load(root.path(), &invalid, 1500).unwrap_err().code(), 1);
    }
    for (name, text, code) in [
        ("bad.toml", "secret = 'do-not-log'???", 2),
        ("bad.yaml", "rules: ['MATCH,unknown-target']", 2),
        ("bad.toml", "version = 1\n[tun]\nmtu = 1400", 2),
        ("bad.yaml", "tun: {mtu: 1400}", 2),
        ("bad.yaml", "routing-mark: 0", 10),
        ("bad.toml", "version = 1\n[general]\nrouting_mark = 42", 10),
        (
            "bad.yaml",
            "tun: {enable: false, route-exclude-address: ['10.0.0.0/8']}",
            10,
        ),
        (
            "bad.toml",
            "version = 1\n[tun]\nroute_exclude_address = ['2001:db8::/32']",
            10,
        ),
        (
            "bad.toml",
            "version = 1\n[tun]\nroute-exclude-address = ['192.0.2.0/24']",
            10,
        ),
        ("bad.yaml", "tun: {route-address-set: [selected]}", 10),
        ("bad.toml", "version = 1\n[ebpf]\nenable = true", 10),
    ] {
        let path = root.path().join(name);
        write_private(&path, text);
        let error = load(root.path(), &path, 1500).unwrap_err();
        assert_eq!(error.code(), code, "{text}");
        assert!(!format!("{error:?} {error}").contains("do-not-log"));
    }
}

#[test]
fn main_file_requires_private_regular_data_below_the_independent_root() {
    let sandbox = tempdir().unwrap();
    let root = sandbox.path().join("app");
    fs::create_dir(&root).unwrap();
    let file = root.join("config.toml");
    write_private(&file, "version = 1\n");
    let outside = sandbox.path().join("config.toml");
    write_private(&outside, "version = 1\n");
    symlink(&file, root.join("link.toml")).unwrap();
    symlink(&root, root.join("alias")).unwrap();
    let root_alias = sandbox.path().join("alias");
    symlink(&root, &root_alias).unwrap();
    let directory = root.join("directory.toml");
    fs::create_dir(&directory).unwrap();
    let fifo = root.join("pipe.toml");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    for path in [
        outside,
        root.join("../config.toml"),
        root.join("link.toml"),
        root.join("alias/config.toml"),
        root.join("missing.toml"),
        directory,
        fifo,
    ] {
        assert_eq!(
            load(&root, &path, 1500).unwrap_err(),
            AndroidConfigError::Config
        );
    }
    assert_eq!(
        load(&root_alias, &root_alias.join("config.toml"), 1500)
            .unwrap_err()
            .code(),
        2
    );
    fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
    assert_eq!(load(&root, &file, 1500).unwrap_err().code(), 2);
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    write_private(&file, [0xff]);
    assert_eq!(load(&root, &file, 1500).unwrap_err().code(), 2);
    let limit = 4 * 1024 * 1024;
    let mut bytes = vec![b' '; limit];
    bytes[..12].copy_from_slice(b"version = 1\n");
    write_private(&file, bytes);
    assert!(load(&root, &file, 1500).is_ok());
    OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(limit as u64 + 1)
        .unwrap();
    assert_eq!(load(&root, &file, 1500).unwrap_err().code(), 2);
}

#[test]
fn providers_are_confined_even_when_no_rule_references_them() {
    let sandbox = tempdir().unwrap();
    let root = sandbox.path().join("app");
    let outside = sandbox.path().join("app-copy");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    let rules = root.join("rules");
    write_private(&rules, "payload: [private.example]\n");
    write_private(&outside.join("rules"), "payload: [outside.example]\n");
    symlink(&outside, root.join("dir-link")).unwrap();
    symlink(&rules, root.join("file-link")).unwrap();
    let writable = root.join("shared");
    fs::create_dir(&writable).unwrap();
    write_private(&writable.join("rules"), "payload: [private.example]\n");
    fs::set_permissions(&writable, Permissions::from_mode(0o777)).unwrap();
    let path = root.join("config.yaml");
    let set_provider = |provider: &str| {
        write_private(
            &path,
            format!(
                "rule-providers:\n  unused: {{type: file, behavior: domain, path: '{provider}'}}\nrules: ['MATCH,DIRECT']\n"
            ),
        )
    };
    for provider in [
        outside.join("rules").to_str().unwrap(),
        "../app-copy/rules",
        "dir-link/rules",
        "file-link",
        "shared/rules",
    ] {
        set_provider(provider);
        assert_eq!(load(&root, &path, 1500).unwrap_err().code(), 2);
    }
    for accepted in ["rules", rules.to_str().unwrap()] {
        set_provider(accepted);
        assert!(load(&root, &path, 1500).is_ok());
    }
    fs::set_permissions(&rules, Permissions::from_mode(0o604)).unwrap();
    assert_eq!(load(&root, &path, 1500).unwrap_err().code(), 2);
    fs::set_permissions(&rules, Permissions::from_mode(0o600)).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&rules)
        .unwrap()
        .set_len(xudao_config::MAX_PROVIDER_BYTES + 1)
        .unwrap();
    assert_eq!(load(&root, &path, 1500).unwrap_err().code(), 2);
}

#[test]
fn local_refresh_stays_anchored_after_root_rename_and_rechecks_each_leaf() {
    let sandbox = tempdir().unwrap();
    let root = sandbox.path().join("app");
    let renamed = sandbox.path().join("moved");
    fs::create_dir(&root).unwrap();
    write_private(&root.join("rules"), "payload: [old.example]\n");
    let path = root.join("config.toml");
    write_private(&path, rule_config("rules"));
    let config = load(&root, &path, 1500).unwrap().config;
    fs::rename(&root, &renamed).unwrap();
    fs::create_dir(&root).unwrap();
    write_private(&root.join("rules"), "invalid provider");
    let source = config.provider_source.as_deref();
    drop(ProviderCachePublication::for_loaded(source).unwrap());
    let update =
        || config.prepare_provider_update(&config.rules, ProviderSource::Rule, "ads", None);
    write_private(
        &renamed.join("rules"),
        "payload: [one.example, two.example]\n",
    );
    let next = update().unwrap().config.unwrap();
    assert_eq!(next.rule_providers["ads"].rule_count, 2);
    assert!(next.inbounds.is_empty());
    fs::remove_file(renamed.join("rules")).unwrap();
    symlink(root.join("rules"), renamed.join("rules")).unwrap();
    assert!(update().is_err());
    assert!(ProviderCachePublication::for_loaded(source).is_err());
}

#[test]
fn geo_discovery_keeps_the_checked_inode_for_later_dns_loading() {
    let root = tempdir().unwrap();
    let db = root.path().join("GeoSite.dat");
    // An empty protobuf is a valid empty GeoSiteList.
    write_private(&db, []);
    let path = root.path().join("config.toml");
    write_private(&path, "version = 1\n");
    let snapshot = load(root.path(), &path, 1500).unwrap().config;
    fs::remove_file(&db).unwrap();
    write_private(&root.path().join("invalid"), [0xff]);
    symlink(root.path().join("invalid"), &db).unwrap();
    assert!(GeoSiteData::load(snapshot.geosite_path.as_deref().unwrap()).is_ok());
    assert_eq!(load(root.path(), &path, 1500).unwrap_err().code(), 2);
}
