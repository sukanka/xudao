#![cfg(any(target_os = "linux", target_os = "android"))]

use std::ffi::OsStr;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tempfile::tempdir;
use xudao_android::config::{AndroidConfigError, load};
use xudao_config::{
    EbpfConfig, FindProcessMode, GeoSiteData, Mode, ProviderCachePublication, ProviderSource,
    load_from_path,
};
use xudao_core::Engine;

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
max_tcp_connections = 32
interface_name = 'wan0'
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
    assert_eq!(config.max_tcp_connections, Some(32));
    assert_eq!(config.interface_name, None);
    assert_eq!(config.find_process_mode, Some(FindProcessMode::Always));
    assert!(config.dns.enable);
    assert_eq!(
        config.dns.listen,
        Some(SocketAddr::from(([127, 0, 0, 1], 0)))
    );
    assert_eq!(config.rule_providers["ads"].rule_count, 1);
    assert_eq!(config.rules[0].target(), "REJECT");
    for field in [
        "TUN",
        "dns-hijack",
        "inbound",
        "control API",
        "network interface",
    ] {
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
    assert_eq!(linux.max_tcp_connections, Some(32));
    assert_eq!(linux.interface_name.as_deref(), Some("wan0"));
    assert_eq!(linux.dns.listen.unwrap().port(), 1053);
}

#[test]
fn private_mihomo_maps_tcp_limit_before_checking_device_names() {
    let root = tempdir().unwrap();
    let path = root.path().join("private.yaml");
    write_private(
        &path,
        "interface-name: ignored/device\nmax-tcp-connections: 1\nrules: ['MATCH,DIRECT']\n",
    );
    let loaded = load(root.path(), &path, 1500).expect("VpnService selects the interface");
    assert_eq!(loaded.config.interface_name, None);
    assert_eq!(loaded.config.max_tcp_connections, Some(1));
    assert_eq!(loaded.config.ebpf, EbpfConfig::default());
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("network interface"))
    );
}

#[test]
fn private_profile_names_never_grant_global_consent() {
    let root = tempdir().unwrap();
    let approved = "profile-global-0123456789abcdef0123456789abcdef.yml";
    let path = root.path().join(approved);
    write_private(
        &root.path().join("node.yaml"),
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 8080}]\n",
    );
    let nodes = "proxy-providers:\n  nodes: {type: file, path: ./node.yaml}\nproxy-groups: [{name: pick, type: select, use: [nodes]}]\n";
    for (policy, expected) in [
        ("mode: rule\nrules: []", Mode::Rule),
        ("mode: direct", Mode::Direct),
        ("rules: ['MATCH,REJECT']", Mode::Rule),
        ("rules: ['DOMAIN,example.org,pick']", Mode::Rule),
    ] {
        write_private(&path, format!("{nodes}{policy}\n"));
        assert_eq!(
            load(root.path(), &path, 1500).unwrap().config.mode,
            expected
        );
    }
    let nested = root.path().join("nested");
    fs::create_dir(&nested).unwrap();
    for other in [
        path,
        nested.join(approved),
        root.path().join("profile-global-personal.yaml"),
    ] {
        write_private(&other, fs::read(root.path().join("node.yaml")).unwrap());
        assert_eq!(
            load(root.path(), &other, 1500).unwrap().config.mode,
            Mode::Rule
        );
    }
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
        (
            "bad.toml",
            "version = 1\n[general]\nmax_tcp_connections = 1025",
            2,
        ),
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
        (
            "bad.toml",
            "version = 1\n[ebpf]\nenable = false\nlocal_tcp = true",
            10,
        ),
        ("bad.yaml", "ebpf: {enable: true, local_tcp: true}", 10),
        (
            "bad.toml",
            "version = 1\n[ebpf]\nenable = false\ntcp_socket = true",
            10,
        ),
        ("bad.yaml", "ebpf: {enable: false, tcp-socket: true}", 10),
        (
            "bad.toml",
            "version = 1\n[ebpf]\nenable = false\nudp_socket = true",
            10,
        ),
        ("bad.yaml", "ebpf: {enable: false, udp-socket: true}", 10),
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

async fn poll_for_rules(engine: &Engine, count: usize) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(5), async {
        while engine.config().rule_providers["ads"].rule_count != count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("scheduled refresh of the pinned file");
}

#[tokio::test]
async fn embedded_provider_worker_follows_the_private_root_across_directory_changes() {
    let sandbox = tempdir().unwrap();
    let root = sandbox.path().join("app");
    let moved = sandbox.path().join("moved");
    fs::create_dir_all(root.join("data")).unwrap();
    let path = root.join("config.yaml");
    write_private(
        &path,
        r#"
rule-providers:
  ads: {type: file, behavior: domain, format: text, path: data/rules, interval: 60}
rules: ['RULE-SET,ads,REJECT', 'MATCH,DIRECT']
"#,
    );
    write_private(&root.join("data/rules"), "one.example\n");
    let engine = Arc::new(Engine::new(load(&root, &path, 1500).unwrap().config).unwrap());
    #[cfg(target_os = "android")]
    {
        assert!(matches!(
            Arc::clone(&engine).start_embedded().await,
            Err(xudao_core::CoreError::Protect(_))
        ));
        xudao_android::protect::install_protect_fd(
            xudao_android::protect::android_protector(),
            |_| false,
        )
        .unwrap();
    }
    let mut server = Arc::clone(&engine).start_embedded().await.unwrap();
    assert!(server.addresses().is_empty());

    fs::rename(&root, &moved).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    write_private(&root.join("data/rules"), "decoy.example\n");
    let rules = moved.join("data/rules");
    write_private(&rules, "one.example\ntwo.example\n");
    poll_for_rules(&engine, 2).await;
    write_private(&rules, "one.example\ntwo.example\nthree.example\n");
    poll_for_rules(&engine, 3).await;

    let snapshot = engine.config();
    fs::rename(moved.join("data"), moved.join("saved")).unwrap();
    symlink(root.join("data"), moved.join("data")).unwrap();
    assert!(
        engine
            .refresh_provider(ProviderSource::Rule, "ads")
            .await
            .is_err()
    );
    fs::remove_file(moved.join("data")).unwrap();
    fs::rename(moved.join("saved"), moved.join("data")).unwrap();
    fs::remove_file(&rules).unwrap();
    symlink(root.join("data/rules"), &rules).unwrap();
    assert!(
        engine
            .refresh_provider(ProviderSource::Rule, "ads")
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&snapshot, &engine.config()));
    fs::remove_file(&rules).unwrap();
    write_private(&rules, "recovered.example\n");
    engine
        .refresh_provider(ProviderSource::Rule, "ads")
        .await
        .unwrap();
    assert_eq!(engine.config().rule_providers["ads"].rule_count, 1);
    assert!(engine.config().inbounds.is_empty());
    let reload = || {
        load(&moved, &moved.join("config.yaml"), 1500)
            .unwrap()
            .config
    };
    server.reload(reload()).unwrap();
    #[cfg(target_os = "android")]
    {
        xudao_android::protect::android_protector().revoke();
        let snapshot = engine.config();
        assert!(matches!(
            server.reload(reload()),
            Err(xudao_core::CoreError::Protect(_))
        ));
        assert!(Arc::ptr_eq(&snapshot, &engine.config()));
    }
    server.shutdown();
}

// The Linux host can receive a real DIRECT health probe as a positive control.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn private_reload_validates_before_health_or_provider_networking() {
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;
    use xudao_core::CoreError;

    let root = tempdir().unwrap();
    let path = root.path().join("vpn.yaml");
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", origin.local_addr().unwrap());
    let eager = format!(
        "proxy-groups:\n  - {{name: eager, type: url-test, proxies: [DIRECT], url: '{url}', lazy: false}}\n"
    );
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let nameserver = format!("'udp://{}'", upstream.local_addr().unwrap());
    let profile = |answer: &str, servers: &str| {
        format!(
            "dns: {{enable: true, nameserver: [{servers}], use-hosts: true, use-system-hosts: false}}\nhosts: {{vpn.test: {answer}}}\nrules: ['MATCH,DIRECT']\n"
        )
    };
    let initial = profile("192.0.2.1", &nameserver);
    let next = profile("192.0.2.2", &nameserver) + &eager;
    let invalid = profile("192.0.2.2", &format!("{nameserver}, 'udp://127.0.0.1:0'")) + &eager;
    let read = || load(root.path(), &path, 1500);
    write_private(&path, &invalid);
    assert!(matches!(
        Engine::new(read().unwrap().config),
        Err(CoreError::Dns { .. })
    ));
    write_private(&path, initial);
    let engine = Arc::new(Engine::new(read().unwrap().config).unwrap());
    let mut server = Arc::clone(&engine).start_embedded().await.unwrap();
    let dns = server.addresses()[0].1;
    let query = || async {
        let client = xudao_dns::Resolver::new(xudao_dns::ResolverOptions {
            nameservers: vec![dns.to_string()],
            ipv6: false,
            ..Default::default()
        })
        .unwrap();
        timeout(Duration::from_secs(2), client.resolve_direct("vpn.test"))
            .await
            .unwrap()
            .unwrap()
    };
    let snapshot = engine.config();
    write_private(&path, &invalid);
    assert!(matches!(
        server.reload(read().unwrap().config),
        Err(CoreError::Dns { .. })
    ));

    let cache = root.path().join("rules.txt");
    write_private(
        &path,
        format!(
            "{next}rule-providers:\n  sub: {{type: http, path: rules.txt, behavior: domain, format: text, proxy: DIRECT, url: '{url}'}}\n"
        ),
    );
    for seeded in [false, true] {
        if seeded {
            write_private(&cache, "old.example\n");
        }
        assert_eq!(read().unwrap_err(), AndroidConfigError::Unsupported);
        assert_eq!(
            fs::read_to_string(&cache).ok().as_deref(),
            seeded.then_some("old.example\n")
        );
    }

    // Fail at the publication barrier after the resolver and health plans were built.
    write_private(
        &path,
        format!(
            "{next}rule-providers:\n  sub: {{type: file, path: rules.txt, behavior: domain, format: text}}\n"
        ),
    );
    let stale = read().unwrap().config;
    write_private(&cache, "new.example\n");
    assert!(matches!(server.reload(stale), Err(CoreError::Config(_))));
    assert!(Arc::ptr_eq(&snapshot, &engine.config()));
    assert_eq!(query().await, [std::net::Ipv4Addr::new(192, 0, 2, 1)]);
    assert!(
        timeout(Duration::from_millis(150), origin.accept())
            .await
            .is_err()
    );

    assert_eq!(
        upstream.recv_from(&mut [0; 512]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    server.reload(read().unwrap().config).unwrap();
    assert_eq!(server.addresses()[0].1, dns);
    assert_eq!(query().await, [std::net::Ipv4Addr::new(192, 0, 2, 2)]);
    timeout(Duration::from_secs(5), async {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut prefix = [0; 11];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"GET /check ");
    })
    .await
    .expect("accepted reload starts the configured probe");
    server.shutdown();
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
