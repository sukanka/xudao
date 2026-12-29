#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const RULES: &[u8] = b"payload: [example.org]\n";
const GEOSITE: &[u8] = include_bytes!("../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");

// Include directories and inode change times to catch temporary files and same-byte rewrites.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u64, i64, i64)> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let meta = path.metadata().unwrap();
        if meta.is_dir() {
            pending.extend(path.read_dir().unwrap().map(|entry| entry.unwrap().path()));
        }
        entries.insert(path, (meta.ino(), meta.ctime(), meta.ctime_nsec()));
    }
    entries
}

struct Fixture {
    root: tempfile::TempDir,
    data: PathBuf,
    config: PathBuf,
    origin: TcpListener,
    log_filter: Option<&'static str>,
}

impl Fixture {
    fn new(file: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let config = root.path().join(file);
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        Self {
            root,
            data,
            config,
            origin,
            log_filter: None,
        }
    }

    fn write(&self, text: &str) {
        let address = self.origin.local_addr().unwrap();
        fs::write(&self.config, text.replace("ORIGIN", &address.to_string())).unwrap();
    }

    fn check(&self, flags: &[&str], error: Option<&str>) -> String {
        self.invoke("check", flags, error)
    }

    fn invoke(&self, action: &str, flags: &[&str], error: Option<&str>) -> String {
        let before = flags
            .contains(&"--offline")
            .then(|| snapshot(self.root.path()));
        let mut command = Command::new(env!("CARGO_BIN_EXE_xudao"));
        command.env_clear().current_dir(self.root.path());
        if let Some(filter) = self.log_filter {
            command.env("RUST_LOG", filter);
        }
        let output = command
            .arg(action)
            .args(flags)
            .arg("-d")
            .arg(&self.data)
            .arg("-f")
            .arg(&self.config)
            .output()
            .unwrap();
        if let Some(before) = before {
            assert_eq!(
                self.origin.accept().unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(snapshot(self.root.path()), before);
        }
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stdout.contains("sensitive-") && !stderr.contains("sensitive-"));
        if flags.contains(&"--summary") && error.is_none() {
            assert!(stderr.contains(" check  rules="), "{stderr}");
            assert!(!stdout.contains(" check  rules="), "{stdout}");
        }
        assert_eq!(output.status.success(), error.is_none(), "{stdout}{stderr}");
        if let Some(error) = error {
            assert!(stderr.contains(error), "{stderr}");
            assert!(!stdout.contains("configuration is valid"));
        } else {
            assert!(
                stdout.contains("configuration is valid"),
                "{stdout}{stderr}"
            );
        }
        format!("{stdout}{stderr}")
    }

    fn online_with_downloads(&self, flags: &[&str], error: Option<&str>) {
        thread::scope(|scope| {
            let child = scope.spawn(|| self.check(flags, error));
            let mut requests = Vec::new();
            while !child.is_finished() {
                let mut stream = match self.origin.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut lines = BufReader::new(&stream).lines();
                let request = lines.next().unwrap().unwrap();
                let body = if request.starts_with("GET /rules?") {
                    requests.push("rules");
                    RULES
                } else {
                    assert!(request.starts_with("GET /geo?"));
                    requests.push("geo");
                    GEOSITE
                };
                while !lines.next().unwrap().unwrap().is_empty() {}
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(body).unwrap();
            }
            child.join().unwrap();
            assert_eq!(requests, ["rules", "geo"]);
        });
    }
}

#[test]
fn offline_checks_routed_and_direct_providers_without_fetching_or_deferring() {
    let fixture = Fixture::new("config.yaml");
    let yaml = r#"
mixed-port: 7890
profile: {store-selected: true, store-fake-ip: true}
proxy-providers:
  sub:
    type: http
    url: 'http://ORIGIN/sub?token=sensitive-url'
    header: {Authorization: 'Bearer sensitive-header'}
    proxy: download
    path: sub.yaml
proxy-groups:
  - {name: download, type: select, proxies: [DIRECT]}
  - {name: manual, type: select, use: [sub]}
rule-providers:
  ads: {type: http, behavior: domain, url: 'http://ORIGIN/rules?sensitive-url', path: ads.yaml}
rules: ['RULE-SET,ads,REJECT', 'MATCH,manual']
"#;
    fixture.write(yaml);
    let error = fixture.check(&["--offline"], Some("[provider-cache-missing]"));
    assert!(error.contains("sub.yaml"));
    fs::create_dir(&fixture.data).unwrap();
    let cache = fixture.data.join("sub.yaml");
    fs::write(
        &cache,
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 80}]\n",
    )
    .unwrap();
    let error = fixture.check(&["--offline"], Some("[provider-cache-missing]"));
    assert!(error.contains("ads.yaml"));
    fs::write(fixture.data.join("ads.yaml"), RULES).unwrap();
    fixture.check(&["--offline", "--strict"], None);
    fixture.write(&yaml.replace("proxy: download", "proxy: unknown"));
    fixture.check(&["--offline"], Some("[provider-route-unknown]"));
    fixture.write(yaml);
    for (body, expected) in [
        ("payload: sensitive-body", "failed to parse"),
        (
            "payload: [https://example.invalid/sensitive-body]",
            "entry 1",
        ),
    ] {
        fs::write(fixture.data.join("ads.yaml"), body).unwrap();
        fixture.check(&["--offline"], Some(expected));
    }
    fs::write(cache, "proxies: sensitive-invalid-body\n").unwrap();
    fixture.check(&["--offline"], Some("failed to parse provider document"));
}

#[test]
fn check_and_startup_parse_errors_do_not_echo_malformed_request_headers() {
    let yaml = Fixture::new("config.yaml");
    yaml.write("mixed-port: 7890\nrule-providers:\n  ads: {type: http, behavior: domain, path: ads.yaml, header: sensitive-header}\n");
    let toml = Fixture::new("config.toml");
    toml.write("version = 1\n[rule-providers.ads]\ntype = 'http'\nbehavior = 'domain'\npath = 'ads.yaml'\nheader = 'sensitive-header'\n");
    for (fixture, location) in [(&yaml, "at line 3, column"), (&toml, "at byte offset")] {
        for (action, flags) in [
            ("run", &[][..]),
            ("check", &[]),
            ("check", &["--offline"]),
            ("check", &["--strict"]),
        ] {
            let log = fixture.invoke(action, flags, Some("[config-parse]"));
            assert!(log.contains(location), "{log}");
        }
    }
}

#[test]
fn offline_toml_reads_files_and_selected_profile_from_the_data_directory() {
    let fixture = Fixture::new("config.toml");
    fixture.write(
        r#"
version = 1
[profile]
store_selected = true
store_fake_ip = true
[dns]
enable = true
listen = '127.0.0.1:1053'
mode = 'fake-ip'
fake_ip_range = '198.18.0.0/24'
[inbounds.mixed]
listen = '127.0.0.1:7890'
[rule-providers.local]
type = 'file'
behavior = 'domain'
path = 'local.yaml'
[rule-providers.remote]
type = 'http'
behavior = 'domain'
url = 'http://ORIGIN/rules?sensitive-url'
path = 'remote.yaml'
proxy = 'DIRECT'
[[rules]]
type = 'rule-set'
provider = 'local'
target = 'REJECT'
[[rules]]
type = 'match'
target = 'DIRECT'
"#,
    );
    fs::create_dir(&fixture.data).unwrap();
    fixture.check(&["--offline"], Some("[provider-cache-missing]"));
    fs::write(fixture.data.join("remote.yaml"), RULES).unwrap();
    fixture.check(&["--offline"], Some("local.yaml"));
    fs::write(fixture.data.join("local.yaml"), RULES).unwrap();
    let profile = fixture.data.join("profile");
    fs::create_dir(&profile).unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
    let selected = profile.join("selected.json");
    fs::write(&selected, "sensitive-profile").unwrap();
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o600)).unwrap();
    fixture.check(&["--offline"], None);
    fixture.check(
        &["--strict", "--offline"],
        Some("[profile-selected-invalid]"),
    );
    fs::write(selected, r#"{"version":1,"data":[["obsolete","DIRECT"]]}"#).unwrap();
    let fake_ip = profile.join("fake-ip.json");
    fs::write(&fake_ip, "sensitive-snapshot").unwrap();
    fs::set_permissions(fake_ip, fs::Permissions::from_mode(0o600)).unwrap();
    // Engine restoration logs are outside the loaded configuration warning list.
    let log = fixture.check(&["--strict", "--offline"], None);
    assert!(log.contains("[profile-selected-stale]"), "{log}");
    assert!(log.contains("[profile-fake-ip-invalid]"), "{log}");
}

#[test]
fn strict_reports_each_warning_despite_log_filters_and_remains_opt_in() {
    let mut fixture = Fixture::new("config.yaml");
    let yaml = "mixed-port: 7890\nlog-level: error\nrules: ['MATCH,DIRECT']\n";
    fixture.write(&format!("{yaml}routing-mark: 7\ndns: {{enable: false, respect-rules: true}}\nunknown-key: sensitive-value\nsecret: sensitive-controller\n"));
    fixture.check(&[], None);
    fixture.check(&["--offline"], None);
    for (flags, filter) in [
        (&["--strict"][..], Some("off")),
        (&["--offline", "--strict"], None),
    ] {
        fixture.log_filter = filter;
        let log = fixture.check(flags, Some("[config-warnings]"));
        assert!(!log.contains("respect-rules"), "{log}");
        for key in ["routing-mark", "unknown-key", "external-controller"] {
            assert_eq!(log.matches(key).count(), 1, "{log}");
        }
    }
    fixture.write(&format!(
        "{yaml}dns: {{listen: '127.0.0.1:1053', respect-rules: true}}\n"
    ));
    fixture.check(&["--strict"], None);
    fixture.check(&["--strict", "--offline"], None);
}

#[test]
fn wildcard_controller_without_a_secret_warns_once_and_fails_strict_checks() {
    let fixture = Fixture::new("config.yaml");
    let yaml = "mixed-port: 7890\nexternal-controller: ':9090'\nrules: ['MATCH,DIRECT']\n";
    let modes = [
        (&[][..], None),
        (&["--offline"], None),
        (&["--strict"], Some("[config-warnings]")),
        (&["--offline", "--strict"], Some("[config-warnings]")),
    ];
    fixture.write(yaml);
    for (flags, error) in modes {
        let log = fixture.check(flags, error);
        assert_eq!(log.matches("[api-secret-blank]").count(), 1, "{log}");
        assert_eq!(fs::read_to_string(&fixture.config).unwrap(), yaml);
    }

    fixture.write(&format!("{yaml}secret: sensitive-controller\n"));
    for (flags, _) in modes {
        let log = fixture.check(flags, None);
        assert!(!log.contains("[api-secret-blank]"), "{log}");
    }
}

#[test]
fn offline_routing_requires_only_external_geo_data() {
    let fixture = Fixture::new("config.yaml");
    let yaml = r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geox-url: {geoip: 'http://ORIGIN/ip?sensitive-source', geosite: 'http://ORIGIN/geo?sensitive-source'}
rules: ['GEOIP,PRIVATE,REJECT', 'MATCH,DIRECT']
"#;
    fixture.write(yaml);
    fixture.check(&["--offline", "--strict"], None);
    for (rule, missing) in [
        ("GEOIP,ZZ", "GeoIP.dat"),
        ("GEOSITE,GEOSITE-TEST", "GeoSite.dat"),
    ] {
        fixture.write(&yaml.replace("GEOIP,PRIVATE", rule));
        fixture.check(&["--offline"], Some(missing));
    }
}

#[test]
fn strict_drops_downloads_and_offline_requires_matching_geo_even_for_dns_only() {
    let fixture = Fixture::new("config.yaml");
    let yaml = r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geox-url: {geosite: 'http://ORIGIN/geo?sensitive-source'}
dns:
  listen: '127.0.0.1:1053'
  nameserver-policy: {'geosite:GEOSITE-TEST': 127.0.0.1}
rule-providers:
  ads: {type: http, behavior: domain, url: 'http://ORIGIN/rules?sensitive-url', path: ads.yaml}
rules: ['RULE-SET,ads,REJECT', 'MATCH,DIRECT']
"#;
    fixture.write(&format!("{yaml}routing-mark: 7\n"));
    fixture.online_with_downloads(&["--strict"], Some("routing-mark"));
    let rules = fixture.data.join("ads.yaml");
    let geo = fixture.data.join(".xudao-geo");
    assert!(!rules.exists() && !geo.join("databases.v1").exists() && !geo.join(".staged").exists());
    fixture.write(yaml);
    fs::write(&rules, RULES).unwrap();
    fixture.check(&["--offline"], Some("[geo-cache-missing]"));
    fs::remove_file(&rules).unwrap();
    fixture.online_with_downloads(&[], None);
    assert_eq!(fs::read(rules).unwrap(), RULES);
    assert!(geo.join("databases.v1").is_file());
    fixture.check(&["--offline", "--strict"], None);
    fixture.write(&yaml.replace("sensitive-source", "sensitive-new-source"));
    fixture.check(&["--offline"], Some("[geo-cache-missing]"));
    fs::write(fixture.data.join("GeoSite.dat"), GEOSITE).unwrap();
    fixture.check(&["--offline", "--strict"], None);
}

#[test]
fn offline_strict_composes_toml_include_and_rejects_changed_yaml_warning() {
    let fixture = Fixture::new("xudao.toml");
    let include = fixture.root.path().join("mihomo.yaml");
    let yaml = "mixed-port: 7890\nexternal-controller: ':9090'\nrules: ['MATCH,DIRECT']\n";
    fs::write(&include, yaml).unwrap();
    fixture.write("version = 1\ninclude = 'mihomo.yaml'\n[api]\nsecret = 'sensitive-controller'\n");
    // TOML only adds a secret; the included YAML supplies the listener and rules.
    let log = fixture.check(&["--offline", "--strict"], None);
    assert!(!log.contains("[api-secret-blank]"), "{log}");

    fs::write(
        &include,
        yaml.replace(
            "rules: ['MATCH,DIRECT']",
            "rules: ['DOMAIN,example.org,DIRECT']",
        ),
    )
    .unwrap();
    let log = fixture.check(&["--offline", "--strict"], Some("[config-warnings]"));
    assert!(log.contains("MATCH"), "{log}");
}

#[test]
fn summary_is_opt_in_and_reports_counts_without_configuration_values() {
    let fixture = Fixture::new("config.yaml");
    let yaml = r#"
mixed-port: 7890
proxies:
  - {name: sensitive-node, type: http, server: 127.0.0.1, port: 80}
proxy-groups:
  - {name: sensitive-group, type: select, proxies: [sensitive-node, DIRECT]}
rules: ['DOMAIN,example.org,sensitive-group', 'MATCH,DIRECT']
"#;
    fixture.write(yaml);

    let log = fixture.check(&["--offline"], None);
    assert!(!log.contains(" check  rules="), "{log}");

    let log = fixture.check(&["--offline", "--summary"], None);
    assert!(
        log.contains(
            "Offline check  rules=2  outbounds=3  groups=1  proxy-providers=0  \
             rule-providers=0  warnings=0"
        ),
        "{log}"
    );
    assert!(!log.contains("--strict"), "{log}");
    assert!(!log.contains("sensitive-node"), "{log}");
    assert!(!log.contains("sensitive-group"), "{log}");
}

#[test]
fn summary_reports_load_warnings_under_silent_logging_and_strict_skips_it() {
    let mut fixture = Fixture::new("config.yaml");
    let yaml = "mixed-port: 7890\nlog-level: error\nrules: ['MATCH,DIRECT']\n";
    fixture.write(&format!(
        "{yaml}routing-mark: 7\nunknown-key: sensitive-value\n"
    ));
    fixture.log_filter = Some("off");

    let log = fixture.check(&["--offline", "--summary"], None);
    assert!(
        log.contains(
            "Offline check  rules=1  outbounds=2  groups=0  proxy-providers=0  \
             rule-providers=0  warnings=2"
        ),
        "{log}"
    );
    assert!(log.contains("Use --strict to fail on warnings."), "{log}");
    assert!(!log.contains("sensitive-value"), "{log}");
    assert!(!log.contains("routing-mark"), "{log}");
    assert!(!log.contains("unknown-key"), "{log}");

    let log = fixture.check(
        &["--offline", "--summary", "--strict"],
        Some("[config-warnings]"),
    );
    assert!(!log.contains(" check  rules="), "{log}");
}
