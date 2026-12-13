#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const GEOIP_PATH: &str = "/geoip.dat";
const GEOSITE_PATH: &str = "/geosite.dat";
const GEOSITE_DAT: &[u8] = include_bytes!("../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");

// V2Ray GeoIP protobuf with one synthetic country and one documentation CIDR.
const GEOIP_DAT: &[u8] = &[
    0x0a, 14, // GeoIPList.entry (field 1, 14-byte message)
    0x0a, 2, b'Z', b'Z', // GeoIP.country_code (field 1)
    0x12, 8, // GeoIP.cidr (field 2, 8-byte message)
    0x0a, 4, 192, 0, 2, 0, // CIDR.ip (field 1)
    0x10, 24, // CIDR.prefix (field 2)
];

struct CliProcess(Child);

impl Drop for CliProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl CliProcess {
    async fn wait(&mut self) -> ExitStatus {
        loop {
            if let Some(status) = self.0.try_wait().expect("poll xudao") {
                return status;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
}

fn start(command: &str, config: &Path, cwd: &Path, data: &Path) -> (CliProcess, fs::File) {
    // A file keeps diagnostics available without a pipe that could fill while polling.
    let output = tempfile::tempfile().expect("create CLI output file");
    let child = CliProcess(
        Command::new(env!("CARGO_BIN_EXE_xudao"))
            .args([command, "-f"])
            .arg(config)
            .arg("-d")
            .arg(data)
            .current_dir(cwd)
            .env_clear()
            .env("HOME", cwd)
            .stdin(Stdio::null())
            .stdout(output.try_clone().expect("capture CLI stdout"))
            .stderr(output.try_clone().expect("capture CLI stderr"))
            .spawn()
            .expect("start xudao"),
    );
    (child, output)
}

fn cli_output(mut output: fs::File) -> String {
    output.rewind().expect("rewind CLI output");
    let mut log = String::new();
    output.read_to_string(&mut log).expect("read CLI output");
    log
}

async fn check(phase: &str, config: &Path, cwd: &Path, data: &Path) {
    let (mut child, output) = start("check", config, cwd, data);
    let status = timeout(Duration::from_secs(20), child.wait())
        .await
        .unwrap_or_else(|_| panic!("{phase} xudao check timed out"));
    assert!(
        status.success(),
        "{phase} xudao check exited with {status}\n{}",
        cli_output(output)
    );
}

async fn http_start_line(stream: &mut TcpStream) -> String {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 8192, "fixture headers too large");
        headers.push(stream.read_u8().await.expect("read HTTP headers"));
    }
    std::str::from_utf8(&headers)
        .expect("fixture headers are UTF-8")
        .lines()
        .next()
        .expect("HTTP start line")
        .to_owned()
}

async fn geo_request(
    stream: &mut TcpStream,
    query: &str,
    requests: &mut Vec<&'static str>,
) -> &'static [u8] {
    let request_line = http_start_line(stream).await;
    let path = request_line
        .strip_prefix("GET ")
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .and_then(|path| path.strip_suffix(query));
    let (path, body) = match path {
        Some(GEOIP_PATH) => (GEOIP_PATH, GEOIP_DAT),
        Some(GEOSITE_PATH) => (GEOSITE_PATH, GEOSITE_DAT),
        _ => panic!("unexpected geo download request {request_line:?}"),
    };
    assert!(!requests.contains(&path), "duplicate GET {path}");
    requests.push(path);
    body
}

async fn respond(mut stream: TcpStream, status: &str, body: &[u8]) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .expect("write fixture response headers");
    stream
        .write_all(body)
        .await
        .expect("write fixture response body");
}

#[tokio::test]
async fn check_acquires_missing_geo_dats_and_reuses_managed_cache_offline() {
    let temp = tempfile::tempdir().expect("create test directory");
    let config_dir = temp.path().join("config");
    let cwd = temp.path().join("cwd");
    let data = temp.path().join("data");
    for directory in [&config_dir, &cwd, &data] {
        fs::create_dir(directory).expect("create isolated CLI directory");
    }

    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let address = origin.local_addr().expect("origin address");
    let mut yaml = format!(
        "\
mixed-port: 7890
mode: rule
tun:
  enable: false
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: 24
geox-url:
  geoip: 'http://{address}{GEOIP_PATH}'
  geosite: 'http://{address}{GEOSITE_PATH}'
  mmdb: 'http://{address}/Country.mmdb'
  asn: 'http://{address}/ASN.mmdb'
rules:
"
    );
    // Sixteen pairs plus the final GeoSite rule give 33 geo conditions.
    // Every GeoIP condition requires discovery inside a nested logical rule.
    for port in 8000..8016 {
        writeln!(
            yaml,
            "  - AND,((DST-PORT,{port}),(GEOSITE,GEOSITE-TEST)),REJECT"
        )
        .expect("append GeoSite rule");
        writeln!(
            yaml,
            "  - AND,((DST-PORT,{port}),(OR,((GEOIP,ZZ,no-resolve),(DOMAIN,example.test)))),REJECT"
        )
        .expect("append GeoIP rule");
    }
    yaml.push_str("  - GEOSITE,GEOSITE-TEST@CN,REJECT\n  - MATCH,DIRECT\n");
    let config = config_dir.join("config.yaml");
    fs::write(&config, yaml).expect("write CLI config");

    let mut requests = Vec::new();
    let bootstrap = check("bootstrap", &config, &cwd, &data);
    tokio::pin!(bootstrap);
    loop {
        let mut stream = tokio::select! {
            biased;
            accepted = origin.accept() => accepted.expect("accept geo download").0,
            () = &mut bootstrap => break,
        };
        timeout(Duration::from_secs(5), async {
            let body = geo_request(&mut stream, "", &mut requests).await;
            respond(stream, "200 OK", body).await;
        })
        .await
        .expect("serve geo download before deadline");
    }
    drop(origin);
    requests.sort_unstable();
    assert_eq!(requests, [GEOIP_PATH, GEOSITE_PATH]);
    assert!(
        data.read_dir()
            .expect("read custom data directory")
            .next()
            .is_some(),
        "bootstrap did not populate the custom data directory"
    );

    check("offline restart", &config, &cwd, &data).await;
}

const QUERY: &str = "?token=sensitive-geo-source";
const PROBES: [&str; 2] = ["exact.test:443", "192.0.2.1:80"];

async fn fail_direct_download(origin: &TcpListener, requests: &mut Vec<&'static str>) {
    let (mut stream, _) = origin.accept().await.expect("accept cold download");
    geo_request(&mut stream, QUERY, requests).await;
    respond(stream, "503 Service Unavailable", b"sensitive-body").await;
}

async fn tunnel(proxy: &TcpListener, target: &str) -> TcpStream {
    let (mut stream, _) = proxy.accept().await.expect("accept HTTP proxy connection");
    assert_eq!(
        http_start_line(&mut stream).await,
        format!("CONNECT {target} HTTP/1.1")
    );
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    stream
}

async fn probe(
    mixed: SocketAddr,
    target: &str,
    fallback: &TcpListener,
    matched: &TcpListener,
) -> &'static str {
    let mut client = TcpStream::connect(mixed)
        .await
        .expect("connect to mixed listener");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    assert!(
        http_start_line(&mut client)
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    // The inbound acknowledges CONNECT before routing. Observe the actual egress and relay.
    let (mut upstream, route) = tokio::select! {
        stream = tunnel(fallback, target) => (stream, "fallback"),
        stream = tunnel(matched, target) => (stream, "matched"),
        closed = client.read_u8() => {
            assert_eq!(closed.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
            return "REJECT";
        }
    };
    upstream.write_all(b"x").await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'x');
    route
}

#[tokio::test]
async fn run_defers_unavailable_geo_and_recovers_through_the_live_route() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    let config = base.join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let download = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let matched = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed = inbound.local_addr().unwrap();
    let address = origin.local_addr().unwrap();
    let yaml = format!(
        r#"
mixed-port: {mixed_port}
mode: rule
geodata-mode: true
geodata-loader: standard
geo-auto-update: false
geo-update-interval: 0
geox-url:
  geoip: 'http://{address}{GEOIP_PATH}{QUERY}'
  geosite: 'http://{address}{GEOSITE_PATH}{QUERY}'
proxies:
  - {{name: fallback, type: http, server: 127.0.0.1, port: {fallback_port}}}
  - {{name: download, type: http, server: 127.0.0.1, port: {download_port}}}
  - {{name: matched, type: http, server: 127.0.0.1, port: {matched_port}}}
rules:
  - DST-PORT,{origin_port},download
  - AND,((DST-PORT,443),(NOT,((GEOSITE,GEOSITE-TEST)))),REJECT
  - GEOSITE,GEOSITE-TEST,matched
  - GEOIP,ZZ,matched,no-resolve
  - MATCH,fallback
"#,
        mixed_port = mixed.port(),
        origin_port = address.port(),
        fallback_port = fallback.local_addr().unwrap().port(),
        download_port = download.local_addr().unwrap().port(),
        matched_port = matched.local_addr().unwrap().port(),
    );
    fs::write(&config, yaml).unwrap();

    timeout(Duration::from_secs(20), async {
        let (mut check, output) = start("check", &config, base, base);
        let mut requests = Vec::new();
        let status = loop {
            tokio::select! {
                status = check.wait() => break status,
                () = fail_direct_download(&origin, &mut requests) => {}
            }
        };
        let log = cli_output(output);
        assert!(!requests.is_empty(), "check skipped the direct download");
        assert!(
            !status.success() && log.contains("fetch-http-status"),
            "{log}"
        );
        assert!(!log.contains("[geo-download-deferred]") && !log.contains("sensitive-"));

        drop(inbound);
        let (mut daemon, output) = start("run", &config, base, base);
        let recovery = async {
            let route = |target| probe(mixed, target, &fallback, &matched);
            let mut routed = Vec::new();
            while routed.len() < 2 {
                let mut stream = tunnel(&download, &address.to_string()).await;
                let body = geo_request(&mut stream, QUERY, &mut routed).await;
                if routed.len() == 1 {
                    // Withhold the first body until both flows use the fallback, including
                    // the domain that a partially evaluated NOT would incorrectly reject.
                    for target in PROBES {
                        assert_eq!(route(target).await, "fallback", "{target}");
                    }
                }
                respond(stream, "200 OK", body).await;
            }
            for target in PROBES {
                loop {
                    match route(target).await {
                        "matched" => break,
                        "fallback" => sleep(Duration::from_millis(10)).await,
                        other => panic!("unexpected route {other} for {target}"),
                    }
                }
            }
            assert_eq!(route("other.test:443").await, "REJECT");
        };
        tokio::pin!(recovery);
        let mut cold = Vec::new();
        loop {
            tokio::select! {
                biased;
                status = daemon.wait() => {
                    panic!("xudao run exited with {status}\n{}", cli_output(output));
                }
                () = fail_direct_download(&origin, &mut cold) => {}
                () = &mut recovery => break,
            }
        }
        drop(daemon);
        assert_eq!(cold.len(), 2, "expected both cold GETs: {cold:?}");
        let log = cli_output(output).to_ascii_lowercase();
        assert!(!log.contains("sensitive-") && !log.contains(&format!("http://{address}")));
        let warnings: Vec<_> = log
            .lines()
            .filter(|line| line.contains("[geo-download-deferred]"))
            .collect();
        assert_eq!(warnings.len(), 2, "{log}");
        for database in ["geoip", "geosite"] {
            assert!(
                warnings.iter().any(|line| line.contains("warn")
                    && line.contains(database)
                    && line.contains("fetch-http-status")),
                "{log}"
            );
        }
    })
    .await
    .expect("deferred geo bootstrap and live routing deadline");
}
