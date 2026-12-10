#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek};
use std::path::Path;
use std::process::{Child, Command, Stdio};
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

struct CheckProcess(Child);

impl Drop for CheckProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn check(phase: &str, config: &Path, cwd: &Path, data: &Path) {
    // A file keeps diagnostics available without a pipe that could fill while polling.
    let mut output = tempfile::tempfile().expect("create CLI output file");
    let mut child = CheckProcess(
        Command::new(env!("CARGO_BIN_EXE_xudao"))
            .args(["check", "-f"])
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
            .expect("start xudao check"),
    );
    let status = timeout(Duration::from_secs(20), async {
        loop {
            if let Some(status) = child.0.try_wait().expect("poll xudao check") {
                break status;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{phase} xudao check timed out"));

    if !status.success() {
        output.rewind().expect("rewind CLI output");
        let mut log = Vec::new();
        output.read_to_end(&mut log).expect("read CLI output");
        panic!(
            "{phase} xudao check exited with {status}\n{}",
            String::from_utf8_lossy(&log)
        );
    }
}

async fn serve_geo_download(mut stream: TcpStream, requests: &mut Vec<&'static str>) {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        assert!(headers.len() < 8192, "fixture request headers too large");
        headers.push(stream.read_u8().await.expect("read fixture request"));
    }
    let request_line = std::str::from_utf8(&headers)
        .expect("fixture request headers are UTF-8")
        .lines()
        .next()
        .expect("fixture request line");
    let path = request_line
        .strip_prefix("GET ")
        .and_then(|line| line.strip_suffix(" HTTP/1.1"));
    let (path, body) = match path {
        Some(GEOIP_PATH) => (GEOIP_PATH, GEOIP_DAT),
        Some(GEOSITE_PATH) => (GEOSITE_PATH, GEOSITE_DAT),
        _ => panic!("unexpected geo download request {request_line:?}"),
    };
    assert!(!requests.contains(&path), "duplicate GET {path}");
    requests.push(path);

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
        let stream = tokio::select! {
            biased;
            accepted = origin.accept() => accepted.expect("accept geo download").0,
            () = &mut bootstrap => break,
        };
        timeout(
            Duration::from_secs(5),
            serve_geo_download(stream, &mut requests),
        )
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
