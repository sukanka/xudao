//! Independent wire check for xudao's outbound HTTP/2 PUT transport.
//!
//! The peer is the hand-written Go fixture in `tests/interop/h2-go-peer`. It is
//! an independent reference fixture, not xray, v2ray, mihomo, or any other
//! upstream proxy. It only checks the HTTP/2 envelope and the VLESS/VMess
//! request bytes that this client emits; it does not exercise mihomo's gRPC
//! transport, which is covered separately by `interop_mihomo.rs`.
//!
//! `tests/interop/run-h2-go-peer.sh` builds and starts the peer and sets the
//! environment variables below. Without them the test is a no-op so the default
//! hermetic `cargo test` matrix is unaffected.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};
use xudao_proxy::{Dialer, H2Options, Http2Options, Outbound, StreamTransport, Target, TargetHost};

const SERVER_HOST: &str = "h2.example.invalid";
const AUTHORITY: &str = "h2.example.invalid:8443";
const VLESS_UUID: &str = "22222222-2222-4222-8222-222222222222";
const VMESS_UUID: &str = "11111111-1111-4111-8111-111111111111";
const TARGET_PORT: u16 = 443;
const FIRST_SPLIT: usize = 16 * 1024;
const PAYLOAD_LEN: usize = 48 * 1024;
const CASE_TIMEOUT: Duration = Duration::from_secs(30);
const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

fn enabled() -> bool {
    std::env::var("XUDAO_H2_GO_PEER").as_deref() == Ok("1")
}

fn peer_endpoint() -> Result<(String, u16), String> {
    let value = std::env::var("XUDAO_H2_GO_PEER_ADDR")
        .map_err(|_| "XUDAO_H2_GO_PEER_ADDR is not set".to_string())?;
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid XUDAO_H2_GO_PEER_ADDR `{value}`"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in XUDAO_H2_GO_PEER_ADDR `{value}`"))?;
    Ok((host.trim_matches(['[', ']']).to_string(), port))
}

fn report_path() -> Result<PathBuf, String> {
    std::env::var("XUDAO_H2_GO_PEER_REPORT")
        .map(PathBuf::from)
        .map_err(|_| "XUDAO_H2_GO_PEER_REPORT is not set".to_string())
}

fn h2(path: &str) -> StreamTransport {
    StreamTransport::Http2(Http2Options::H2(
        H2Options::new(vec![AUTHORITY.to_string()], Some(path)).expect("HTTP/2 options"),
    ))
}

fn vless(port: u16, path: &str) -> Outbound {
    Outbound::Vless {
        server: "127.0.0.1".to_string(),
        port,
        uuid: VLESS_UUID.to_string(),
        tls: true,
        sni: Some(SERVER_HOST.to_string()),
        skip_cert_verify: true,
        udp: xudao_proxy::VlessUdpMode::Plain,
        tls_profile: xudao_proxy::VlessTlsProfile::Default,
        transport: h2(path),
        smux: None,
    }
}

fn vmess(port: u16, path: &str) -> Outbound {
    Outbound::Vmess {
        server: "127.0.0.1".to_string(),
        port,
        uuid: VMESS_UUID.to_string(),
        cipher: "auto".to_string(),
        tls: true,
        sni: Some(SERVER_HOST.to_string()),
        skip_cert_verify: true,
        transport: h2(path),
        smux: None,
    }
}

fn payload() -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|index| (index % 251) as u8).collect()
}

/// Write half the payload, read it back before writing the rest, then half-close
/// and require the peer to end the response. This covers first-write ordering,
/// sustained bidirectional relay, and half-close rather than a bulk echo.
async fn run_case(name: &str, outbound: Outbound, target: &Target) -> Result<(), String> {
    timeout(CASE_TIMEOUT, async {
        let mut stream = outbound
            .connect(target, &Dialer::default())
            .await
            .map_err(|error| format!("connect: {error}"))?;

        let payload = payload();
        let (first, rest) = payload.split_at(FIRST_SPLIT);

        stream
            .write_all(first)
            .await
            .map_err(|error| format!("write first slice: {error}"))?;
        let mut echoed_first = vec![0u8; first.len()];
        stream
            .read_exact(&mut echoed_first)
            .await
            .map_err(|error| format!("read first slice: {error}"))?;
        if echoed_first != first {
            return Err("first slice did not echo exactly".to_string());
        }

        stream
            .write_all(rest)
            .await
            .map_err(|error| format!("write second slice: {error}"))?;
        let mut echoed_rest = vec![0u8; rest.len()];
        stream
            .read_exact(&mut echoed_rest)
            .await
            .map_err(|error| format!("read second slice: {error}"))?;
        if echoed_rest != rest {
            return Err("second slice did not echo exactly".to_string());
        }

        stream
            .shutdown()
            .await
            .map_err(|error| format!("half-close request: {error}"))?;
        let mut trailing = [0u8; 1];
        let read = stream
            .read(&mut trailing)
            .await
            .map_err(|error| format!("read response tail: {error}"))?;
        if read != 0 {
            return Err("peer sent bytes after the echoed payload".to_string());
        }
        Ok(())
    })
    .await
    .map_err(|_| format!("{name}: case timed out"))?
}

type Reports = BTreeMap<String, BTreeMap<String, String>>;

fn parse_report(text: &str) -> Result<Reports, String> {
    let mut reports: Reports = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("invalid report line `{line}`"))?;
        let (case, field) = key
            .split_once('.')
            .ok_or_else(|| format!("invalid report key `{key}`"))?;
        reports
            .entry(case.to_string())
            .or_default()
            .insert(field.to_string(), value.to_string());
    }
    Ok(reports)
}

async fn wait_report(path: &Path, expected: &[&str]) -> Result<Reports, String> {
    let deadline = Instant::now() + REPORT_TIMEOUT;
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(reports) = parse_report(&text)
            && expected.iter().all(|name| reports.contains_key(*name))
        {
            return Ok(reports);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for report at {}",
                path.display()
            ));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn field<'a>(reports: &'a Reports, case: &str, name: &str) -> &'a str {
    reports
        .get(case)
        .and_then(|fields| fields.get(name))
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing peer report field {case}.{name}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_go_h2_put_wire() {
    if !enabled() {
        eprintln!(
            "skipping independent Go HTTP/2 PUT interop; \
             run tests/interop/run-h2-go-peer.sh"
        );
        return;
    }

    let (_, port) = peer_endpoint().expect("peer address");
    let report = report_path().expect("report path");
    let target = Target::new(
        TargetHost::Ip("127.0.0.1".parse().expect("loopback address")),
        TARGET_PORT,
    )
    .expect("target");

    let cases = [
        ("vless", vless(port, "/vless")),
        ("vmess", vmess(port, "/vmess")),
    ];
    for (name, outbound) in cases {
        if let Err(error) = run_case(name, outbound, &target).await {
            let observed = std::fs::read_to_string(&report).unwrap_or_default();
            panic!("{name} wire case failed: {error}\npeer report:\n{observed}");
        }
    }

    let reports = wait_report(&report, &["vless", "vmess"])
        .await
        .expect("peer report");
    eprintln!(
        "independent Go HTTP/2 PUT peer report:\n{}",
        std::fs::read_to_string(&report).unwrap_or_default()
    );

    for case in ["vless", "vmess"] {
        assert_eq!(field(&reports, case, "alpn"), "h2", "{case}: ALPN");
        assert_eq!(field(&reports, case, "method"), "PUT", "{case}: method");
        assert_eq!(
            field(&reports, case, "authority"),
            AUTHORITY,
            "{case}: authority"
        );
        assert_eq!(
            field(&reports, case, "path"),
            if case == "vless" { "/vless" } else { "/vmess" },
            "{case}: path"
        );
        assert_eq!(
            field(&reports, case, "user_agent"),
            "Go-http-client/2.0",
            "{case}: user agent"
        );
        assert_eq!(
            field(&reports, case, "accept_encoding"),
            "identity",
            "{case}: accept encoding"
        );
        assert_eq!(
            field(&reports, case, "handshake_ok"),
            "true",
            "{case}: handshake"
        );
        assert_eq!(field(&reports, case, "command"), "1", "{case}: command");
        assert_eq!(
            field(&reports, case, "target"),
            "127.0.0.1:443",
            "{case}: target"
        );
        assert_eq!(
            field(&reports, case, "payload_echoed")
                .parse::<usize>()
                .expect("echoed byte count"),
            PAYLOAD_LEN,
            "{case}: echoed bytes"
        );
        assert_eq!(
            field(&reports, case, "request_half_close"),
            "true",
            "{case}: request half-close"
        );
        assert_eq!(
            field(&reports, case, "response_closed"),
            "true",
            "{case}: response close"
        );
    }

    // The VLESS request header is plaintext, so assert its exact bytes. The
    // VMess first write is authenticated and randomized; its successful
    // decryption plus the fixed envelope length is the concrete check there.
    assert_eq!(
        field(&reports, "vless", "first_write_len"),
        "26",
        "vless: first write length"
    );
    assert_eq!(
        field(&reports, "vless", "first_write_hex"),
        "0022222222222242228222222222222222000101bb017f000001",
        "vless: first write bytes"
    );
    assert_eq!(
        field(&reports, "vmess", "first_write_len"),
        "107",
        "vmess: first write length"
    );
    assert_eq!(
        field(&reports, "vmess", "first_write_hex").len(),
        107 * 2,
        "vmess: first write hex length"
    );
}
