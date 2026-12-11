use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use xudao_proxy::{
    BoxedStream, Dialer, GrpcOptions, HostResolver, Http2Options, Outbound, ProxyError, SmuxPool,
    SmuxProtocol, StreamTransport, Target, TargetHost, WsOptions,
};

const VMESS_UUID: &str = "11111111-1111-4111-8111-111111111111";
const VLESS_UUID: &str = "22222222-2222-4222-8222-222222222222";
const TROJAN_PASSWORD: &str = "fixture-trojan";
const SS_2022_128_KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";
const SS_2022_256_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SS_LEGACY_PASSWORD: &str = "fixture-ss-legacy";
const SNI: &str = "example.invalid";

fn enabled() -> bool {
    std::env::var("XUDAO_MIHOMO_REFERENCE").as_deref() == Ok("1")
}

fn ws(path: &str) -> Option<WsOptions> {
    Some(WsOptions {
        path: path.to_string(),
        host: Some(SNI.to_string()),
        headers: BTreeMap::new(),
    })
}

fn grpc(service: &str) -> StreamTransport {
    StreamTransport::Http2(Http2Options::Grpc(
        GrpcOptions::new(Some(service), None).expect("gRPC options"),
    ))
}

/// Replace a stream outbound's transport without disturbing the rest of the
/// fixture, so existing TCP/WebSocket cases stay unchanged.
fn with_transport(mut outbound: Outbound, transport: StreamTransport) -> Outbound {
    match &mut outbound {
        Outbound::Vmess {
            transport: slot, ..
        }
        | Outbound::Vless {
            transport: slot, ..
        }
        | Outbound::Trojan {
            transport: slot, ..
        } => *slot = transport,
        _ => {}
    }
    outbound
}

fn vmess(port: u16, tls: bool, cipher: &str, ws: Option<WsOptions>) -> Outbound {
    Outbound::Vmess {
        server: "127.0.0.1".to_string(),
        port,
        uuid: VMESS_UUID.to_string(),
        cipher: cipher.to_string(),
        tls,
        sni: tls.then(|| SNI.to_string()),
        skip_cert_verify: true,
        transport: ws.map_or(StreamTransport::Tcp, StreamTransport::WebSocket),
        smux: None,
    }
}

fn vless(port: u16, ws: Option<WsOptions>) -> Outbound {
    Outbound::Vless {
        server: "127.0.0.1".to_string(),
        port,
        uuid: VLESS_UUID.to_string(),
        tls: true,
        sni: Some(SNI.to_string()),
        skip_cert_verify: true,
        udp: xudao_proxy::VlessUdpMode::Plain,
        tls_profile: xudao_proxy::VlessTlsProfile::Default,
        transport: ws.map_or(StreamTransport::Tcp, StreamTransport::WebSocket),
        smux: None,
    }
}

fn trojan(port: u16, ws: Option<WsOptions>) -> Outbound {
    Outbound::Trojan {
        server: "127.0.0.1".to_string(),
        port,
        password: TROJAN_PASSWORD.to_string(),
        sni: Some(SNI.to_string()),
        skip_cert_verify: true,
        transport: ws.map_or(StreamTransport::Tcp, StreamTransport::WebSocket),
        smux: None,
    }
}

fn shadowsocks(port: u16, method: &str, password: &str) -> Outbound {
    Outbound::Shadowsocks {
        server: "127.0.0.1".to_string(),
        port,
        method: method.to_string(),
        password: password.to_string(),
    }
}

async fn start_echo(peer_id: Option<u8>) -> u16 {
    start_echo_with_trailer(peer_id, None).await
}

async fn start_echo_with_trailer(peer_id: Option<u8>, trailer: Option<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let port = listener.local_addr().expect("echo address").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if let Some(id) = peer_id
                    && stream.write_u8(id).await.is_err()
                {
                    return;
                }
                let mut buffer = [0u8; 32 * 1024];
                loop {
                    let read = match stream.read(&mut buffer).await {
                        Ok(0) => {
                            if let Some(trailer) = trailer {
                                let _ = stream.write_u8(trailer).await;
                            }
                            return;
                        }
                        Err(_) => return,
                        Ok(read) => read,
                    };
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn start_udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
    let port = socket.local_addr().expect("udp echo address").port();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            if socket.send_to(&buffer[..length], peer).await.is_err() {
                return;
            }
        }
    });
    port
}

async fn run_case(name: &str, outbound: Outbound, target: Target) -> Result<(), String> {
    let result = timeout(Duration::from_secs(20), async {
        let stream = outbound.connect(&target, &Dialer::default()).await?;
        exchange_tcp(stream, None, None).await
    })
    .await;
    report_tcp_case(name, result)
}

async fn exchange_tcp(
    mut stream: BoxedStream,
    peer_id: Option<u8>,
    trailer: Option<u8>,
) -> Result<(), ProxyError> {
    let stream_id = peer_id.unwrap_or(0);
    let payload: Vec<u8> = (0..128 * 1024)
        .map(|index| (index % 251) as u8 ^ stream_id)
        .collect();
    stream.write_all(&payload).await?;
    if let Some(expected) = peer_id {
        let actual = stream.read_u8().await?;
        if actual != expected {
            return Err(ProxyError::Protocol(format!(
                "expected echo target {expected}, reached {actual}"
            )));
        }
    }
    let mut received = vec![0u8; payload.len()];
    stream.read_exact(&mut received).await?;
    if received != payload {
        return Err(ProxyError::Protocol(format!(
            "stream {stream_id} echoed payload did not match"
        )));
    }
    stream.shutdown().await?;
    if let Some(expected) = trailer
        && (stream.read_u8().await? != expected || stream.read(&mut [0]).await? != 0)
    {
        return Err(ProxyError::Protocol(format!(
            "stream {stream_id} did not receive the expected response after half-close"
        )));
    }
    Ok(())
}

fn report_tcp_case(
    name: &str,
    result: Result<Result<(), ProxyError>, tokio::time::error::Elapsed>,
) -> Result<(), String> {
    match result {
        Ok(Ok(())) => {
            eprintln!("interop {name}: PASS");
            Ok(())
        }
        Ok(Err(error)) => {
            eprintln!("interop {name}: FAIL: {error}");
            Err(format!("{name}: {error}"))
        }
        Err(_) => {
            eprintln!("interop {name}: FAIL: timed out");
            Err(format!("{name}: timed out"))
        }
    }
}

fn udp_payloads() -> Vec<Vec<u8>> {
    // Keep replies below sing-vmess's 15000-byte stream chunk size. Larger
    // datagrams are a reference-implementation limitation, not a framing test.
    vec![
        b"ping".to_vec(),
        vec![0u8],
        vec![0x42; 16],
        vec![0x55; 1200],
        vec![0xaa; 8192],
        vec![0x11; 12_000],
    ]
}

async fn run_udp_case_with_payloads(
    name: &str,
    outbound: Outbound,
    target: Target,
    payloads: &[Vec<u8>],
) -> Result<(), String> {
    let result = timeout(Duration::from_secs(20), async {
        let mut session = outbound
            .connect_udp(&target, &xudao_proxy::Dialer::default())
            .await?;
        for payload in payloads {
            session.send(payload).await?;
            let reply = session.recv().await?;
            if reply != *payload {
                return Err(xudao_proxy::ProxyError::Protocol(format!(
                    "{name}: UDP echo did not match ({} vs {} bytes)",
                    reply.len(),
                    payload.len()
                )));
            }
        }
        Ok::<(), xudao_proxy::ProxyError>(())
    })
    .await;

    match result {
        Ok(Ok(())) => {
            eprintln!("interop {name}: PASS");
            Ok(())
        }
        Ok(Err(error)) => {
            eprintln!("interop {name}: FAIL: {error}");
            Err(format!("{name}: {error}"))
        }
        Err(_) => {
            eprintln!("interop {name}: FAIL: timed out");
            Err(format!("{name}: timed out"))
        }
    }
}

async fn run_udp_case(name: &str, outbound: Outbound, target: Target) -> Result<(), String> {
    run_udp_case_with_payloads(name, outbound, target, &udp_payloads()).await
}

async fn run_udp_case_limited(
    name: &str,
    outbound: Outbound,
    target: Target,
    max_payload: usize,
) -> Result<(), String> {
    let payloads: Vec<Vec<u8>> = udp_payloads()
        .into_iter()
        .filter(|payload| payload.len() <= max_payload)
        .collect();
    run_udp_case_with_payloads(name, outbound, target, &payloads).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_reference_interop() {
    if !enabled() {
        eprintln!("skipping mihomo interop; set XUDAO_MIHOMO_REFERENCE=1");
        return;
    }

    let echo_port = start_echo(None).await;
    let udp_echo_port = start_udp_echo().await;
    let target = Target::new(
        TargetHost::Ip("127.0.0.1".parse().expect("loopback")),
        echo_port,
    )
    .expect("target");
    let udp_target = Target::new(
        TargetHost::Ip("127.0.0.1".parse().expect("loopback")),
        udp_echo_port,
    )
    .expect("udp target");

    let cases = [
        ("vmess-tcp", vmess(21001, false, "auto", None)),
        ("vmess-tls-tcp", vmess(21002, true, "auto", None)),
        ("vmess-tls-ws", vmess(21003, true, "auto", ws("/vmess"))),
        (
            "vmess-tls-ws-chacha",
            vmess(21003, true, "chacha20-poly1305", ws("/vmess")),
        ),
        ("vless-tls-tcp", vless(21004, None)),
        ("vless-tls-ws", vless(21005, ws("/vless"))),
        ("trojan-tls-tcp", trojan(21006, None)),
        ("trojan-tls-ws", trojan(21007, ws("/trojan"))),
    ];

    let mut failures = Vec::new();
    for (name, outbound) in cases {
        if let Err(error) = run_case(name, outbound, target.clone()).await {
            failures.push(error);
        }
    }

    let udp_cases = [
        ("vmess-udp", vmess(21001, false, "auto", None)),
        ("vmess-tls-udp", vmess(21002, true, "auto", None)),
        ("vmess-tls-ws-udp", vmess(21003, true, "auto", ws("/vmess"))),
        (
            "vmess-tls-ws-chacha-udp",
            vmess(21003, true, "chacha20-poly1305", ws("/vmess")),
        ),
    ];
    for (name, outbound) in udp_cases {
        if let Err(error) = run_udp_case(name, outbound, udp_target.clone()).await {
            failures.push(error);
        }
    }

    // Trojan frames carry at most 8192 payload bytes in the reference
    // implementation, so keep the datagrams within that protocol limit.
    let trojan_udp_cases = [
        ("trojan-tls-udp", trojan(21006, None)),
        ("trojan-tls-ws-udp", trojan(21007, ws("/trojan"))),
    ];
    for (name, outbound) in trojan_udp_cases {
        if let Err(error) = run_udp_case_limited(name, outbound, udp_target.clone(), 8192).await {
            failures.push(error);
        }
    }

    let ss_udp_cases = [
        (
            "ss2022-aes-128-udp",
            shadowsocks(21008, "2022-blake3-aes-128-gcm", SS_2022_128_KEY),
        ),
        (
            "ss2022-aes-256-udp",
            shadowsocks(21009, "2022-blake3-aes-256-gcm", SS_2022_256_KEY),
        ),
        (
            "ss2022-chacha-udp",
            shadowsocks(21010, "2022-blake3-chacha20-poly1305", SS_2022_256_KEY),
        ),
        (
            "ss-legacy-udp",
            shadowsocks(21011, "aes-128-gcm", SS_LEGACY_PASSWORD),
        ),
    ];
    for (name, outbound) in ss_udp_cases {
        if let Err(error) = run_udp_case(name, outbound, udp_target.clone()).await {
            failures.push(error);
        }
    }

    assert!(
        failures.is_empty(),
        "mihomo interop failures: {}",
        failures.join("; ")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_reference_smux_interop() {
    run_reference_mux_cases("smux", None, |padding| SmuxPool::new(1, 1, 4, padding)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_reference_h2mux_interop() {
    run_reference_mux_cases("h2mux", None, |padding| {
        SmuxPool::with_protocol(SmuxProtocol::H2mux, 1, 1, 4, padding)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_reference_yamux_interop() {
    run_reference_mux_cases("yamux", Some(0xa5), |padding| {
        SmuxPool::with_protocol(SmuxProtocol::Yamux, 1, 1, 2, padding)
    })
    .await;
}

// Each physical proxy dial resolves exactly one loopback address. This counts
// connections to the real listener across both logical streams.
#[derive(Default)]
struct ReferenceResolver(AtomicUsize);

#[async_trait::async_trait]
impl HostResolver for ReferenceResolver {
    async fn resolve_proxy_server(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        assert_eq!(host, "mihomo.invalid");
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }

    async fn resolve_direct(&self, host: &str) -> xudao_proxy::Result<Vec<IpAddr>> {
        panic!("unexpected direct resolution of {host}");
    }
}

async fn run_reference_mux_cases(
    protocol: &str,
    trailer: Option<u8>,
    pool: impl Fn(bool) -> SmuxPool,
) {
    if !enabled() {
        return;
    }
    let first_target = Target::parse_authority(&format!(
        "127.0.0.1:{}",
        start_echo_with_trailer(Some(0), trailer).await
    ))
    .unwrap();
    let second_target = Target::parse_authority(&format!(
        "127.0.0.1:{}",
        start_echo_with_trailer(Some(1), trailer).await
    ))
    .unwrap();
    let cases = [
        ("vmess-tcp", vmess(21001, false, "auto", None)),
        ("vmess-tls-tcp", vmess(21002, true, "auto", None)),
        ("vmess-tls-ws", vmess(21003, true, "auto", ws("/vmess"))),
        ("vless-tls-tcp", vless(21004, None)),
        ("vless-tls-ws", vless(21005, ws("/vless"))),
        ("trojan-tls-tcp", trojan(21006, None)),
        ("trojan-tls-ws", trojan(21007, ws("/trojan"))),
    ];
    let mut failures = Vec::new();
    for (name, outbound) in cases {
        for padding in [false, true] {
            let mut outbound = outbound.clone();
            match &mut outbound {
                Outbound::Vmess { server, smux, .. }
                | Outbound::Vless { server, smux, .. }
                | Outbound::Trojan { server, smux, .. } => {
                    *server = "mihomo.invalid".into();
                    *smux = Some(Arc::new(pool(padding)));
                }
                _ => unreachable!("fixture requires a stream outbound"),
            }
            let name = format!("{name}-{protocol}-padding-{padding}");
            let result = timeout(Duration::from_secs(20), async {
                let resolver = Arc::new(ReferenceResolver::default());
                let dialer = Dialer::new(None, Some(resolver.clone()));
                let sibling = outbound.clone();
                let (first, second) = tokio::try_join!(
                    outbound.connect(&first_target, &dialer),
                    sibling.connect(&second_target, &dialer),
                )?;
                tokio::try_join!(
                    exchange_tcp(first, Some(0), trailer),
                    exchange_tcp(second, Some(1), trailer),
                )?;
                let dials = resolver.0.load(Ordering::Relaxed);
                if dials != 1 {
                    return Err(ProxyError::Protocol(format!(
                        "expected one physical dial, observed {dials}"
                    )));
                }
                Ok(())
            })
            .await;
            if let Err(error) = report_tcp_case(&name, result) {
                failures.push(error);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "mihomo {protocol} interop failures: {}",
        failures.join("; ")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_reference_http2_interop() {
    if !enabled() {
        eprintln!("skipping mihomo HTTP/2 interop; set XUDAO_MIHOMO_REFERENCE=1");
        return;
    }

    let echo_port = start_echo(None).await;
    let target = Target::new(
        TargetHost::Ip("127.0.0.1".parse().expect("loopback")),
        echo_port,
    )
    .expect("target");

    // mihomo's sing-vmess/sing-vless/sing-trojan inbound listeners expose the
    // gRPC transport through `grpc-service-name` (POST /<service>/Tun). Exercise
    // cleartext prior-knowledge HTTP/2 and TLS with ALPN `h2`.
    let cases = [
        (
            "vmess-grpc",
            with_transport(vmess(21012, false, "auto", None), grpc("fixture.Gun")),
        ),
        (
            "vmess-tls-grpc",
            with_transport(vmess(21013, true, "auto", None), grpc("fixture.Gun")),
        ),
        (
            "vless-tls-grpc",
            with_transport(vless(21014, None), grpc("fixture.Gun")),
        ),
        (
            "trojan-tls-grpc",
            with_transport(trojan(21015, None), grpc("fixture.Gun")),
        ),
    ];

    let mut failures = Vec::new();
    for (name, outbound) in cases {
        if let Err(error) = run_case(name, outbound, target.clone()).await {
            failures.push(error);
        }
    }

    // mihomo's HTTP/2 PUT transport (`network: h2`) is client-only: its inbound
    // listeners expose WebSocket and gRPC, not a PUT server, and no other
    // compatible reference binary is installed. H2 PUT stays covered by the
    // in-process reference server in `src/http2/tests.rs`; report the gap
    // explicitly instead of claiming a wire-level pass.
    eprintln!(
        "interop h2-put: SKIP: mihomo reference listeners expose WebSocket and \
         gRPC only; no compatible HTTP/2 PUT reference peer is installed"
    );

    assert!(
        failures.is_empty(),
        "mihomo HTTP/2 interop failures: {}",
        failures.join("; ")
    );
}

/// Trojan reads the Gun stream directly, so its final read observes the HTTP/2 close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mihomo_reference_grpc_clean_close_interop() {
    if !enabled() {
        eprintln!("skipping mihomo Gun clean-close interop; set XUDAO_MIHOMO_REFERENCE=1");
        return;
    }

    let echo_port = start_echo(None).await;
    let target = Target::new(
        TargetHost::Ip("127.0.0.1".parse().expect("loopback")),
        echo_port,
    )
    .expect("target");
    let outbound = with_transport(trojan(21015, None), grpc("fixture.Gun"));

    let result = timeout(Duration::from_secs(20), async {
        let mut stream = outbound
            .connect(&target, &xudao_proxy::Dialer::default())
            .await?;
        stream.write_all(b"clean-close").await?;
        let mut echoed = vec![0u8; b"clean-close".len()];
        stream.read_exact(&mut echoed).await?;
        if echoed != b"clean-close" {
            return Err(xudao_proxy::ProxyError::Protocol(
                "clean-close echo did not match".into(),
            ));
        }
        stream.shutdown().await?;
        if stream.read(&mut [0; 1]).await? != 0 {
            return Err(xudao_proxy::ProxyError::Protocol(
                "unexpected trailing data after half-close".into(),
            ));
        }
        Ok::<(), xudao_proxy::ProxyError>(())
    })
    .await;

    match result {
        Ok(Ok(())) => eprintln!("interop trojan-tls-grpc-clean-close: PASS"),
        Ok(Err(error)) => panic!("interop trojan-tls-grpc-clean-close: FAIL: {error}"),
        Err(_) => panic!("interop trojan-tls-grpc-clean-close: FAIL: timed out"),
    }
}
