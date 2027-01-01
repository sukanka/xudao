use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xudao_config::{ApiConfig, Config, ExternalControllerCors};
use xudao_core::Engine;
use xudao_core::tracker::ConnectionInfo;

use super::*;
use crate::tests::{read_head, request, response_body};
use crate::{ApiServer, start};

const SECRET: &str = "dash token+/=&";
const TOKEN: &str = concat!("token=", "dash+token", "%2B", "%2F", "%3D", "%26");
const BEARER: &str = "Authorization: Bearer dash token+/=&\r\n";
const YACD: &str = "https://yacd.askk.cc";
const LOOKALIKE: &str = "https://yacd.askk.cc.example";

fn dashboard_config() -> Config {
    Config {
        external_controller_cors: Some(ExternalControllerCors {
            allow_origins: vec![YACD.to_owned()],
            allow_private_network: false,
        }),
        ..Config::default()
    }
}

async fn start_controller(engine: Arc<Engine>, secret: Option<&str>) -> ApiServer {
    start(
        engine,
        ApiConfig {
            listen: "127.0.0.1:0".parse().expect("listen"),
            secret: secret.map(str::to_owned),
        },
    )
    .await
    .expect("API server")
}

async fn controller(secret: Option<&str>) -> (Arc<Engine>, ApiServer) {
    let engine = Arc::new(Engine::new(dashboard_config()).expect("engine"));
    let server = start_controller(Arc::clone(&engine), secret).await;
    (engine, server)
}

fn handshake(path: &str, auth: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{auth}\r\n"
    )
}

async fn open_websocket(address: SocketAddr, path: &str, auth: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.expect("connect API");
    stream
        .write_all(handshake(path, auth).as_bytes())
        .await
        .expect("send handshake");
    let head = timeout(Duration::from_secs(2), read_head(&mut stream))
        .await
        .expect("handshake timeout");
    let head = String::from_utf8(head).expect("HTTP response");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("upgrade: websocket\r\n"));
    assert!(head.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    stream
}

async fn read_snapshot(stream: &mut TcpStream) -> Value {
    timeout(Duration::from_secs(3), async {
        let header = stream.read_u8().await.expect("frame opcode");
        assert_eq!(header, 0x81, "one complete text frame per snapshot");
        let size = stream.read_u8().await.expect("frame size");
        assert_eq!(size & 0x80, 0, "server frames are unmasked");
        let size = match size {
            126 => u64::from(stream.read_u16().await.expect("16-bit frame size")),
            127 => stream.read_u64().await.expect("64-bit frame size"),
            short => u64::from(short),
        };
        let mut bytes = vec![0; usize::try_from(size).expect("payload size")];
        stream.read_exact(&mut bytes).await.expect("frame payload");
        serde_json::from_slice(&bytes).expect("complete JSON snapshot")
    })
    .await
    .expect("snapshot timeout")
}

#[tokio::test]
async fn connections_websocket_streams_live_snapshots() {
    let (engine, server) = controller(Some(SECRET)).await;
    let address = server.address();
    let mut stream =
        open_websocket(address, &format!("/connections?interval=250&{TOKEN}"), "").await;
    let empty = read_snapshot(&mut stream).await;
    assert_eq!(empty["connections"], json!([]));
    assert_eq!(empty["uploadTotal"], 0);
    assert_eq!(empty["downloadTotal"], 0);
    assert_eq!(
        empty["udpQuality"],
        json!({
            "firstReplies": 0,
            "setupFailures": 0,
            "unansweredInitials": 0,
            "quicStalls": 0,
            "relayFailures": 0,
        })
    );
    assert_eq!(
        empty["quicFallback"],
        json!({
            "enabled": false,
            "activeCooldowns": 0,
            "maxRemainingMs": 0,
            "quicStalls": 0,
            "unansweredInitials": 0,
            "suppressedInitials": 0,
            "xudpPeerErrors": 0,
        })
    );
    assert_eq!(
        empty["hysteria2Udp"],
        json!({
            "fragmentedSends": 0,
            "fragmentsReceived": 0,
            "reassembled": 0,
            "reassemblyDrops": 0,
            "queueDrops": 0,
        })
    );
    #[cfg(target_os = "linux")]
    {
        assert_eq!(empty["tcpAdmission"]["active"], 0);
        assert_eq!(
            empty["udpQueues"],
            json!({
                "ingress": {
                    "limitBytes": 32 * 1024 * 1024,
                    "chargedBytes": 0,
                    "peakBytes": 0,
                    "byteDrops": 0,
                },
                "replies": {
                    "limitBytes": 16 * 1024 * 1024,
                    "chargedBytes": 0,
                    "peakBytes": 0,
                    "byteDrops": 0,
                },
                "flowDrops": 0,
                "ingressSlotDrops": 0,
                "writerSlotDrops": 0,
            })
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(empty.get("tcpAdmission").is_none());
        assert!(empty.get("udpQueues").is_none());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(empty["memory"].as_u64().expect("RSS") > 0);

    let tracked = engine
        .track_connection(ConnectionInfo {
            source: "127.0.0.1:12345".parse().expect("client"),
            inbound: "mixed".to_owned(),
            inbound_port: 7890,
            destination: "example.org:443".to_owned(),
            host: Some("example.org".to_owned()),
            destination_ip: Some("192.0.2.1".parse().expect("destination IP")),
            destination_port: 443,
            outbound: "DIRECT".to_owned(),
            rule: Some("DomainSuffix,example.org".to_owned()),
            uid: None,
            process_name: None,
            process_path: None,
        })
        .expect("track connection");
    let id = tracked.record().id.to_string();
    let active = read_snapshot(&mut stream).await;
    assert_eq!(active["connections"].as_array().map(Vec::len), Some(1));
    let item = &active["connections"][0];
    assert_eq!(item["id"], id);
    assert_eq!(item["metadata"]["network"], "tcp");
    assert_eq!(item["metadata"]["type"], "Unknown");
    assert_eq!(item["metadata"]["sourceIP"], "127.0.0.1");
    assert_eq!(item["metadata"]["sourcePort"], "12345");
    assert_eq!(item["metadata"]["destinationIP"], "192.0.2.1");
    assert_eq!(item["metadata"]["destinationPort"], "443");
    assert_eq!(item["metadata"]["remoteDestination"], "example.org:443");
    assert_eq!(item["metadata"]["host"], "example.org");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(item["metadata"]["domainSource"], "unknown");
        assert_eq!(item["metadata"]["domainStatus"], "unknown");
    }
    assert_eq!(item["chains"], json!(["DIRECT"]));
    assert_eq!(item["rule"], "DomainSuffix,example.org");
    assert_eq!(item["rulePayload"], "");
    let start = item["start"].as_str().expect("connection start time");
    assert!(start.contains('T') && start.ends_with('Z'), "{start}");

    tracked.upload_counter().store(101, Ordering::Relaxed);
    tracked.download_counter().store(202, Ordering::Relaxed);
    let updated = read_snapshot(&mut stream).await;
    assert_eq!(updated["uploadTotal"], 101);
    assert_eq!(updated["downloadTotal"], 202);
    assert_eq!(updated["connections"][0]["id"], id);
    assert_eq!(updated["connections"][0]["upload"], 101);
    assert_eq!(updated["connections"][0]["download"], 202);

    let http = request(
        address,
        &format!("GET /connections?interval=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{BEARER}\r\n"),
    )
    .await;
    assert!(http.starts_with("HTTP/1.1 200"), "{http}");
    let http: Value = serde_json::from_str(response_body(&http)).expect("HTTP snapshot");
    assert_eq!(http["connections"], updated["connections"]);
    // Registering a tracker record manually does not admit a listener socket.
    assert_eq!(updated.get("tcpAdmission"), empty.get("tcpAdmission"));
    assert_eq!(http.get("tcpAdmission"), empty.get("tcpAdmission"));
    assert_eq!(updated.get("udpQueues"), empty.get("udpQueues"));
    assert_eq!(http.get("udpQueues"), empty.get("udpQueues"));
    assert_eq!(http["udpQuality"], empty["udpQuality"]);
    assert_eq!(http["quicFallback"], empty["quicFallback"]);
    assert_eq!(http["hysteria2Udp"], empty["hysteria2Udp"]);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(http["memory"].as_u64().expect("RSS") > 0);
    let close = request(
        address,
        &format!(
            "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{BEARER}\r\n"
        ),
    )
    .await;
    assert!(close.starts_with("HTTP/1.1 204"), "{close}");
    timeout(Duration::from_secs(1), tracked.closed())
        .await
        .expect("close notification");
    drop(tracked);
    let gone = timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = read_snapshot(&mut stream).await;
            if snapshot["connections"] == json!([]) {
                break snapshot;
            }
        }
    })
    .await
    .expect("connection removal timeout");
    assert_eq!(gone["uploadTotal"], 101);
    assert_eq!(gone["downloadTotal"], 202);
}

#[tokio::test]
async fn connections_reports_adaptive_quic_enabled_over_http_and_websocket() {
    let config = Config {
        adaptive_quic: true,
        ..dashboard_config()
    };
    let engine = Arc::new(Engine::new(config).expect("engine"));
    let server = start_controller(engine, None).await;
    let address = server.address();

    let mut stream = open_websocket(address, "/connections?interval=250", "").await;
    let event = read_snapshot(&mut stream).await;
    assert_eq!(event["quicFallback"]["enabled"], true);
    assert_eq!(
        event["hysteria2Udp"],
        json!({
            "fragmentedSends": 0,
            "fragmentsReceived": 0,
            "reassembled": 0,
            "reassemblyDrops": 0,
            "queueDrops": 0,
        })
    );

    let http = request(
        address,
        "GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(http.starts_with("HTTP/1.1 200"), "{http}");
    let http: Value = serde_json::from_str(response_body(&http)).expect("HTTP snapshot");
    assert_eq!(http["quicFallback"], event["quicFallback"]);
    assert_eq!(http["quicFallback"]["enabled"], true);
    assert_eq!(http["hysteria2Udp"], event["hysteria2Udp"]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn mixed_inbound_reports_live_flow_types_in_http_and_websocket() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::net::{TcpListener, UdpSocket};
    use xudao_config::{GroupKind, Inbound, InboundProtocols, Mode, ProxyGroup};

    async fn socks_request(proxy: SocketAddr, request: [u8; 10]) -> (TcpStream, [u8; 10]) {
        let mut client = TcpStream::connect(proxy).await.expect("SOCKS connect");
        client.write_all(&[5, 1, 0]).await.expect("SOCKS greeting");
        let mut method = [0; 2];
        client.read_exact(&mut method).await.expect("SOCKS method");
        assert_eq!(method, [5, 0]);
        client.write_all(&request).await.expect("SOCKS request");
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.expect("SOCKS reply");
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        (client, reply)
    }

    timeout(Duration::from_secs(10), async {
        let config = Config {
            mode: Mode::Rule,
            inbounds: vec![Inbound {
                name: "shared".to_owned(),
                listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                protocols: InboundProtocols::MIXED,
                transparent: false,
                block_quic: false,
            }],
            groups: [
                (
                    "inner".to_owned(),
                    ProxyGroup::new("inner", GroupKind::Select, vec!["DIRECT".to_owned()]),
                ),
                (
                    "outer".to_owned(),
                    ProxyGroup::new(
                        "outer",
                        GroupKind::Select,
                        vec!["inner".to_owned(), "DIRECT".to_owned()],
                    ),
                ),
            ]
            .into(),
            rules: vec![xudao_rules::Rule::parse_mihomo("MATCH,outer").expect("rule")],
            ..dashboard_config()
        };
        let engine = Arc::new(Engine::new(config).expect("engine"));
        let running = Arc::clone(&engine).start().await.expect("mixed inbound");
        let proxy = running.addresses()[0].1;
        let server = start_controller(Arc::clone(&engine), Some(SECRET)).await;
        let address = server.address();
        let origin = format!("Origin: {YACD}\r\n");

        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("TCP origin");
        let target = upstream.local_addr().expect("TCP origin address");
        let mut forward = TcpStream::connect(proxy).await.expect("HTTP proxy connect");
        let get = format!("GET http://{target}/held HTTP/1.1\r\nHost: {target}\r\n\r\n");
        forward.write_all(get.as_bytes()).await.expect("HTTP request");
        let (mut forward_peer, _) = upstream.accept().await.expect("HTTP upstream");
        // The production engine delivers the origin-form target with a canonical
        // Host and one request per connection instead of forwarding the proxy form.
        let expected =
            format!("GET /held HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
        assert_eq!(read_head(&mut forward_peer).await, expected.as_bytes());

        let mut connect = TcpStream::connect(proxy).await.expect("CONNECT proxy connect");
        connect
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .expect("CONNECT request");
        assert!(read_head(&mut connect).await.starts_with(b"HTTP/1.1 200 "));
        let (_connect_peer, _) = upstream.accept().await.expect("CONNECT upstream");

        let mut socks_connect = [5, 1, 0, 1, 127, 0, 0, 1, 0, 0];
        socks_connect[8..].copy_from_slice(&target.port().to_be_bytes());
        let (socks, _) = socks_request(proxy, socks_connect).await;
        let (_socks_peer, _) = upstream.accept().await.expect("SOCKS upstream");

        let udp_origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("UDP origin");
        let (_control, reply) = socks_request(proxy, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        let relay = SocketAddrV4::new(
            Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
            u16::from_be_bytes([reply[8], reply[9]]),
        );
        let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("UDP client");
        let mut datagram = [0, 0, 0, 1, 127, 0, 0, 1, 0, 0, b'x'];
        let port = udp_origin.local_addr().expect("UDP origin address").port();
        datagram[8..10].copy_from_slice(&port.to_be_bytes());
        udp_client.send_to(&datagram, relay).await.expect("SOCKS datagram");
        let mut buffer = [0; 64];
        let (len, from) = udp_origin.recv_from(&mut buffer).await.expect("UDP upstream");
        assert_eq!(&buffer[..len], b"x");
        udp_origin.send_to(b"x", from).await.expect("UDP response");
        let (len, _) = udp_client.recv_from(&mut buffer).await.expect("SOCKS UDP response");
        assert_eq!(&buffer[..len], datagram.as_slice());

        // Switching the path but not the leaf proves established flows keep their own chain.
        engine.select_group("outer", "DIRECT").expect("switch selector");
        let expected = [
            (forward.local_addr().expect("forward source").port(), "tcp", "HTTP"),
            (connect.local_addr().expect("CONNECT source").port(), "tcp", "HTTPS"),
            (socks.local_addr().expect("SOCKS source").port(), "tcp", "Socks5"),
            (udp_client.local_addr().expect("UDP source").port(), "udp", "Socks5"),
        ];
        let mut websocket = open_websocket(address, &format!("/connections?{TOKEN}"), &origin).await;
        let response = request(
            address,
            &format!("GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{BEARER}{origin}\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains(&format!("access-control-allow-origin: {YACD}\r\n")));
        let rest: Value = serde_json::from_str(response_body(&response)).expect("REST snapshot");
        let ws = read_snapshot(&mut websocket).await;
        let admission = engine.tcp_admission_snapshot();
        assert!(admission.active > 0 && admission.accepted > 0);
        assert_eq!(rest["tcpAdmission"], ws["tcpAdmission"]);
        assert_eq!(rest["tcpAdmission"], json!({
            "limit": admission.limit,
            "active": admission.active,
            "accepted": admission.accepted,
            "rejected": admission.rejected,
            "handshakeTimeouts": admission.handshake_timeouts,
            "emfile": admission.emfile,
            "enfile": admission.enfile,
        }));
        for snapshot in [rest, ws] {
            let rows = snapshot["connections"].as_array().expect("connections array");
            assert_eq!(rows.len(), expected.len());
            for (port, network, ingress) in expected {
                let port = port.to_string();
                let row = rows
                    .iter()
                    .find(|row| {
                        row["metadata"]["sourcePort"] == port
                            && row["metadata"]["network"] == network
                    })
                    .expect("tracked flow");
                assert_eq!(row["metadata"]["inboundName"], "shared");
                assert_eq!(row["metadata"]["type"], ingress);
                assert_eq!(row["chains"], json!(["DIRECT", "inner", "outer"]));
            }
        }
        running.shutdown();
    })
    .await
    .expect("mixed inbound flow deadline");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn memory_websocket_streams_rss_and_http_returns_one_snapshot() {
    let (_engine, server) = controller(Some(SECRET)).await;
    let address = server.address();
    let mut stream = open_websocket(
        address,
        &format!("/memory?{TOKEN}"),
        "Origin: https://other-dashboard.example\r\n",
    )
    .await;
    for _ in 0..2 {
        let sample = read_snapshot(&mut stream).await;
        assert!(sample["inuse"].as_u64().expect("RSS") > 0);
        assert_eq!(sample["oslimit"], 0);
        assert!(sample.get("tcpAdmission").is_none());
        assert!(sample.get("udpQueues").is_none());
    }
    let http = request(
        address,
        &format!("GET /memory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{BEARER}\r\n"),
    )
    .await;
    assert!(http.starts_with("HTTP/1.1 200"), "{http}");
    let sample: Value = serde_json::from_str(response_body(&http)).expect("one HTTP snapshot");
    assert!(sample["inuse"].as_u64().expect("RSS") > 0);
    assert_eq!(sample["oslimit"], 0);
    assert!(sample.get("udpQueues").is_none());
}

#[tokio::test]
async fn live_websocket_auth_keeps_query_tokens_out_of_http() {
    let (_engine, server) = controller(Some(SECRET)).await;
    let address = server.address();
    for path in ["/connections", "/memory", "/traffic", "/logs"] {
        for (query, auth) in [("", ""), ("?token=wrong", ""), ("?token=wrong", BEARER)] {
            let response = request(address, &handshake(&format!("{path}{query}"), auth)).await;
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
            assert!(!response.contains("tcpAdmission"));
            assert!(!response.contains("udpQueues"));
        }
        let response = request(
            address,
            &format!("GET {path}?{TOKEN} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        assert!(!response.contains("tcpAdmission"));
        assert!(!response.contains("udpQueues"));
    }
    let response = request(
        address,
        &format!(
            "DELETE /connections?{TOKEN} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    let _connections = open_websocket(address, "/connections", BEARER).await;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _memory = open_websocket(address, "/memory", BEARER).await;
    let _traffic = open_websocket(address, &format!("/traffic?{TOKEN}"), "").await;
    let _logs = open_websocket(address, &format!("/logs?level=info&{TOKEN}"), "").await;
}

#[tokio::test]
async fn secretless_snapshot_websockets_check_browser_origin() {
    let (_engine, server) = controller(None).await;
    let address = server.address();
    let cross_origin = format!("Origin: {LOOKALIKE}\r\n");
    let allowed_origin = format!("Origin: {YACD}\r\n");
    for path in ["/connections", "/memory", "/traffic", "/logs"] {
        let response = request(address, &handshake(path, &cross_origin)).await;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        if path == "/memory" {
            assert!(response.starts_with("HTTP/1.1 501"), "{response}");
            continue;
        }
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        let _same_origin = open_websocket(address, path, "Origin: http://localhost\r\n").await;
        let _allowed_origin = open_websocket(address, path, &allowed_origin).await;
    }
}

#[tokio::test]
async fn secretless_connection_cors_requires_the_configured_origin() {
    let (_engine, server) = controller(None).await;
    let preflight = |origin| {
        format!(
            "OPTIONS /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: authorization\r\n\r\n"
        )
    };
    let allowed = request(server.address(), &preflight(YACD)).await;
    assert!(allowed.starts_with("HTTP/1.1 204"), "{allowed}");
    assert!(allowed.contains(&format!("access-control-allow-origin: {YACD}\r\n")));
    assert!(allowed.contains("access-control-allow-headers: Authorization, Content-Type\r\n"));
    assert!(allowed.contains("vary: Origin\r\n"));
    let denied = request(server.address(), &preflight(LOOKALIKE)).await;
    assert!(!denied.contains("access-control-allow-origin:"), "{denied}");
    assert!(!denied.starts_with("HTTP/1.1 204"), "{denied}");

    let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
    let server = start_controller(engine, None).await;
    let origin = format!("Origin: {YACD}\r\n");
    let denied = request(server.address(), &handshake("/connections", &origin)).await;
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    assert!(!denied.contains("access-control-allow-origin:"), "{denied}");
}

#[tokio::test]
async fn connections_reject_invalid_intervals_before_upgrade() {
    let (_engine, server) = controller(None).await;
    for interval in ["0", "-1", "249", "60001", "invalid", "250&interval=1000"] {
        let path = format!("/connections?interval={interval}");
        let response = request(server.address(), &handshake(&path, "")).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{path}: {response}");
    }
    for path in ["/connections", "/connections?interval="] {
        let uri = path.parse().expect("URI");
        assert_eq!(connection_interval(&uri), Ok(Duration::from_secs(1)));
    }
    let query = "0".repeat(crate::MAX_WEBSOCKET_QUERY_BYTES);
    let response = request(
        server.address(),
        &handshake(&format!("/connections?interval={query}"), ""),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
}

#[tokio::test]
async fn connections_rejects_invalid_websocket_handshake() {
    let (_engine, server) = controller(None).await;
    let raw = handshake("/connections", "");
    let invalid_key = raw.replace("dGhlIHNhbXBsZSBub25jZQ==", "invalid");
    let response = request(server.address(), &invalid_key).await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    let missing_upgrade = raw.replace("close, Upgrade", "close");
    let response = request(server.address(), &missing_upgrade).await;
    assert!(response.starts_with("HTTP/1.1 426"), "{response}");
}

#[test]
fn close_replies_preserve_application_codes_and_require_valid_reasons() {
    let application = b"\x0f\xa0leaving"; // 4000
    assert_eq!(crate::close_reply(application.to_vec()), application);
    for invalid in [&[0][..], &[0x03, 0xee], &[0x03, 0xf7]] {
        assert_eq!(crate::close_reply(invalid.to_vec()), 1002u16.to_be_bytes());
    }
    assert_eq!(
        crate::close_reply(vec![0x03, 0xe8, 0xff]),
        1007u16.to_be_bytes()
    );
}

#[tokio::test]
async fn idle_snapshot_replies_to_masked_ping_and_close_without_waiting_for_a_tick() {
    let (_, server) = controller(None).await;
    let mut stream = open_websocket(server.address(), "/connections?interval=60000", "").await;
    read_snapshot(&mut stream).await;
    timeout(Duration::from_secs(2), async {
        for (opcode, reply, payload) in [
            (0x89, 0x8a, &[0x7f; 125][..]),
            (0x89, 0x8a, &[]),
            (0x88, 0x88, &b"\x03\xe8done"[..]),
        ] {
            let mask = [1, 2, 3, 4];
            let mut frame = vec![opcode, 0x80 | payload.len() as u8];
            frame.extend(mask);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
            stream.write_all(&frame).await.unwrap();
            let mut response = vec![0; 2 + payload.len()];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(response[..2], [reply, payload.len() as u8]);
            assert_eq!(&response[2..], payload);
        }
        assert_stream_ends(&mut stream).await;
    })
    .await
    .expect("control replies before the next snapshot");
}

#[tokio::test]
async fn ping_during_a_stalled_log_frame_preserves_the_frame_boundary() {
    let (client, server) = tokio::io::duplex(8);
    let (mut reader, mut writer) = tokio::io::split(client);
    let (logs, receiver) = broadcast::channel(1);
    let task = tokio::spawn(Feed::Logs(receiver).serve(server));
    logs.send(LogEvent {
        level: "info".into(),
        message: "message".into(),
    })
    .unwrap();
    timeout(Duration::from_secs(2), async {
        assert_eq!(reader.read_u8().await.unwrap(), 0x81);
        let length = reader.read_u8().await.unwrap();
        writer.write_all(&[0x89, 0x80, 1, 2, 3, 4]).await.unwrap();
        let mut payload = vec![0; usize::from(length)];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap()["payload"],
            "message"
        );
        assert_eq!(reader.read_u16().await.unwrap(), 0x8a00);
        writer.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
        assert_eq!(reader.read_u16().await.unwrap(), 0x8800);
        task.await.unwrap();
    })
    .await
    .expect("serialized data and control frames");
    assert_eq!(logs.receiver_count(), 0);
}

#[tokio::test]
async fn live_subscribers_are_bounded_and_close_without_waiting_for_a_tick() {
    let (_engine, server) = controller(None).await;
    let address = server.address();
    let path = "/connections?interval=60000";
    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS {
        streams.push(open_websocket(address, path, "").await);
    }
    let response = request(address, &handshake(path, "")).await;
    assert!(response.starts_with("HTTP/1.1 429"), "{response}");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let response = request(address, &handshake("/memory", "")).await;
        assert!(response.starts_with("HTTP/1.1 429"), "{response}");
    }
    let mut stream = streams.pop().expect("subscriber");
    read_snapshot(&mut stream).await;
    assert!(
        timeout(Duration::from_millis(1250), stream.read_u8())
            .await
            .is_err()
    );
    stream
        .write_all(&[0x88, 0x80, 1, 2, 3, 4])
        .await
        .expect("send masked close frame");
    assert_stream_ends(&mut stream).await;
    let mut replacement = open_websocket(address, path, "").await;
    read_snapshot(&mut replacement).await;
    replacement.shutdown().await.expect("send TCP EOF");
    assert_stream_ends(&mut replacement).await;

    let mut replacement = open_websocket(address, path, "").await;
    read_snapshot(&mut replacement).await;
    drop(server);
    assert_stream_ends(&mut replacement).await;
}

#[tokio::test]
async fn traffic_and_logs_reserve_independent_capacity_and_release_on_disconnect() {
    let (_engine, server) = controller(Some(SECRET)).await;
    let address = server.address();
    let state = Arc::clone(&server.state);
    let mut streams = Vec::new();
    for (path, subscribers) in [
        ("/traffic", &state.live.traffic),
        ("/logs", &state.live.logs),
    ] {
        for _ in 0..MAX_STREAMS {
            streams.push(open_websocket(address, path, BEARER).await);
        }
        assert_eq!(subscribers.slots.available_permits(), 0);
        let full = request(address, &handshake(path, BEARER)).await;
        assert!(full.starts_with("HTTP/1.1 429"), "{full}");
        let denied = request(address, &handshake(path, "")).await;
        assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
        let invalid = handshake(path, BEARER).replace("dGhlIHNhbXBsZSBub25jZQ==", "invalid");
        let invalid = request(address, &invalid).await;
        assert!(invalid.starts_with("HTTP/1.1 400"), "{invalid}");
        let http = request(
            address,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{BEARER}\r\n"),
        )
        .await;
        assert!(http.starts_with("HTTP/1.1 426"), "{http}");

        let mut closing = streams.pop().expect("subscriber");
        closing
            .write_all(&[0x88, 0x80, 1, 2, 3, 4])
            .await
            .expect("masked close");
        assert_stream_ends(&mut closing).await;
        let mut replacement = open_websocket(address, path, BEARER).await;
        replacement.shutdown().await.expect("send TCP EOF");
        assert_stream_ends(&mut replacement).await;
        streams.push(open_websocket(address, path, BEARER).await);
    }

    let mut connections = open_websocket(address, "/connections", BEARER).await;
    assert_eq!(
        read_snapshot(&mut connections).await["connections"],
        json!([])
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut memory = open_websocket(address, "/memory", BEARER).await;
        assert!(read_snapshot(&mut memory).await["inuse"].is_u64());
    }
    drop(server);
    for mut stream in streams {
        assert_stream_ends(&mut stream).await;
    }
    assert_eq!(state.live.traffic.slots.available_permits(), MAX_STREAMS);
    assert_eq!(state.live.logs.slots.available_permits(), MAX_STREAMS);
}

// A single buffered byte stalls the writer within the first frame on every platform.
async fn slow_client(
    path: &str,
    subscribers: &Subscribers,
    subscribe: impl Fn() -> Feed,
) -> tokio::io::DuplexStream {
    let (mut client, server) = tokio::io::duplex(1);
    let service = hyper::service::service_fn(|request| {
        let response = subscribers.upgrade(request.map(axum::body::Body::new), &subscribe);
        std::future::ready(Ok::<_, std::convert::Infallible>(
            response.expect("upgrade"),
        ))
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(server), service)
        .with_upgrades();
    let handshake = async {
        client
            .write_all(handshake(path, "").as_bytes())
            .await
            .expect("handshake");
        read_head(&mut client).await
    };
    let (result, head) = timeout(Duration::from_secs(2), async {
        tokio::join!(connection, handshake)
    })
    .await
    .expect("upgrade deadline");
    result.expect("HTTP connection");
    assert!(head.starts_with(b"HTTP/1.1 101"));
    client
}

#[tokio::test]
async fn stalled_writes_time_out_and_release_slots_and_log_subscription() {
    check_stalled_writes(false).await;
}

#[tokio::test]
async fn shutdown_cancels_stalled_writes_before_the_deadline() {
    check_stalled_writes(true).await;
}

#[tokio::test]
async fn shutdown_cancels_a_stalled_pong_and_releases_the_log_slot() {
    let (_, server) = controller(None).await;
    let state = Arc::clone(&server.state);
    let subscribers = &state.live.logs;
    let (logs, _) = broadcast::channel(1);
    let mut client = slow_client("/logs", subscribers, || Feed::Logs(logs.subscribe())).await;
    timeout(Duration::from_secs(1), async {
        client
            .write_all(&[0x89, 0x81, 1, 2, 3, 4, 42])
            .await
            .unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 0x8a);
        drop(server);
        let _all = subscribers
            .slots
            .acquire_many(MAX_STREAMS as u32)
            .await
            .unwrap();
        assert_eq!(logs.receiver_count(), 0);
    })
    .await
    .expect("release the stalled reply before the write timeout");
}

async fn check_stalled_writes(shutdown: bool) {
    let (engine, server) = controller(None).await;
    let state = Arc::clone(&server.state);
    let live = &state.live;
    let (logs, _) = broadcast::channel(1);
    let mut log_client = slow_client("/logs", &live.logs, || Feed::Logs(logs.subscribe())).await;
    let mut traffic_client = slow_client("/traffic", &live.traffic, || {
        Feed::Traffic(Arc::clone(&engine))
    })
    .await;
    let started = tokio::time::Instant::now();
    logs.send(LogEvent {
        level: "info".into(),
        message: "stalled".into(),
    })
    .expect("log subscriber");
    timeout(Duration::from_secs(3), async {
        for client in [&mut log_client, &mut traffic_client] {
            assert_eq!(client.read_u8().await.expect("frame start"), 0x81);
        }
    })
    .await
    .expect("both writes started");
    for subscribers in [&live.logs, &live.traffic] {
        assert_eq!(subscribers.slots.available_permits(), MAX_STREAMS - 1);
    }
    let deadline = if shutdown {
        drop(server);
        Duration::from_secs(1)
    } else {
        WRITE_TIMEOUT + Duration::from_secs(2)
    };
    timeout(deadline, async {
        for subscribers in [&live.logs, &live.traffic] {
            let _all = subscribers
                .slots
                .acquire_many(MAX_STREAMS as u32)
                .await
                .expect("open semaphore");
            if !shutdown {
                assert!(started.elapsed() >= WRITE_TIMEOUT);
            }
        }
    })
    .await
    .expect("stalled subscriber retained its slot");
    assert_eq!(logs.receiver_count(), 0);
}

async fn assert_stream_ends(stream: &mut TcpStream) {
    let mut ending = Vec::new();
    timeout(Duration::from_secs(1), stream.read_to_end(&mut ending))
        .await
        .expect("server should close without waiting for the next frame")
        .expect("read EOF");
}

fn assert_keys_in_order(json: &str, keys: &[&str]) {
    let mut offset = 0;
    for key in keys {
        let needle = format!("\"{key}\":");
        let found = json[offset..]
            .find(&needle)
            .unwrap_or_else(|| panic!("missing {needle} after byte {offset} in {json}"));
        offset += found + needle.len();
    }
}

#[tokio::test]
async fn connections_snapshot_serializes_protocol_field_order_types_and_escapes() {
    let (engine, server) = controller(None).await;
    let _tracked = engine
        .track_connection(ConnectionInfo {
            source: "127.0.0.1:12345".parse().expect("client"),
            inbound: "mixed".to_owned(),
            inbound_port: 7890,
            destination: "example.org:443".to_owned(),
            host: Some("exa\"mple\\org\n".to_owned()),
            destination_ip: None,
            destination_port: 443,
            outbound: "DIRECT".to_owned(),
            rule: Some("DomainSuffix,exa\"mple".to_owned()),
            uid: Some(1000),
            process_name: Some("pr\"oc".to_owned()),
            process_path: Some("/tmp/a\\b".to_owned()),
        })
        .expect("track connection");
    let snapshot = Snapshot::Connections
        .read(&server.state)
        .await
        .expect("connections snapshot");
    let raw = serde_json::to_string(&snapshot).expect("serialize snapshot");

    let mut top = vec![
        "connections",
        "downloadTotal",
        "hysteria2Udp",
        "memory",
        "quicFallback",
    ];
    #[cfg(target_os = "linux")]
    top.push("tcpAdmission");
    top.push("udpQuality");
    #[cfg(target_os = "linux")]
    top.push("udpQueues");
    top.push("uploadTotal");
    assert_keys_in_order(&raw, &top);

    assert_keys_in_order(
        &raw,
        &[
            "chains",
            "download",
            "id",
            "metadata",
            "rule",
            "rulePayload",
            "start",
            "upload",
        ],
    );

    let mut metadata = vec!["destinationIP", "destinationPort"];
    #[cfg(target_os = "linux")]
    metadata.extend(["domainSource", "domainStatus"]);
    metadata.extend([
        "host",
        "inboundName",
        "inboundPort",
        "network",
        "process",
        "processPath",
        "remoteDestination",
        "sourceIP",
        "sourcePort",
        "type",
        "uid",
    ]);
    assert_keys_in_order(&raw, &metadata);

    assert!(raw.contains("exa\\\"mple\\\\org\\n"));
    let value: Value = serde_json::from_str(&raw).expect("raw JSON");
    let row = &value["connections"][0];
    let meta = &row["metadata"];
    assert!(row["id"].is_string());
    assert!(row["upload"].is_u64());
    assert!(row["download"].is_u64());
    assert!(row["chains"].is_array());
    assert_eq!(row["rulePayload"], "");
    assert_eq!(meta["destinationIP"], "");
    assert!(meta["destinationPort"].is_string());
    assert_eq!(meta["destinationPort"], "443");
    assert!(meta["sourcePort"].is_string());
    assert_eq!(meta["sourcePort"], "12345");
    assert!(meta["inboundPort"].is_u64());
    assert_eq!(meta["inboundPort"], 7890);
    assert!(meta["uid"].is_u64());
    assert_eq!(meta["uid"], 1000);
    assert_eq!(meta["host"], "exa\"mple\\org\n");
    assert_eq!(meta["process"], "pr\"oc");
    assert_eq!(meta["processPath"], "/tmp/a\\b");
    assert_eq!(row["rule"], "DomainSuffix,exa\"mple");
}

#[tokio::test]
async fn secretless_active_operations_check_browser_origin() {
    let (_engine, server) = controller(None).await;
    let address = server.address();
    let cross = "Origin: https://lookalike.example\r\n";
    for request_line in [
        "GET /providers/proxies/none/healthcheck HTTP/1.1",
        "PUT /providers/proxies/none HTTP/1.1",
        "PUT /providers/rules/none HTTP/1.1",
        "GET /dns/query?name=example.org HTTP/1.1",
        "DELETE /connections HTTP/1.1",
        "DELETE /connections/1 HTTP/1.1",
        "GET /proxies/DIRECT/delay?url=http://127.0.0.1/ HTTP/1.1",
        "GET /group/GLOBAL/delay?url=http://127.0.0.1/ HTTP/1.1",
    ] {
        let response = request(
            address,
            &format!("{request_line}\r\nHost: localhost\r\n{cross}Connection: close\r\n\r\n"),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{request_line}: {response}"
        );
    }

    let same = "Origin: http://localhost\r\n";
    let response = request(
        address,
        &format!(
            "DELETE /connections HTTP/1.1\r\nHost: localhost\r\n{same}Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    let (_engine, secret_server) = controller(Some("test-secret")).await;
    let response = request(
        secret_server.address(),
        &format!(
            "DELETE /connections HTTP/1.1\r\nHost: localhost\r\n{cross}Authorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
}

async fn controller_with_origins(origins: &[&str]) -> (Arc<Engine>, ApiServer) {
    let config = Config {
        external_controller_cors: Some(ExternalControllerCors {
            allow_origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
            allow_private_network: false,
        }),
        ..Config::default()
    };
    let engine = Arc::new(Engine::new(config).expect("engine"));
    let server = start_controller(Arc::clone(&engine), None).await;
    (engine, server)
}

#[tokio::test]
async fn wildcard_cors_rejects_malformed_origins_before_browser_work() {
    let (_engine, server) = controller_with_origins(&["*"]).await;
    let address = server.address();
    let mut paths = vec!["/traffic", "/logs", "/connections"];
    if cfg!(any(target_os = "linux", target_os = "android")) {
        paths.push("/memory");
    }
    for origin in [
        "http://localhost?x=1",
        "http://localhost#frag",
        "http://user:secret@localhost",
        "http://localhost:abc",
        "http://localhost:70000",
        "http://",
        "http://[bad]",
        "http://localhost,http://evil.example",
        "http://localhost/",
        "http://999.1.1.1",
        "http://localhost:8080:80",
        "https://localhost:443:80",
        "http://[::1]:8080:80",
    ] {
        for path in &paths {
            let response =
                request(address, &handshake(path, &format!("Origin: {origin}\r\n"))).await;
            assert!(
                response.starts_with("HTTP/1.1 403"),
                "{origin} {path}: {response}"
            );
        }
        let response = request(
            address,
            &format!(
                "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403"), "{origin}: {response}");
    }

    let _ = open_websocket(address, "/traffic", "Origin: https://dashboard.example\r\n").await;
    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://dashboard.example\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
}

#[tokio::test]
async fn wildcard_and_exact_lists_keep_custom_and_opaque_origins() {
    let mut paths = vec!["/traffic", "/logs", "/connections"];
    if cfg!(any(target_os = "linux", target_os = "android")) {
        paths.push("/memory");
    }
    async fn delete(address: SocketAddr, origin: &str) -> String {
        request(
            address,
            &format!(
                "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await
    }

    let (_engine, wildcard) = controller_with_origins(&["*"]).await;
    for origin in ["app://xudao", "tauri://localhost", "null"] {
        for path in &paths {
            let _ =
                open_websocket(wildcard.address(), path, &format!("Origin: {origin}\r\n")).await;
        }
        let response = delete(wildcard.address(), origin).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{origin}: {response}");
    }

    let (_engine, exact) = controller_with_origins(&["app://xudao", "null"]).await;
    for origin in ["app://xudao", "null"] {
        let response = delete(exact.address(), origin).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{origin}: {response}");
    }
    let response = delete(exact.address(), "tauri://localhost").await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");

    for origins in [&["https://other.example"][..], &[][..]] {
        let (_engine, restricted) = controller_with_origins(origins).await;
        for origin in ["app://xudao", "tauri://localhost", "null"] {
            let response = delete(restricted.address(), origin).await;
            assert!(
                response.starts_with("HTTP/1.1 403"),
                "{origins:?} {origin}: {response}"
            );
        }
    }

    let (_engine, secret) = controller(Some("test-secret")).await;
    let response = request(
        secret.address(),
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
}

#[tokio::test]
async fn explicitly_listed_custom_scheme_origins_stay_functional() {
    let (_engine, server) =
        controller_with_origins(&["tauri://localhost", "app://shell.test"]).await;
    let address = server.address();
    for origin in ["tauri://localhost", "app://shell.test"] {
        let _ = open_websocket(address, "/traffic", &format!("Origin: {origin}\r\n")).await;
        let response = request(
            address,
            &format!(
                "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 204"), "{origin}: {response}");
    }
    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nOrigin: https://not-listed.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
}

#[tokio::test]
async fn origin_authority_edges_keep_trusted_spellings_and_reject_conflicts() {
    let (_engine, server) = controller(None).await;
    let address = server.address();
    let delete = |origin: &str, host: &str, site: &str| {
        format!(
            "DELETE /connections HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{site}Connection: close\r\n\r\n"
        )
    };
    for (origin, host, site) in [
        ("http://localhost:80", "localhost", ""),
        ("http://[::1]:8080", "[::1]:8080", ""),
        ("http://[::1]:80", "[::1]", ""),
        ("http://[::1]:80", "[::1]:80", ""),
        (
            "https://localhost:443",
            "localhost",
            "Sec-Fetch-Site: same-origin\r\n",
        ),
        (
            "https://[::1]:443",
            "[::1]",
            "Sec-Fetch-Site: same-origin\r\n",
        ),
        (
            "https://[::1]:443",
            "[::1]:443",
            "Sec-Fetch-Site: same-origin\r\n",
        ),
    ] {
        let response = request(address, &delete(origin, host, site)).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{origin}: {response}");
    }
    let response = request(
        address,
        &delete(
            "http://localhost",
            "localhost",
            "Sec-Fetch-Site: cross-site\r\n",
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    for host in ["demo.test:9130:80", "demo.test:+80", "demo.test:080:80"] {
        let response = request(address, &delete("http://demo.test:9130", host, "")).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{host}: {response}");
    }
    for (first, second) in [("localhost", "other.test"), ("other.test", "localhost")] {
        let response = request(
            address,
            &format!(
                "DELETE /connections HTTP/1.1\r\nHost: {first}\r\nHost: {second}\r\nOrigin: http://localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{first},{second}: {response}"
        );
    }
    let response = request(
        address,
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nHost: other.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let (_engine, listed) = controller_with_origins(&["https://dashboard.example:443"]).await;
    let response = request(
        listed.address(),
        &delete(
            "https://dashboard.example:443",
            "localhost",
            "Sec-Fetch-Site: cross-site\r\n",
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    let response = request(
        listed.address(),
        "DELETE /connections HTTP/1.1\r\nHost: localhost\r\nHost: other.test\r\nOrigin: https://dashboard.example:443\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let (_engine, wildcard) = controller_with_origins(&["*"]).await;
    let response = request(
        wildcard.address(),
        &delete(
            "http://[::1]:80",
            "localhost",
            "Sec-Fetch-Site: cross-site\r\n",
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    let response = request(
        wildcard.address(),
        &delete(
            "https://xn--bcher-kva.example",
            "localhost",
            "Sec-Fetch-Site: cross-site\r\n",
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let (_engine, exact) = controller_with_origins(&["https://[::1]:443"]).await;
    let response = request(
        exact.address(),
        &delete(
            "https://[::1]:443",
            "localhost",
            "Sec-Fetch-Site: cross-site\r\n",
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let (_engine, empty_port) = controller_with_origins(&["app://shell.test:"]).await;
    let response = request(
        empty_port.address(),
        &delete("app://shell.test:", "localhost", ""),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let response = request(
        empty_port.address(),
        &handshake("/traffic", "Origin: app://shell.test:\r\n"),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
}
