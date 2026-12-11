use std::net::SocketAddr;
use std::sync::atomic::Ordering;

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

async fn controller(secret: Option<&str>) -> (Arc<Engine>, ApiServer) {
    let config = Config {
        external_controller_cors: Some(ExternalControllerCors {
            allow_origins: vec!["https://dashboard.example".to_owned()],
            allow_private_network: false,
        }),
        ..Config::default()
    };
    let engine = Arc::new(Engine::new(config).expect("engine"));
    let server = start(
        Arc::clone(&engine),
        ApiConfig {
            listen: "127.0.0.1:0".parse().expect("listen"),
            secret: secret.map(str::to_owned),
        },
    )
    .await
    .expect("API server");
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
}

#[tokio::test]
async fn live_websocket_auth_keeps_query_tokens_out_of_http() {
    let (_engine, server) = controller(Some(SECRET)).await;
    let address = server.address();
    for path in ["/connections", "/memory"] {
        for (query, auth) in [("", ""), ("?token=wrong", ""), ("?token=wrong", BEARER)] {
            let response = request(address, &handshake(&format!("{path}{query}"), auth)).await;
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        }
        let response = request(
            address,
            &format!("GET {path}?{TOKEN} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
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
    let cross_origin = "Origin: https://other-dashboard.example\r\n";
    for path in ["/connections", "/memory"] {
        let response = request(address, &handshake(path, cross_origin)).await;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        if path == "/memory" {
            assert!(response.starts_with("HTTP/1.1 501"), "{response}");
            continue;
        }
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        let _same_origin = open_websocket(address, path, "Origin: http://localhost\r\n").await;
        let _allowed_origin =
            open_websocket(address, path, "Origin: https://dashboard.example\r\n").await;
    }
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

async fn assert_stream_ends(stream: &mut TcpStream) {
    let mut ending = Vec::new();
    timeout(Duration::from_secs(1), stream.read_to_end(&mut ending))
        .await
        .expect("server should close without waiting for the next snapshot")
        .expect("read EOF");
}
