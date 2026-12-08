//! Integration test for process/UID attribution through the SOCKS inbound.
//!
//! The client socket belongs to the test process, so an exact SOCK_DIAG lookup
//! must report the test's effective UID and `UID` rules must affect routing.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use xudao_config::{Config, FindProcessMode, Inbound, InboundProtocols};
use xudao_core::Engine;
use xudao_rules::Rule;

/// Derive the effective UID without unsafe: a temp file is owned by the euid.
fn current_uid() -> u32 {
    let file = tempfile::NamedTempFile::new().expect("create temp file");
    file.as_file().metadata().expect("temp metadata").uid()
}

fn test_config(rules: Vec<Rule>, mode: Option<FindProcessMode>) -> Config {
    let mut config = Config::default();
    config.inbounds.push(Inbound {
        name: "mixed".to_string(),
        listen: "127.0.0.1:0".parse().expect("listen address"),
        protocols: InboundProtocols::MIXED,
        transparent: false,
        block_quic: false,
    });
    config.rules = rules;
    config.find_process_mode = mode;
    config
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let address = listener.local_addr().expect("echo address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

async fn start(
    rules: Vec<Rule>,
    mode: Option<FindProcessMode>,
) -> (Arc<Engine>, SocketAddr, xudao_core::RunningServer) {
    let engine = Arc::new(Engine::new(test_config(rules, mode)).expect("engine"));
    let server = Arc::clone(&engine).start().await.expect("server");
    let address = server.addresses()[0].1;
    (engine, address, server)
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("methods");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method reply");
    assert_eq!(method, [0x05, 0x00]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("test target must be IPv4");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.expect("connect request");
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.expect("connect reply");
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    stream
}

async fn echo_roundtrip(proxy: SocketAddr, echo: SocketAddr) -> bool {
    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"uid").await.expect("payload");
    let result = timeout(Duration::from_secs(3), async {
        let mut payload = [0u8; 3];
        client.read_exact(&mut payload).await.map(|_| payload)
    })
    .await
    .expect("echo timeout");
    matches!(result, Ok(payload) if payload == *b"uid")
}

async fn start_rejected(mut client: TcpStream) -> bool {
    let result = timeout(Duration::from_secs(3), async {
        let _ = client.write_all(b"uid").await;
        let mut byte = [0u8; 1];
        client.read(&mut byte).await
    })
    .await
    .expect("rejection timeout");
    matches!(result, Ok(0) | Err(_))
}

#[tokio::test]
async fn uid_rule_routes_a_local_socks_client_to_direct() {
    let uid = current_uid();
    let echo = echo_server().await;
    let (_engine, proxy, _server) = start(
        vec![
            Rule::parse_mihomo(&format!("UID,{uid},DIRECT")).expect("rule"),
            Rule::parse_mihomo("MATCH,REJECT").expect("rule"),
        ],
        Some(FindProcessMode::Strict),
    )
    .await;
    assert!(
        echo_roundtrip(proxy, echo).await,
        "UID rule must select DIRECT"
    );
}

#[tokio::test]
async fn uid_rule_rejects_a_local_socks_client() {
    let uid = current_uid();
    let echo = echo_server().await;
    let (_engine, proxy, _server) = start(
        vec![
            Rule::parse_mihomo(&format!("UID,{uid},REJECT")).expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ],
        Some(FindProcessMode::Strict),
    )
    .await;
    let client = socks5_connect(proxy, echo).await;
    assert!(
        start_rejected(client).await,
        "UID rule must reject the connection"
    );
}

#[tokio::test]
async fn find_process_mode_off_disables_uid_attribution() {
    let uid = current_uid();
    let echo = echo_server().await;
    let (_engine, proxy, _server) = start(
        vec![
            Rule::parse_mihomo(&format!("UID,{uid},REJECT")).expect("rule"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("rule"),
        ],
        Some(FindProcessMode::Off),
    )
    .await;
    assert!(
        echo_roundtrip(proxy, echo).await,
        "UID rules must be false when attribution is off"
    );
}
