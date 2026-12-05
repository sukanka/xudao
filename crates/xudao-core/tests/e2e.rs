use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use xudao_config::{Config, GroupKind, Inbound, InboundProtocols, ProxyGroup};
use xudao_core::Engine;
use xudao_rules::Rule;

#[test]
fn selects_proxy_group_member() {
    let mut config = test_config();
    config
        .groups
        .get_mut("auto")
        .expect("group")
        .members
        .push("REJECT".to_string());
    let engine = Engine::new(config).expect("engine");
    assert_eq!(engine.group_now("auto").as_deref(), Some("DIRECT"));
    engine
        .select_group("auto", "REJECT")
        .expect("select group member");
    assert_eq!(engine.group_now("auto").as_deref(), Some("REJECT"));
}

#[tokio::test]
async fn health_checks_update_group_state() {
    timeout(Duration::from_secs(5), async {
        let health_server = spawn_health_server().await;
        let mut config = test_config();
        let mut group = ProxyGroup::new("auto", GroupKind::UrlTest, vec!["DIRECT".to_string()]);
        group.url = Some(format!("http://{health_server}/generate_204"));
        group.interval_secs = Some(1);
        config.groups.insert("auto".to_string(), group);

        let engine = Arc::new(Engine::new(config).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");

        let mut entry = None;
        for _ in 0..30 {
            entry = engine.health_entry("DIRECT");
            if entry.as_ref().and_then(|health| health.delay).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let entry = entry.expect("health entry");
        assert!(entry.alive, "health check should succeed");
        assert!(entry.delay.is_some(), "health check should record latency");

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

async fn spawn_health_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("health bind");
    let address = listener.local_addr().expect("health address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    address
}

#[tokio::test]
async fn socks5_and_http_connect_reach_direct_target() {
    timeout(Duration::from_secs(10), async {
        let echo = echo_server().await;
        let (proxy, server) = start_proxy().await;

        socks5_roundtrip(proxy, echo).await;
        http_connect_roundtrip(proxy, echo).await;

        server.shutdown();
    })
    .await
    .expect("test timed out");
}

fn test_config() -> Config {
    let mut config = Config::default();
    config.inbounds.push(Inbound {
        name: "mixed".to_string(),
        listen: "127.0.0.1:0".parse().expect("listen address"),
        protocols: InboundProtocols::MIXED,
        transparent: false,
        block_quic: false,
    });
    config.groups.insert(
        "auto".to_string(),
        ProxyGroup::new("auto", GroupKind::Select, vec!["DIRECT".to_string()]),
    );
    config.rules.push(Rule::Match {
        target: "auto".to_string(),
    });
    config
}

async fn start_proxy() -> (SocketAddr, xudao_core::RunningServer) {
    let engine = Arc::new(Engine::new(test_config()).expect("engine"));
    let server = Arc::clone(&engine).start().await.expect("server");
    let address = server.addresses()[0].1;
    (address, server)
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

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(proxy).await.expect("socks connect");
    client
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut greeting = [0u8; 2];
    client
        .read_exact(&mut greeting)
        .await
        .expect("greeting reply");
    assert_eq!(greeting, [0x05, 0x00]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("test target is IPv4");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.expect("socks request");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("socks reply");
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    client
}

async fn socks5_roundtrip(proxy: SocketAddr, target: SocketAddr) {
    let mut client = socks5_connect(proxy, target).await;

    client.write_all(b"ping").await.expect("socks payload");
    let mut payload = [0u8; 4];
    client.read_exact(&mut payload).await.expect("socks echo");
    assert_eq!(&payload, b"ping");
}

#[tokio::test]
async fn tracks_active_connection_bytes() {
    timeout(Duration::from_secs(10), async {
        let echo = echo_server().await;
        let engine = Arc::new(Engine::new(test_config()).expect("engine"));
        let server = Arc::clone(&engine).start().await.expect("server");
        let proxy = server.addresses()[0].1;

        let mut client = socks5_connect(proxy, echo).await;
        client.write_all(b"hello").await.expect("client payload");
        let mut payload = [0u8; 5];
        client.read_exact(&mut payload).await.expect("client echo");
        assert_eq!(&payload, b"hello");

        let mut tracked = None;
        for _ in 0..50 {
            let snapshot = engine.tracker().snapshot();
            if let Some(record) = snapshot.connections.first() {
                if record.upload() >= 5 && record.download() >= 5 {
                    tracked = Some(Arc::clone(record));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let record = tracked.expect("tracked connection with counters");
        assert_eq!(record.inbound, "mixed");
        assert_eq!(record.outbound, "DIRECT");
        assert_eq!(record.destination_port, echo.port());

        drop(client);
        server.shutdown();
    })
    .await
    .expect("test timed out");
}

async fn http_connect_roundtrip(proxy: SocketAddr, target: SocketAddr) {
    let mut client = TcpStream::connect(proxy).await.expect("http connect");
    let authority = target.to_string();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .await
        .expect("http request");
    let head = read_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 200"), "response: {head:?}");

    client.write_all(b"pong").await.expect("http payload");
    let mut payload = [0u8; 4];
    client.read_exact(&mut payload).await.expect("http echo");
    assert_eq!(&payload, b"pong");
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.expect("read head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}
