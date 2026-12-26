use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time;
use xudao_config::{Config, parse_mihomo};
use xudao_core::Engine;
use xudao_proxy::{ConnectionMeta, InboundType, ProxyError, Target, TrafficHandler};

const WAIT: Duration = Duration::from_secs(3);

async fn fixture_config(kind: &str) -> (Config, TcpSocket, TcpListener) {
    // Keep the port reserved even when the test needs a refused TCP connection.
    let primary = TcpSocket::new_v4().unwrap();
    primary.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = parse_mihomo(&format!(
        r#"
mixed-port: 7890
proxies:
  - {{name: primary, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: backup, type: http, server: 127.0.0.1, port: {}}}
proxy-groups:
  - {{name: outer, type: select, proxies: [auto, REJECT]}}
  - {{name: auto, type: {kind}, proxies: [primary, backup]}}
rules: ['DOMAIN,origin.test,outer', 'MATCH,REJECT']
"#,
        primary.local_addr().unwrap().port(),
        backup.local_addr().unwrap().port(),
    ))
    .unwrap()
    .config;
    (config, primary, backup)
}

async fn fixture(kind: &str) -> (Arc<Engine>, TcpSocket, TcpListener) {
    let (config, primary, backup) = fixture_config(kind).await;
    let engine = Arc::new(Engine::new(config).unwrap());
    engine.health().record("primary", Some(10));
    engine.health().record("backup", Some(50));
    assert_eq!(engine.group_now("auto").as_deref(), Some("primary"));
    (engine, primary, backup)
}

async fn flow(engine: &Arc<Engine>) -> (TcpStream, JoinHandle<xudao_proxy::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (stream, source) = listener.accept().await.unwrap();
    let meta = ConnectionMeta {
        inbound: "mixed".into(),
        inbound_port: addr.port(),
        source,
        client_remote: None,
        process: None,
    };
    let engine = Arc::clone(engine);
    let task = tokio::spawn(async move {
        let target = Target::parse_authority("origin.test:443").unwrap();
        engine
            .handle_tcp_with_inbound_type(target, Box::new(stream), meta, InboundType::Socks5)
            .await
    });
    (client, task)
}

async fn socks_connect(primary: &TcpListener) -> TcpStream {
    let (mut peer, _) = primary.accept().await.unwrap();
    let mut greeting = [0; 3];
    peer.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    peer.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 18];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"\x05\x01\x00\x03\x0borigin.test\x01\xbb");
    peer
}

async fn http_connect(backup: &TcpListener) -> TcpStream {
    let (mut peer, _) = backup.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096);
        head.push(peer.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"CONNECT origin.test:443 HTTP/1.1\r\n"));
    peer
}

fn check_backup_route(engine: &Engine, client: &TcpStream, uploaded: usize) {
    let connections = engine.tracker().snapshot().connections;
    assert_eq!(connections.len(), 1);
    let route = &connections[0];
    assert_eq!(route.network.as_str(), "tcp");
    assert_eq!(route.source, client.local_addr().unwrap());
    assert_eq!(route.inbound, "mixed");
    assert_eq!(route.inbound_type, InboundType::Socks5);
    assert_eq!(route.inbound_port, client.peer_addr().unwrap().port());
    assert_eq!(route.destination, "origin.test:443");
    assert_eq!(route.destination_ip, None);
    assert_eq!(route.destination_port, 443);
    assert_eq!(route.host.as_deref(), Some("origin.test"));
    assert_eq!(route.rule.as_deref(), Some("Domain,origin.test"));
    assert_eq!(
        route.chains().collect::<Vec<_>>(),
        ["backup", "auto", "outer"]
    );
    assert_eq!((route.upload(), route.download()), (uploaded as u64, 2));
}

#[tokio::test]
async fn stalled_url_test_retries_once_and_reuses_the_backup() {
    time::timeout(Duration::from_secs(9), async {
        let (engine, primary, backup) = fixture("url-test").await;
        let primary = primary.listen(1).unwrap();
        engine.health().set_selected("auto", "primary");
        for (index, payload) in [b"first", b"again"].into_iter().enumerate() {
            let (mut client, task) = flow(&engine).await;
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
            if index == 0 {
                let mut stalled = socks_connect(&primary).await;
                // Skip only the quiet interval. Run the loopback reads on real time.
                time::pause();
                time::timeout(Duration::from_secs(4), backup.accept())
                    .await
                    .expect_err("backup dialed before the primary setup budget elapsed");
                time::advance(Duration::from_secs(2)).await;
                time::resume();
                let n = time::timeout(Duration::from_secs(1), stalled.read(&mut [0]))
                    .await
                    .expect("stalled SOCKS CONNECT still open past the five-second cutoff")
                    .unwrap();
                assert_eq!(n, 0, "payload on primary");
            }

            let mut peer = tokio::select! {
                biased;
                _ = primary.accept() => panic!("redialed the stalled primary"),
                peer = http_connect(&backup) => peer,
            };
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            peer.write_all(b"ok").await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");

            check_backup_route(&engine, &client, payload.len());
            drop(peer);
            task.await.unwrap().unwrap();
            assert!(engine.tracker().snapshot().connections.is_empty());
            assert_eq!(engine.group_now("auto").as_deref(), Some("backup"));
        }
        assert_eq!(engine.tracker().totals(), (10, 4));
    })
    .await
    .expect("backup round trips timed out");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn refused_url_test_primary_retries_the_steady_backup_and_confirms_on_first_byte() {
    use xudao_config::Outbound;

    time::timeout(WAIT, async {
        let (mut config, primary, backup) = fixture_config("url-test").await;
        let noisy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let Outbound::Http(mut proxy) = config.outbounds["backup"].clone() else {
            panic!("expected an HTTP backup");
        };
        proxy.port = noisy.local_addr().unwrap().port();
        config
            .outbounds
            .insert("noisy".into(), Outbound::Http(proxy));
        let group = config.groups.get_mut("auto").unwrap();
        group.members.insert(1, "noisy".into());
        let engine = Arc::new(Engine::new(config).unwrap());
        engine.health().record("primary", Some(10));
        engine.health().set_selected("auto", "primary");
        for delay in [800, 800, 5] {
            engine.health().record("noisy", Some(delay));
            engine.health().record("backup", Some(120));
        }
        assert_eq!(engine.group_now("auto").as_deref(), Some("primary"));

        let exchange = async |payload: &[u8], before_reply: &str| {
            let (mut client, task) = flow(&engine).await;
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut peer = tokio::select! {
                biased;
                _ = noisy.accept() => panic!("one fast probe displaced the steady backup"),
                peer = http_connect(&backup) => peer,
            };
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            assert_eq!(engine.group_now("auto").as_deref(), Some(before_reply));
            peer.write_u8(b'o').await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'o');
            assert_eq!(engine.group_now("auto").as_deref(), Some("backup"));
            peer.write_u8(b'k').await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'k');
            check_backup_route(&engine, &client, payload.len());
            drop(peer);
            task.await.unwrap().unwrap();
            assert!(engine.tracker().snapshot().connections.is_empty());
        };

        exchange(b"first", "primary").await;
        // Make an accidental second attempt on the primary observable.
        let primary = primary.listen(1).unwrap();
        tokio::select! {
            biased;
            _ = primary.accept() => panic!("redialed the refused primary"),
            () = exchange(b"again", "backup") => {}
        }
        assert_eq!(engine.health().selected("auto").as_deref(), Some("primary"));
        assert_eq!(engine.tracker().totals(), (10, 4));
    })
    .await
    .expect("steady backup round trips timed out");
}

#[tokio::test]
async fn api_close_cancels_a_stalled_fallback_retry() {
    time::timeout(WAIT, async {
        let (engine, _refused, backup) = fixture("fallback").await;
        let (mut client, mut task) = flow(&engine).await;
        let mut peer = tokio::select! {
            result = &mut task => panic!("flow ended before the backup CONNECT: {result:?}"),
            peer = http_connect(&backup) => peer,
        };
        let connections = engine.tracker().snapshot().connections;
        assert_eq!(connections.len(), 1);
        assert!(engine.tracker().close(connections[0].id));
        task.await.unwrap().unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(engine.tracker().snapshot().connections.is_empty());
        assert_eq!(engine.group_now("auto").as_deref(), Some("primary"));
    })
    .await
    .expect("API close should cancel the retry before its handshake deadline");
}

async fn terminal_error(
    backup: &TcpListener,
    task: JoinHandle<xudao_proxy::Result<()>>,
) -> ProxyError {
    tokio::select! {
        biased;
        _ = backup.accept() => panic!("unexpected retry to the backup"),
        result = task => result.unwrap().unwrap_err(),
        _ = time::sleep(WAIT) => panic!("flow did not terminate"),
    }
}

#[tokio::test]
async fn pinned_refused_primary_does_not_retry() {
    let (engine, _refused, backup) = fixture("url-test").await;
    engine.select_group("auto", "primary").unwrap();
    let (_client, task) = flow(&engine).await;
    let error = terminal_error(&backup, task).await;
    assert!(matches!(error, ProxyError::Io(e) if e.kind() == ErrorKind::ConnectionRefused));
}

#[tokio::test]
async fn socks_refusal_does_not_retry() {
    let (engine, primary, backup) = fixture("fallback").await;
    let primary = primary.listen(1).unwrap();
    let (_client, task) = flow(&engine).await;
    let mut peer = time::timeout(WAIT, socks_connect(&primary)).await.unwrap();
    peer.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(matches!(
        terminal_error(&backup, task).await,
        ProxyError::Protocol(_)
    ));
}

#[tokio::test]
async fn reset_after_relaying_payload_does_not_retry() {
    let (engine, primary, backup) = fixture("fallback").await;
    let primary = primary.listen(1).unwrap();
    let (mut client, task) = flow(&engine).await;
    let mut peer = time::timeout(WAIT, socks_connect(&primary)).await.unwrap();
    peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    client.write_u8(42).await.unwrap();
    assert_eq!(
        time::timeout(WAIT, peer.read_u8()).await.unwrap().unwrap(),
        42
    );
    peer.set_zero_linger().unwrap();
    drop(peer);
    let error = terminal_error(&backup, task).await;
    assert!(matches!(error, ProxyError::Io(e) if e.kind() == ErrorKind::ConnectionReset));
}
