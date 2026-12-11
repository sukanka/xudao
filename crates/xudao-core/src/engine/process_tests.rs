use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::sync::{atomic::AtomicUsize, mpsc};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xudao_datapath::process::{LinuxProcessResolver, SocketIdentity};
use xudao_proxy::ProcessMetadata;

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct BlockedName {
    release: Mutex<mpsc::Receiver<()>>,
    scans: AtomicUsize,
}

impl ProcessResolver for BlockedName {
    fn verify_socket(&self, query: ProcessQuery) -> Option<SocketIdentity> {
        LinuxProcessResolver::new().verify_socket(query)
    }

    fn resolve_process(&self, _: ProcessQuery, _: SocketIdentity) -> Option<ProcessMetadata> {
        self.scans.fetch_add(1, Ordering::SeqCst);
        self.release
            .lock()
            .expect("fixture lock")
            .recv_timeout(TEST_TIMEOUT)
            .ok()?;
        None
    }
}

struct BlockedVerification {
    started: Notify,
    release: Mutex<mpsc::Receiver<()>>,
}

impl ProcessResolver for BlockedVerification {
    fn verify_socket(&self, _: ProcessQuery) -> Option<SocketIdentity> {
        self.started.notify_one();
        self.release
            .lock()
            .expect("fixture lock")
            .recv_timeout(TEST_TIMEOUT)
            .expect("release verifier");
        None
    }

    fn resolve_process(&self, _: ProcessQuery, _: SocketIdentity) -> Option<ProcessMetadata> {
        panic!("name lookup requires a verified socket");
    }
}

fn connection(local: SocketAddr, remote: SocketAddr) -> ConnectionMeta {
    ConnectionMeta {
        inbound: Arc::from("fixture"),
        inbound_port: remote.port(),
        source: local,
        client_remote: Some(remote),
        process: None,
    }
}

async fn check_uid_route(local: SocketAddr, remote: SocketAddr, network: Network) {
    let uid = rustix::process::geteuid().as_raw();
    let target = Target::new(TargetHost::Ip(remote.ip()), remote.port()).expect("target");
    for mode in [FindProcessMode::Strict, FindProcessMode::Always] {
        let config = Config {
            find_process_mode: Some(mode),
            rules: vec![
                Rule::parse_mihomo(&format!("UID,{uid},REJECT")).expect("UID rule"),
                Rule::parse_mihomo("MATCH,DIRECT").expect("fallback"),
            ],
            ..Config::default()
        };
        let (release, wait) = mpsc::channel();
        let resolver = Arc::new(BlockedName {
            release: Mutex::new(wait),
            scans: AtomicUsize::new(0),
        });
        let shared = Arc::new(SharedState {
            process_resolver: resolver.clone(),
            process_name_workers: Arc::new(Semaphore::new(1)),
            ..SharedState::new()
        });
        let state = Engine::with_shared(config, Arc::clone(&shared))
            .expect("engine")
            .current();
        // The first lookup times out in the scan. The next lookup finds the scan permit still held.
        for _ in 0..2 {
            let mut meta = connection(local, remote);
            let route = state
                .select(&target, None, &mut meta, network)
                .await
                .expect("route");
            assert_eq!(route.outbound_name, REJECT);
            let owner = meta.process.expect("verified socket owner");
            assert!(
                owner.uid == uid
                    && owner.pid.is_none()
                    && owner.name.is_none()
                    && owner.path.is_none()
            );
            assert_eq!(resolver.scans.load(Ordering::SeqCst), 1);
            assert_eq!(shared.process_name_workers.available_permits(), 0);
            assert_eq!(shared.socket_workers.available_permits(), SOCKET_WORKERS);
        }
        release.send(()).expect("unblock scan");
    }
}

#[tokio::test]
async fn tcp_uid_route_survives_name_timeout_and_saturation() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
    let remote = listener.local_addr().expect("listen address");
    let client = TcpStream::connect(remote).expect("connect");
    let _accepted = listener.accept().expect("accept");
    check_uid_route(
        client.local_addr().expect("client address"),
        remote,
        Network::Tcp,
    )
    .await;
}

#[tokio::test]
async fn udp_uid_route_survives_name_timeout_and_saturation() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("server");
    let remote = server.local_addr().expect("server address");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    client.connect(remote).expect("connect");
    check_uid_route(
        client.local_addr().expect("client address"),
        remote,
        Network::Udp,
    )
    .await;
}

fn uid_reject_config(mode: FindProcessMode, network: &str) -> Config {
    let uid = rustix::process::geteuid().as_raw();
    Config {
        find_process_mode: Some(mode),
        rules: vec![
            Rule::parse_mihomo(&format!("AND,((NETWORK,{network}),(UID,{uid})),REJECT"))
                .expect("conditional UID"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("fallback"),
        ],
        ..Config::default()
    }
}

fn assert_unattributed_direct(engine: &Engine, ingress: InboundType) {
    let snapshot = engine.shared.tracker.snapshot();
    let [record] = snapshot.connections.as_slice() else {
        panic!("expected one active flow");
    };
    assert_eq!(record.outbound, DIRECT);
    assert_eq!(record.rule.as_deref(), Some("Match"));
    assert_eq!(record.inbound_type, ingress);
    assert_eq!(record.uid, None);
    assert_eq!(record.process_name, None);
    assert_eq!(record.process_path, None);
}

#[tokio::test]
async fn tcp_traffic_passes_when_socket_workers_are_busy() {
    for mode in [FindProcessMode::Strict, FindProcessMode::Always] {
        let engine = Engine::new(uid_reject_config(mode, "TCP")).expect("engine");
        let _held = engine
            .shared
            .socket_workers
            .try_acquire_many(SOCKET_WORKERS as u32)
            .expect("verification permits");
        let inbound = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("inbound");
        let remote = inbound.local_addr().expect("inbound address");
        let mut client = tokio::net::TcpStream::connect(remote)
            .await
            .expect("client");
        let (stream, source) = inbound.accept().await.expect("accepted stream");
        let server = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("server");
        let target = Target::parse_authority(&server.local_addr().expect("address").to_string())
            .expect("target");
        let relay = engine.handle_tcp_with_inbound_type(
            target,
            Box::new(stream),
            connection(source, remote),
            InboundType::Socks5,
        );
        let roundtrip = async {
            let (mut upstream, _) = server.accept().await?;
            let mut payload = [0; 3];
            client.write_all(b"tcp").await?;
            upstream.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"tcp");
            upstream.write_all(b"ack").await?;
            client.read_exact(&mut payload).await?;
            assert_eq!(&payload, b"ack");
            assert_unattributed_direct(&engine, InboundType::Socks5);
            client.shutdown().await?;
            Ok::<(), ProxyError>(())
        };
        tokio::time::timeout(TEST_TIMEOUT, async { tokio::try_join!(relay, roundtrip) })
            .await
            .expect("TCP relay deadline")
            .expect("TCP relay");
    }
}

#[tokio::test]
async fn udp_traffic_passes_when_socket_workers_are_busy() {
    for mode in [FindProcessMode::Strict, FindProcessMode::Always] {
        let engine = Engine::new(uid_reject_config(mode, "UDP")).expect("engine");
        let _held = engine
            .shared
            .socket_workers
            .try_acquire_many(SOCKET_WORKERS as u32)
            .expect("verification permits");
        let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("server");
        let remote = server.local_addr().expect("server address");
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
        client.connect(remote).expect("connect");
        let source = client.local_addr().expect("client address");
        let flow = UdpFlow {
            target: Target::parse_authority(&remote.to_string()).expect("target"),
            client: source,
            meta: connection(source, remote),
        };
        let (send, packets) = tokio::sync::mpsc::channel(1);
        let (replies, mut recv) = tokio::sync::mpsc::channel(1);
        let relay = engine.handle_udp_with_inbound_type(flow, packets, replies, InboundType::Tun);
        let roundtrip = async {
            send.send(b"udp".to_vec()).await.expect("send datagram");
            let mut buf = [0; 8];
            let (len, peer) = server.recv_from(&mut buf).await?;
            assert_eq!(&buf[..len], b"udp");
            server.send_to(&buf[..len], peer).await?;
            assert_eq!(recv.recv().await.as_deref(), Some(&b"udp"[..]));
            assert_unattributed_direct(&engine, InboundType::Tun);
            drop(send);
            Ok::<(), ProxyError>(())
        };
        tokio::time::timeout(TEST_TIMEOUT, async { tokio::try_join!(relay, roundtrip) })
            .await
            .expect("UDP relay deadline")
            .expect("UDP relay");
    }
}

#[tokio::test(start_paused = true)]
async fn socket_verification_timeout_uses_missing_metadata() {
    let (release, wait) = mpsc::channel();
    let resolver = Arc::new(BlockedVerification {
        started: Notify::new(),
        release: Mutex::new(wait),
    });
    let shared = Arc::new(SharedState {
        socket_workers: Arc::new(Semaphore::new(1)),
        process_resolver: resolver.clone(),
        ..SharedState::new()
    });
    let engine = Engine::with_shared(uid_reject_config(FindProcessMode::Strict, "TCP"), shared)
        .expect("engine");
    let state = engine.current();
    let mut meta = connection(
        (Ipv4Addr::LOCALHOST, 1).into(),
        (Ipv4Addr::LOCALHOST, 2).into(),
    );
    let target = Target::new(TargetHost::Ip(Ipv4Addr::LOCALHOST.into()), 2).expect("target");
    let route = tokio::time::timeout(TEST_TIMEOUT, async {
        let selection = state.select(&target, None, &mut meta, Network::Tcp);
        tokio::pin!(selection);
        tokio::select! {
            _ = resolver.started.notified() => {}
            _ = &mut selection => panic!("routing finished before verification started"),
        }
        tokio::time::advance(PROCESS_RESOLVE_TIMEOUT + Duration::from_millis(1)).await;
        selection.await
    })
    .await
    .expect("routing deadline")
    .expect("fallback route");
    assert_eq!(route.outbound_name, DIRECT);
    assert!(meta.process.is_none());
    assert_eq!(state.shared.socket_workers.available_permits(), 0);
    release.send(()).expect("unblock verifier");
}
