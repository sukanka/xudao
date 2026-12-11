use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::sync::{atomic::AtomicUsize, mpsc};

use xudao_datapath::process::{LinuxProcessResolver, SocketIdentity};
use xudao_proxy::ProcessMetadata;

use super::*;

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
            .recv_timeout(Duration::from_secs(5))
            .ok()?;
        None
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

#[tokio::test]
async fn verifier_overload_fails_setup_only_for_a_reached_uid_condition() {
    let config = Config {
        find_process_mode: Some(FindProcessMode::Always),
        rules: vec![
            Rule::parse_mihomo("AND,((NETWORK,UDP),(UID,1)),REJECT").expect("conditional UID"),
            Rule::parse_mihomo("MATCH,DIRECT").expect("fallback"),
        ],
        ..Config::default()
    };
    let engine = Engine::new(config).expect("engine");
    let state = engine.current();
    let _held = state
        .shared
        .socket_workers
        .try_acquire_many(SOCKET_WORKERS as u32)
        .expect("verification permits");
    let mut meta = connection(
        (Ipv4Addr::LOCALHOST, 1).into(),
        (Ipv4Addr::LOCALHOST, 2).into(),
    );
    let target = Target::new(TargetHost::Ip(Ipv4Addr::LOCALHOST.into()), 2).expect("target");
    assert!(
        matches!(state.select(&target, None, &mut meta, Network::Udp).await, Err(ProxyError::Protocol(message)) if message.contains("process-verify-busy"))
    );
    let route = state
        .select(&target, None, &mut meta, Network::Tcp)
        .await
        .expect("short-circuited UID");
    assert_eq!(route.outbound_name, DIRECT);
    assert!(meta.process.is_none());
}
