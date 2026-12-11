#![cfg(target_os = "linux")]

mod support;

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use xudao_android::{OwnerProtocol, OwnerUidRegistry, TcpAdapter, TcpLimits, TcpStats};
use xudao_core::{Engine, RunningServer};
use xudao_proxy::{BoxedPeekableStream, ConnectionMeta, InboundType, Target, TrafficHandler};

const DEVICE: &str = "xudao-tcp0";
const MTU: usize = 1500;
const TIMEOUT: Duration = Duration::from_secs(5);
const PORT: u16 = 18080;
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: recover.example\r\n\r\n";

struct RecordingHandler {
    engine: Arc<Engine>,
    metadata: mpsc::Sender<(Target, ConnectionMeta)>,
}

#[async_trait::async_trait]
impl TrafficHandler for RecordingHandler {
    async fn handle_tcp(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        self.handle_tcp_with_inbound_type(target, stream, meta, InboundType::Unknown)
            .await
    }

    async fn handle_tcp_with_inbound_type(
        &self,
        target: Target,
        stream: BoxedPeekableStream,
        meta: ConnectionMeta,
        inbound_type: InboundType,
    ) -> xudao_proxy::Result<()> {
        self.metadata
            .send((target.clone(), meta.clone()))
            .await
            .expect("record TCP metadata");
        self.engine
            .handle_tcp_with_inbound_type(target, stream, meta, inbound_type)
            .await
    }
}

async fn start_engine(directory: &Path) -> RunningServer {
    let path = directory.join("vpn.yaml");
    let mut profile = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    writeln!(
        profile,
        r"mode: rule
dns: {{enable: true, use-hosts: true, use-system-hosts: false}}
hosts: {{recover.example: 127.0.0.1}}
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: true
  sniff: {{HTTP: {{ports: [{PORT}]}}}}
rules: ['AND,((DOMAIN,recover.example),(UID,1234)),DIRECT', 'MATCH,REJECT']"
    )
    .unwrap();
    let loaded = xudao_android::config::load(directory, &path, MTU as i32).unwrap();
    Arc::new(Engine::new(loaded.config).unwrap())
        .start_embedded()
        .await
        .unwrap()
}

#[test]
#[ignore = "requires /dev/net/tun, unshare, iproute2, and timeout"]
fn tcp_adapter_round_trips_through_a_real_dual_stack_tun() {
    if !support::enter_netns("tcp_adapter_round_trips_through_a_real_dual_stack_tun") {
        return;
    }
    support::ip(&["link", "set", "lo", "up"]);
    let original = support::open_tun(DEVICE).expect("configure TUN");
    support::ip(&["link", "set", "dev", DEVICE, "mtu", "1500", "up"]);
    let v4: Ipv4Addr = "192.0.2.1".parse().unwrap();
    let v6: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    support::ip(&["address", "add", "192.0.2.1/32", "dev", DEVICE]);
    support::ip(&[
        "-6",
        "address",
        "add",
        "2001:db8:1::1/128",
        "dev",
        DEVICE,
        "nodad",
    ]);
    support::ip(&["route", "add", "198.51.100.2/32", "dev", DEVICE]);
    support::ip(&["-6", "route", "add", "2001:db8:2::2/128", "dev", DEVICE]);
    support::disable_checksum_offload(DEVICE);

    let owners = OwnerUidRegistry::default();
    let (lookup, mut lookups) = mpsc::channel(4);
    assert!(owners.install(v4, v6, move |protocol, local, remote| {
        lookup
            .try_send((protocol, local, remote))
            .expect("record exact lookup tuple");
        1234
    }));
    let (metadata, mut records) = mpsc::channel(4);
    let (stop, stopped) = oneshot::channel();
    let local = [SocketAddr::from((v4, 0)), SocketAddr::from((v6, 0))];
    let destinations = [
        SocketAddr::from((Ipv4Addr::new(198, 51, 100, 2), PORT)),
        SocketAddr::from(("2001:db8:2::2".parse::<Ipv6Addr>().unwrap(), PORT)),
    ];

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(TIMEOUT, async {
                let directory = tempfile::tempdir().unwrap();
                let server = start_engine(directory.path()).await;
                let handler = Arc::new(RecordingHandler {
                    engine: server.engine(),
                    metadata,
                });
                let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT))
                    .await
                    .unwrap();
                let file = original.try_clone().expect("duplicate TUN");
                // SAFETY: AsyncFd owns the File, which keeps the same descriptor open until drop.
                let tun = unsafe { AsyncFd::register(file) }.unwrap();
                let adapter =
                    TcpAdapter::new(MTU, TcpLimits::default(), handler, owners.current()).unwrap();
                let client = async {
                    for (bind, remote) in local.into_iter().zip(destinations) {
                        let socket = if bind.is_ipv4() {
                            TcpSocket::new_v4()
                        } else {
                            TcpSocket::new_v6()
                        }
                        .unwrap();
                        socket.bind(bind).unwrap();
                        let mut stream = socket.connect(remote).await.expect("connect through TUN");
                        assert_eq!(stream.peer_addr().unwrap(), remote);
                        let source = stream.local_addr().unwrap();
                        stream.write_all(REQUEST).await.unwrap();
                        stream.shutdown().await.unwrap();
                        let (mut peer, _) = echo
                            .accept()
                            .await
                            .expect("sniffed domain and UID select DIRECT");
                        let mut request = Vec::new();
                        peer.read_to_end(&mut request)
                            .await
                            .expect("client half-close reaches upstream");
                        assert_eq!(request, REQUEST);
                        peer.write_all(b"echo").await.unwrap();
                        peer.shutdown().await.unwrap();
                        let mut reply = Vec::new();
                        stream.read_to_end(&mut reply).await.unwrap();
                        assert_eq!(reply, b"echo");
                        let (target, meta) = records.recv().await.unwrap();
                        assert_eq!(
                            (target.ip(), target.port),
                            (Some(remote.ip()), remote.port())
                        );
                        assert_eq!((meta.source, meta.client_remote), (source, Some(remote)));
                        assert_eq!(meta.inbound.as_ref(), "vpn");
                        assert_eq!(
                            meta.process.as_deref().map(|process| process.uid),
                            Some(1234)
                        );
                        assert_eq!(
                            lookups.recv().await,
                            Some((OwnerProtocol::Tcp, source, remote))
                        );
                    }
                    let mut held = TcpStream::connect(destinations[0]).await.unwrap();
                    held.write_all(REQUEST).await.unwrap();
                    let (mut peer, _) = echo.accept().await.expect("engine opened held flow");
                    let mut request = [0; REQUEST.len()];
                    peer.read_exact(&mut request).await.unwrap();
                    assert_eq!(request.as_slice(), REQUEST);
                    let source = held.local_addr().unwrap();
                    let snapshot = server.engine().tracker().snapshot();
                    let record = snapshot
                        .connections
                        .iter()
                        .find(|record| record.source == source)
                        .expect("tracked Android TCP flow");
                    assert_eq!(record.inbound_type, InboundType::Tun);
                    stop.send(()).unwrap();
                    assert_eq!(peer.read(&mut [0]).await.expect("stop closes upstream"), 0);
                };
                let (stats, ()) = tokio::join!(pump(tun, adapter, stopped), client);
                assert_eq!(stats.established, 3);
                assert_eq!(stats.live_flows, 0);
                assert!(server.engine().tracker().snapshot().connections.is_empty());
                server.shutdown();
            })
            .await
            .expect("TCP fixture deadline");
        });
}

async fn pump(
    tun: AsyncFd<std::fs::File>,
    mut adapter: TcpAdapter,
    mut stop: oneshot::Receiver<()>,
) -> TcpStats {
    let mut ingress = [0; MTU + 1];
    loop {
        adapter.poll();
        if let Some(packet) = adapter.packet() {
            let mut ready = tokio::select! {
                biased;
                _ = &mut stop => break,
                ready = tun.writable() => ready.unwrap(),
            };
            if let Ok(written) =
                ready.try_io(|fd| rustix::io::write(fd.get_ref(), packet).map_err(io::Error::from))
            {
                assert_eq!(written.unwrap(), packet.len());
                adapter.consume_packet();
            }
            continue;
        }
        tokio::select! {
            biased;
            _ = &mut stop => break,
            _ = adapter.ready() => {},
            ready = tun.readable() => {
                let mut ready = ready.unwrap();
                if let Ok(read) = ready.try_io(|fd| rustix::io::read(fd.get_ref(), &mut ingress).map_err(io::Error::from)) {
                    let read = read.unwrap();
                    assert_ne!(read, 0);
                    adapter.receive(&ingress[..read]);
                }
            }
        }
    }
    drop(tun);
    adapter.stop().await
}
