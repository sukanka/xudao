#![cfg(target_os = "linux")]

//! End-to-end check of the UDP packet engine over a real TUN device.
//!
//! A kernel UDP socket sends through the TUN into the engine; the engine parses
//! the packet, dispatches a flow to an injected handler, and writes the reply
//! back through the same device. The client only receives the reply when the
//! source tuple is the original destination, so a successful `recv_from` proves
//! the tuple was reversed exactly.

mod support;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Runtime;
use xudao_android::{
    OwnerProtocol, OwnerUidRegistry, TerminalReason, UdpEngineOptions, UdpLimits, UdpPacketEngine,
};

const DEVICE: &str = "xudao-udp0";
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const MTU: usize = 1500;
const PAYLOAD: &[u8] = b"udp engine round trip";
const TIMEOUT: Duration = Duration::from_secs(5);

struct EchoHandler(std::sync::mpsc::SyncSender<xudao_proxy::ConnectionMeta>);

#[async_trait::async_trait]
impl xudao_proxy::TrafficHandler for EchoHandler {
    async fn handle_tcp(
        &self,
        _target: xudao_proxy::Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: xudao_proxy::ConnectionMeta,
    ) -> xudao_proxy::Result<()> {
        Err(xudao_proxy::ProxyError::Unsupported("tcp".to_string()))
    }

    async fn handle_udp(
        &self,
        flow: xudao_proxy::UdpFlow,
        mut packets: tokio::sync::mpsc::Receiver<Vec<u8>>,
        replies: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> xudao_proxy::Result<()> {
        self.0.try_send(flow.meta).expect("record admitted flow");
        while let Some(payload) = packets.recv().await {
            let mut response = payload;
            response.extend_from_slice(b" echoed");
            if replies.send(response).await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

#[test]
#[ignore = "requires /dev/net/tun, unshare, iproute2, and timeout"]
fn udp_engine_round_trips_through_a_real_tun() {
    if !support::enter_netns("udp_engine_round_trips_through_a_real_tun") {
        return;
    }

    let original = support::open_tun(DEVICE).expect("open and configure /dev/net/tun");
    support::ip(&["link", "set", "dev", DEVICE, "mtu", &MTU.to_string(), "up"]);
    support::ip(&["address", "add", &format!("{LOCAL}/24"), "dev", DEVICE]);
    support::disable_checksum_offload(DEVICE);

    let socket = UdpSocket::bind((LOCAL, 0)).expect("client bind");
    let local = socket.local_addr().expect("client address");
    let remote = SocketAddr::from((REMOTE, 15_000));
    let owners = OwnerUidRegistry::default();
    assert!(owners.install(
        LOCAL,
        Ipv6Addr::LOCALHOST,
        move |protocol, source, destination| {
            if (protocol, source, destination) == (OwnerProtocol::Udp, local, remote) {
                0
            } else {
                -1
            }
        }
    ));
    let (record, metadata) = std::sync::mpsc::sync_channel(1);
    let runtime = Runtime::new().expect("runtime");
    let mut options = UdpEngineOptions::new(
        MTU,
        "vpn",
        Arc::new(EchoHandler(record)),
        runtime.handle().clone(),
    );
    options.owner_uid = owners.current();
    options.inbound_port = 0;
    options.limits = UdpLimits::default();
    let engine = UdpPacketEngine::start(original.as_fd(), options).expect("engine");

    socket.connect(remote).expect("client connect");
    socket
        .set_read_timeout(Some(TIMEOUT))
        .expect("read timeout");
    assert_eq!(socket.send(PAYLOAD).expect("send"), PAYLOAD.len());

    let mut received = [0u8; 256];
    let (length, from) = socket.recv_from(&mut received).expect("reply");
    assert_eq!(from, remote, "reply source is the original destination");
    let mut expected = PAYLOAD.to_vec();
    expected.extend_from_slice(b" echoed");
    assert_eq!(&received[..length], expected.as_slice());
    let meta = metadata.try_recv().expect("flow reached the handler");
    assert_eq!((meta.source, meta.client_remote), (local, Some(remote)));
    assert_eq!(meta.process.as_deref().map(|process| process.uid), Some(0));

    // The socket can only have received this datagram with the original
    // tuple. Bringing the interface up can queue control traffic such as IPv6
    // router solicitations, exactly as the descriptor test tolerates; every one
    // of those packets must be counted as a drop and never served.
    assert!(wait_for(|| engine.stats().egress_packets == 1));
    let stats = engine.stats();
    assert_eq!(
        stats.ingress_packets, 1,
        "client address was {local}: {stats:?}"
    );
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.flows_opened, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.drop_flow_limit, 0);
    assert_eq!(stats.drop_admission, 0);
    assert_eq!(stats.drop_flow_queue, 0);
    assert!(
        stats.drop_unsupported + stats.drop_malformed <= 2,
        "only interface-up control traffic may be dropped: {stats:?}"
    );

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert_eq!(report.stats.flows_closed, 1);
}

fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + TIMEOUT;
    while std::time::Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    condition()
}
