#![cfg(any(target_os = "android", target_os = "linux"))]

//! Host integration tests for the UDP/DNS packet engine.
//!
//! The packet descriptor is one end of an `AF_UNIX/SOCK_SEQPACKET` socketpair,
//! which preserves packet boundaries and applies real backpressure. The flow
//! side is an injected [`TrafficHandler`] or a real loopback `DnsService`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, read, write};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use xudao_android::{
    DnsForwarding, DnsSocketFactory, FailureObserver, FlowFailure, MAX_PACKET_MTU, OwnerProtocol,
    OwnerUidRegistry, TerminalReason, UdpEngineOptions, UdpLimits, UdpPacketEngine,
    build_udp_packet, parse_udp,
};
use xudao_proxy::{
    ConnectionMeta, InboundType, ProcessMetadata, ProxyError, Result as ProxyResult, Target,
    TargetHost, TrafficHandler, UdpFlow,
};

const MTU: usize = 1500;
const PREFILL: [u8; MTU] = [0x19; MTU];
const TIMEOUT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(200);

fn id(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((ip, port))
}

fn client() -> SocketAddr {
    id([192, 0, 2, 10], 40_000)
}

fn target() -> SocketAddr {
    // Port 53 exercises the "DNS disabled means the normal handler path" case.
    id([203, 0, 113, 5], 53)
}

fn other_client() -> SocketAddr {
    id([192, 0, 2, 11], 40_001)
}

fn packet_pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .expect("socketpair")
}

fn wait_readable(fd: &OwnedFd, timeout: Duration) -> bool {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let timespec = Timespec {
        tv_sec: timeout.as_secs() as _,
        tv_nsec: timeout.subsec_nanos() as _,
    };
    matches!(poll(&mut fds, Some(&timespec)), Ok(ready) if ready > 0)
}

/// Receive one packet, or `None` when nothing arrives in time.
fn recv(fd: &OwnedFd, timeout: Duration) -> Option<Vec<u8>> {
    if !wait_readable(fd, timeout) {
        return None;
    }
    let mut buffer = vec![0u8; MTU + 1];
    match read(fd, &mut buffer) {
        Ok(length) => Some(buffer[..length].to_vec()),
        Err(_) => None,
    }
}

/// Fill the peer's receive queue so engine writes start blocking.
fn saturate(fd: &OwnedFd) -> usize {
    for count in 0..16_384 {
        match write(fd, &PREFILL) {
            Ok(length) => assert_eq!(length, PREFILL.len()),
            Err(Errno::AGAIN) => {
                assert!(count > 0);
                return count;
            }
            Err(error) => panic!("unexpected prefill result: {error:?}"),
        }
    }
    panic!("test socket did not apply backpressure");
}

fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    condition()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedFlow {
    client: SocketAddr,
    source: SocketAddr,
    client_remote: Option<SocketAddr>,
    process: Option<Arc<ProcessMetadata>>,
    target: Target,
    inbound: String,
    inbound_type: InboundType,
    inbound_port: u16,
}

#[derive(Default)]
struct Recorder {
    flows: Mutex<Vec<RecordedFlow>>,
    deliveries: AtomicU64,
}

impl Recorder {
    fn flows(&self) -> Vec<RecordedFlow> {
        self.flows.lock().expect("recorder").clone()
    }

    fn deliveries(&self) -> u64 {
        self.deliveries.load(Ordering::SeqCst)
    }
}

struct EchoHandler {
    recorder: Arc<Recorder>,
    suffix: &'static [u8],
}

#[async_trait]
impl TrafficHandler for EchoHandler {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> ProxyResult<()> {
        Err(ProxyError::Unsupported(
            "tcp is not part of this slice".to_string(),
        ))
    }

    async fn handle_udp(
        &self,
        flow: UdpFlow,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> ProxyResult<()> {
        self.handle_udp_with_inbound_type(flow, packets, replies, InboundType::Unknown)
            .await
    }

    async fn handle_udp_with_inbound_type(
        &self,
        flow: UdpFlow,
        mut packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
        inbound_type: InboundType,
    ) -> ProxyResult<()> {
        self.recorder
            .flows
            .lock()
            .expect("recorder")
            .push(RecordedFlow {
                client: flow.client,
                source: flow.meta.source,
                client_remote: flow.meta.client_remote,
                process: flow.meta.process,
                target: flow.target,
                inbound: flow.meta.inbound.to_string(),
                inbound_type,
                inbound_port: flow.meta.inbound_port,
            });
        while let Some(payload) = packets.recv().await {
            self.recorder.deliveries.fetch_add(1, Ordering::SeqCst);
            let mut response = payload;
            response.extend_from_slice(self.suffix);
            if replies.send(response).await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// Handler that keeps every flow open and never reads its queue.
struct StalledHandler {
    dropped: Arc<AtomicU64>,
}

struct DropGuard(Arc<AtomicU64>);

impl Drop for DropGuard {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl TrafficHandler for StalledHandler {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> ProxyResult<()> {
        Err(ProxyError::Unsupported("tcp".to_string()))
    }

    async fn handle_udp(
        &self,
        _flow: UdpFlow,
        _packets: mpsc::Receiver<Vec<u8>>,
        _replies: mpsc::Sender<Vec<u8>>,
    ) -> ProxyResult<()> {
        let _guard = DropGuard(Arc::clone(&self.dropped));
        std::future::pending::<()>().await;
        Ok(())
    }
}

/// Handler with no UDP support: the default `handle_udp` reports unsupported.
struct TcpOnlyHandler;

#[async_trait]
impl TrafficHandler for TcpOnlyHandler {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> ProxyResult<()> {
        Err(ProxyError::Unsupported("tcp".to_string()))
    }
}

#[derive(Default)]
struct Observer {
    failures: Mutex<Vec<FlowFailure>>,
}

impl FailureObserver for Observer {
    fn flow_failed(&self, failure: FlowFailure) {
        self.failures.lock().expect("observer").push(failure);
    }
}

impl Observer {
    fn failures(&self) -> Vec<FlowFailure> {
        self.failures.lock().expect("observer").clone()
    }
}

fn engine_options(runtime: &Runtime, handler: Arc<dyn TrafficHandler>) -> UdpEngineOptions {
    let mut options = UdpEngineOptions::new(MTU, "vpn", handler, runtime.handle().clone());
    options.inbound_port = 10_000;
    options
}

fn start(
    packet: BorrowedFd<'_>,
    runtime: &Runtime,
    handler: Arc<dyn TrafficHandler>,
    limits: UdpLimits,
) -> UdpPacketEngine {
    let mut options = engine_options(runtime, handler);
    options.limits = limits;
    UdpPacketEngine::start(packet, options).expect("engine")
}

fn echo(recorder: &Arc<Recorder>, suffix: &'static [u8]) -> Arc<dyn TrafficHandler> {
    Arc::new(EchoHandler {
        recorder: Arc::clone(recorder),
        suffix,
    })
}

#[test]
fn ipv4_flow_preserves_the_tuple_and_records_connection_meta() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b"-pong"),
        UdpLimits::default(),
    );

    let request = build_udp_packet(client(), target(), b"ping", MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());

    let reply = recv(&peer, TIMEOUT).expect("reply");
    let parsed = parse_udp(&reply, MTU).expect("reply parses");
    assert_eq!(parsed.source, target());
    assert_eq!(parsed.destination, client());
    assert_eq!(parsed.payload, b"ping-pong");

    let flows = recorder.flows();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].client, client());
    assert_eq!(flows[0].client_remote, Some(target()));
    assert_eq!(flows[0].inbound, "vpn");
    assert_eq!(flows[0].inbound_type, InboundType::Tun);
    assert_eq!(flows[0].inbound_port, 10_000);
    assert_eq!(
        flows[0].target,
        Target::new(TargetHost::Ip(target().ip()), target().port()).expect("target")
    );

    assert_eq!(recorder.deliveries(), 1);
    // The writer counts the packet after the write returns, so the client can
    // observe the reply first.
    assert!(wait_for(|| engine.stats().egress_packets == 1));
    let stats = engine.stats();
    assert_eq!(stats.ingress_packets, 1);
    assert_eq!(stats.forwarded_packets, 1);
    assert_eq!(stats.egress_packets, 1);
    assert_eq!(stats.flows_opened, 1);
    assert_eq!(stats.drop_unsupported, 0);
    assert_eq!(stats.drop_malformed, 0);
    assert_eq!(engine.live_flows(), 1);

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert_eq!(report.stats.flows_closed, 1);
}

#[test]
fn owner_uid_uses_the_original_local_tuple_once_per_admitted_handler_flow() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().unwrap();
    let recorder = Arc::new(Recorder::default());
    let owners = OwnerUidRegistry::default();
    let (queries, observed) = std::sync::mpsc::channel();
    let ipv4 = Ipv4Addr::new(192, 0, 2, 10);
    let ipv6: Ipv6Addr = "fd00:111::1".parse().unwrap();
    assert!(owners.install(ipv4, ipv6, move |protocol, local, remote| {
        queries.send((protocol, local, remote)).unwrap();
        if remote == target() { 0 } else { -1 }
    }));
    let mut options = engine_options(&runtime, echo(&recorder, b""));
    options.owner_uid = owners.current();
    options.limits.max_flows = 3;
    let engine = UdpPacketEngine::start(original.as_fd(), options).unwrap();

    let v6_client = SocketAddr::from((ipv6, 49152));
    let v6_target: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
    let cases = [
        (client(), target(), Some(0)),
        (v6_client, v6_target, None),
        (other_client(), target(), None),
    ];
    for (local, remote, expected_uid) in cases {
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let request = build_udp_packet(local, remote, payload, MTU).unwrap();
            write(&peer, &request).unwrap();
            let reply = recv(&peer, TIMEOUT).expect("ordinary routing returned a reply");
            let parsed = parse_udp(&reply, MTU).unwrap();
            assert_eq!(
                (parsed.source, parsed.destination, parsed.payload),
                (remote, local, payload)
            );
        }
        let flows = recorder.flows();
        let flow = flows.last().unwrap();
        assert_eq!(
            (flow.client, flow.source, flow.client_remote),
            (local, local, Some(remote))
        );
        assert_eq!(
            flow.target,
            Target::new(TargetHost::Ip(remote.ip()), remote.port()).unwrap()
        );
        assert_eq!(flow.process.as_deref().map(|p| p.uid), expected_uid);
        if let Some(process) = &flow.process {
            assert_eq!(
                (&process.pid, &process.name, &process.path),
                (&None, &None, &None)
            );
        }
    }
    let rejected =
        build_udp_packet(SocketAddr::from((ipv4, 49999)), target(), b"full", MTU).unwrap();
    write(&peer, &rejected).unwrap();
    assert!(wait_for(|| engine.stats().drop_flow_limit == 1));
    assert_eq!(recorder.flows().len(), 3);
    assert_eq!(
        observed.try_iter().collect::<Vec<_>>(),
        vec![
            (OwnerProtocol::Udp, client(), target()),
            (OwnerProtocol::Udp, v6_client, v6_target),
        ]
    );
    runtime.block_on(engine.stop());
}

#[test]
fn stopping_with_a_blocked_owner_lookup_releases_the_packet_descriptor() {
    let (original, peer) = packet_pair();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let handler = Arc::new(StalledHandler {
        dropped: Arc::default(),
    });
    let owners = OwnerUidRegistry::default();
    let (entered, started) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    assert!(owners.install(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv6Addr::LOCALHOST,
        move |_, _, _| {
            entered.send(()).unwrap();
            wait.lock().unwrap().recv().unwrap();
            10123
        }
    ));
    let mut options = engine_options(&runtime, handler);
    options.owner_uid = owners.current();
    let engine = UdpPacketEngine::start(original.as_fd(), options).unwrap();
    let request = build_udp_packet(client(), target(), b"waiting", MTU).unwrap();
    write(&peer, &request).unwrap();
    started.recv_timeout(TIMEOUT).unwrap();
    let report =
        runtime.block_on(async { tokio::time::timeout(TIMEOUT, engine.stop()).await.unwrap() });
    assert_eq!(report.stats.flows_closed, 1);
    assert_eq!(write(&original, b"owned").unwrap(), 5);
    assert_eq!(recv(&peer, TIMEOUT).unwrap().as_slice(), b"owned");
    drop(original);
    assert!(
        recv(&peer, TIMEOUT).unwrap().is_empty(),
        "all native TUN duplicates closed"
    );
    owners.revoke();
    release.send(()).unwrap();
}

#[test]
fn ipv6_flow_preserves_the_tuple() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b""),
        UdpLimits::default(),
    );

    let client: SocketAddr = "[2001:db8::10]:40000".parse().expect("client");
    let target: SocketAddr = "[2001:db8::5]:9999".parse().expect("target");
    let request = build_udp_packet(client, target, b"v6", MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());

    let reply = recv(&peer, TIMEOUT).expect("reply");
    let parsed = parse_udp(&reply, MTU).expect("reply parses");
    assert_eq!(parsed.source, target);
    assert_eq!(parsed.destination, client);
    assert_eq!(parsed.payload, b"v6");
    assert_eq!(recorder.flows()[0].client_remote, Some(target));

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.stats.egress_packets, 1);
}

fn fix_v4_header_checksum(packet: &mut [u8]) {
    packet[10..12].fill(0);
    let mut sum = 0u32;
    for word in packet[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let header = !(sum as u16);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
}

#[test]
fn unsupported_and_malformed_packets_never_get_a_reply() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b"-pong"),
        UdpLimits::default(),
    );

    let mut tcp = build_udp_packet(client(), target(), b"tcp", MTU).expect("packet");
    tcp[9] = 6;
    fix_v4_header_checksum(&mut tcp);

    let mut bad_checksum = build_udp_packet(client(), target(), b"bad", MTU).expect("packet");
    bad_checksum[28] ^= 0xff;
    bad_checksum[29] ^= 0xff;

    let mut fragment = build_udp_packet(client(), target(), b"frag", MTU).expect("packet");
    fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    fix_v4_header_checksum(&mut fragment);

    let mut extension = build_udp_packet(
        "[2001:db8::10]:40000".parse().expect("client"),
        "[2001:db8::5]:9999".parse().expect("target"),
        b"ext",
        MTU,
    )
    .expect("packet");
    extension[6] = 44;

    for packet in [&tcp, &bad_checksum, &fragment, &extension] {
        assert_eq!(write(&peer, packet).expect("send"), packet.len());
    }
    assert!(
        recv(&peer, QUIET).is_none(),
        "no reply for unsupported traffic"
    );

    let stats = engine.stats();
    assert_eq!(stats.ingress_packets, 0);
    assert_eq!(stats.flows_opened, 0);
    assert_eq!(
        stats.drop_unsupported, 3,
        "TCP, the IPv4 fragment, and the IPv6 extension header"
    );
    assert_eq!(stats.drop_malformed, 1, "bad UDP checksum");
    assert!(engine.live_flows() == 0);
    assert_eq!(recorder.flows().len(), 0);

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.stats.egress_packets, 0);
}

#[test]
fn a_handler_without_udp_reports_a_failure_and_never_fabricates_a_reply() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let observer = Arc::new(Observer::default());
    let mut options = engine_options(&runtime, Arc::new(TcpOnlyHandler));
    options.observer = Some(Arc::clone(&observer) as Arc<dyn FailureObserver>);
    let engine = UdpPacketEngine::start(original.as_fd(), options).expect("engine");

    let request = build_udp_packet(client(), target(), b"ping", MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, QUIET).is_none(), "unsupported UDP has no reply");
    assert!(wait_for(|| engine.stats().handler_unsupported == 1));

    let stats = engine.stats();
    assert_eq!(stats.flows_failed, 1);
    assert_eq!(stats.handler_errors, 0);
    assert_eq!(stats.flows_closed, 0);
    assert_eq!(observer.failures(), vec![FlowFailure::Unsupported]);
    assert!(wait_for(|| engine.live_flows() == 0));
    assert!(engine.terminal().is_none());

    runtime.block_on(engine.stop());
}

#[test]
fn flow_and_admission_limits_drop_new_flows() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let limits = UdpLimits {
        max_flows: 1,
        ..UdpLimits::default()
    };
    let engine = start(original.as_fd(), &runtime, echo(&recorder, b""), limits);

    let first = build_udp_packet(client(), target(), b"one", MTU).expect("packet");
    assert_eq!(write(&peer, &first).expect("send"), first.len());
    assert!(recv(&peer, TIMEOUT).is_some());

    let second = build_udp_packet(other_client(), target(), b"two", MTU).expect("packet");
    assert_eq!(write(&peer, &second).expect("send"), second.len());
    assert!(recv(&peer, QUIET).is_none(), "flow table is full");
    assert_eq!(engine.stats().drop_flow_limit, 1);

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.stats.flows_opened, 1);
    assert_eq!(report.stats.flows_closed, 1);
}

#[test]
fn the_admission_rate_limit_drops_new_flows() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let limits = UdpLimits {
        new_flows_per_second: 1,
        ..UdpLimits::default()
    };
    let engine = start(original.as_fd(), &runtime, echo(&recorder, b""), limits);

    let first = build_udp_packet(client(), target(), b"one", MTU).expect("packet");
    assert_eq!(write(&peer, &first).expect("send"), first.len());
    assert!(recv(&peer, TIMEOUT).is_some());

    let second = build_udp_packet(other_client(), target(), b"two", MTU).expect("packet");
    assert_eq!(write(&peer, &second).expect("send"), second.len());
    assert!(recv(&peer, QUIET).is_none(), "admission budget is spent");

    let stats = engine.stats();
    assert_eq!(stats.drop_admission, 1);
    assert_eq!(stats.flows_opened, 1);
    runtime.block_on(engine.stop());
}

#[test]
fn a_full_flow_queue_drops_datagrams_without_blocking_ingress() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let dropped = Arc::new(AtomicU64::new(0));
    let handler: Arc<dyn TrafficHandler> = Arc::new(StalledHandler {
        dropped: Arc::clone(&dropped),
    });
    let limits = UdpLimits {
        flow_queue: 2,
        ..UdpLimits::default()
    };
    let engine = start(original.as_fd(), &runtime, handler, limits);

    for sequence in 0..4u8 {
        let request = build_udp_packet(client(), target(), &[sequence], MTU).expect("packet");
        assert_eq!(write(&peer, &request).expect("send"), request.len());
    }
    assert!(wait_for(|| engine.stats().drop_flow_queue == 2));

    let stats = engine.stats();
    assert_eq!(stats.forwarded_packets, 2);
    assert_eq!(stats.ingress_packets, 4);
    assert_eq!(stats.flows_opened, 1);
    // A stalled handler is aborted by stop, so no task outlives the engine.
    let report = runtime.block_on(engine.stop());
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert!(wait_for(|| dropped.load(Ordering::SeqCst) == 1));
}

#[test]
fn a_full_reply_queue_drops_replies_and_stop_still_completes() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    // One packet held by the blocked writer plus one queued reply.
    let limits = UdpLimits {
        write_queue: 1,
        ..UdpLimits::default()
    };
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b"-pong"),
        limits,
    );

    // Saturating the peer makes every engine write wait for writability.
    let queued = saturate(&original);
    for sequence in 0..6u8 {
        let request = build_udp_packet(client(), target(), &[sequence], MTU).expect("packet");
        write(&peer, &request).expect("send");
    }
    assert!(wait_for(|| engine.stats().drop_reply_queue >= 1));
    assert_eq!(engine.stats().egress_packets, 0);

    // Stop must not depend on the socket draining or the queue emptying.
    let started = Instant::now();
    let report = runtime.block_on(engine.stop());
    assert!(started.elapsed() < TIMEOUT, "stop was not prompt");
    assert_eq!(report.terminal, TerminalReason::Stopped);
    assert!(report.stats.drop_reply_queue >= 1);

    for _ in 0..queued {
        assert_eq!(recv(&peer, TIMEOUT).expect("prefill").len(), PREFILL.len());
    }
    assert!(
        recv(&peer, QUIET).is_none(),
        "replies were dropped, not reordered"
    );
}

#[test]
fn idle_flows_expire_and_the_same_tuple_can_be_reopened() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let owners = OwnerUidRegistry::default();
    let next_uid = std::sync::atomic::AtomicI32::new(-1);
    assert!(owners.install(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv6Addr::LOCALHOST,
        move |_, _, _| { next_uid.fetch_add(1, Ordering::Relaxed) }
    ));
    let mut options = engine_options(&runtime, echo(&recorder, b""));
    options.owner_uid = owners.current();
    options.limits.idle_timeout = Duration::from_millis(120);
    let engine = UdpPacketEngine::start(original.as_fd(), options).unwrap();

    let request = build_udp_packet(client(), target(), b"first", MTU).expect("packet");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, TIMEOUT).is_some());
    assert_eq!(engine.live_flows(), 1);

    assert!(wait_for(|| engine.stats().flows_idle == 1));
    assert!(wait_for(|| engine.live_flows() == 0));

    let request = build_udp_packet(client(), target(), b"second", MTU).expect("packet");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, TIMEOUT).is_some());

    let stats = engine.stats();
    assert_eq!(
        stats.flows_opened, 2,
        "the idle flow was removed and reopened"
    );
    let flows = recorder.flows();
    assert_eq!(flows.len(), 2);
    assert!(flows[0].process.is_none());
    assert_eq!(flows[1].process.as_ref().unwrap().uid, 0);
    assert_eq!(engine.live_flows(), 1);

    // The idle flow counts as closed when the sweep removes it, and the second
    // flow closes at stop.
    let report = runtime.block_on(engine.stop());
    assert_eq!(report.stats.flows_idle, 1);
    assert_eq!(report.stats.flows_closed, 2);
}

#[test]
fn eof_ends_the_engine_and_closes_every_flow() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b""),
        UdpLimits::default(),
    );

    let request = build_udp_packet(client(), target(), b"last", MTU).expect("packet");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, TIMEOUT).is_some());

    drop(peer);
    assert!(wait_for(
        || engine.terminal() == Some(TerminalReason::EndOfStream)
    ));
    assert!(wait_for(|| engine.live_flows() == 0));

    let report = runtime.block_on(engine.stop());
    assert_eq!(report.terminal, TerminalReason::EndOfStream);
    assert_eq!(report.stats.flows_closed, 1);
}

#[test]
fn the_engine_never_closes_the_callers_descriptor() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b""),
        UdpLimits::default(),
    );
    let flags = rustix::fs::fcntl_getfl(&original).expect("flags");

    runtime.block_on(engine.stop());

    // The caller's descriptor is untouched and still usable in both directions.
    assert_eq!(rustix::fs::fcntl_getfl(&original).expect("flags"), flags);
    assert_eq!(write(&original, b"still mine").expect("write"), 10);
    let mut buffer = [0u8; 16];
    assert_eq!(read(&peer, &mut buffer).expect("read"), 10);
    assert_eq!(&buffer[..10], b"still mine");
    assert_eq!(read(&original, &mut buffer), Err(Errno::AGAIN));
}

#[test]
fn dropping_the_engine_releases_its_duplicate_and_threads() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b""),
        UdpLimits::default(),
    );
    let request = build_udp_packet(client(), target(), b"drop", MTU).expect("packet");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, TIMEOUT).is_some());

    drop(engine);
    drop(original);
    let mut buffer = [0u8; 4];
    assert_eq!(read(&peer, &mut buffer).expect("eof"), 0);
}

#[test]
fn the_packet_reader_still_reports_oversized_reads() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b""),
        UdpLimits::default(),
    );

    let oversized = [0x45u8; MTU + 1];
    assert_eq!(write(&peer, &oversized).expect("send"), oversized.len());
    assert!(wait_for(|| engine.stats().oversized_reads == 1));
    assert_eq!(engine.stats().ingress_packets, 0);
    runtime.block_on(engine.stop());
}

// ---------------------------------------------------------------------------
// DNS forwarding through a real loopback DnsService.
// ---------------------------------------------------------------------------

struct LoopbackFactory;

impl DnsSocketFactory for LoopbackFactory {
    fn connect(&self, target: SocketAddr) -> io::Result<std::net::UdpSocket> {
        // This is the injection point where Android protects the socket before
        // it can leave the VPN.
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
        socket.set_nonblocking(true)?;
        socket.connect(target)?;
        Ok(socket)
    }
}

fn dns_query(domain: &str, id: u16) -> Vec<u8> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};

    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(domain).expect("domain"),
        RecordType::A,
    ));
    message.to_vec().expect("query")
}

fn dns_response(request: &[u8], address: [u8; 4]) -> Vec<u8> {
    use hickory_proto::op::{Message, OpCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};

    let request = Message::from_vec(request).expect("request");
    let query = request.queries[0].clone();
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    response.add_answer(Record::from_rdata(
        query.name().clone(),
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    ));
    response.to_vec().expect("response")
}

#[test]
fn dns_queries_are_forwarded_to_the_loopback_service_with_the_original_tuple() {
    use hickory_proto::op::Message;
    use hickory_proto::rr::RData;

    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());

    let (listen, service) = runtime.block_on(async {
        use std::sync::Arc;
        use xudao_dns::{ListenerOptions, Resolver, ResolverOptions, start_with_resolver};

        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("upstream bind");
        let upstream_address = upstream.local_addr().expect("upstream address");
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            let (length, peer) = upstream
                .recv_from(&mut buffer)
                .await
                .expect("upstream recv");
            let response = dns_response(&buffer[..length], [192, 0, 2, 77]);
            upstream
                .send_to(&response, peer)
                .await
                .expect("upstream send");
        });
        let resolver = Arc::new(
            Resolver::new(ResolverOptions::new([format!("udp://{upstream_address}")]))
                .expect("resolver"),
        );
        let service = start_with_resolver(ListenerOptions {
            listen: "127.0.0.1:0".parse().expect("listen"),
            resolver,
            mark: None,
        })
        .await
        .expect("dns service");
        (service.listen_addr(), service)
    });

    let owners = OwnerUidRegistry::default();
    let (queries, observed) = std::sync::mpsc::channel();
    assert!(owners.install(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv6Addr::LOCALHOST,
        move |_, _, _| {
            queries.send(()).unwrap();
            0
        }
    ));
    let mut options = engine_options(&runtime, echo(&recorder, b"-handler"));
    options.owner_uid = owners.current();
    options.dns = Some(DnsForwarding {
        listen,
        factory: Arc::new(LoopbackFactory),
    });
    let engine = UdpPacketEngine::start(original.as_fd(), options).expect("engine");

    let destination = "8.8.8.8:53".parse().expect("target");
    let query = dns_query("dns.example.", 7);
    let request = build_udp_packet(client(), destination, &query, MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());

    let reply = recv(&peer, TIMEOUT).expect("dns reply");
    let parsed = parse_udp(&reply, MTU).expect("reply parses");
    assert_eq!(parsed.source, destination);
    assert_eq!(parsed.destination, client());
    let message = Message::from_vec(parsed.payload).expect("dns message");
    assert_eq!(message.metadata.id, 7);
    assert_eq!(message.answers.len(), 1);
    let RData::A(address) = &message.answers[0].data else {
        panic!("expected an A answer");
    };
    assert_eq!(address.0, std::net::Ipv4Addr::new(192, 0, 2, 77));

    // Port 53 went to the DNS listener without querying its socket's owner.
    assert_eq!(recorder.flows().len(), 0);
    assert!(observed.try_recv().is_err());

    let report = runtime.block_on(engine.stop());
    // The writer thread may publish its final counter just after the reply is
    // observed, so assert the joined state instead of racing the snapshot.
    assert_eq!(report.stats.egress_packets, 1);
    assert_eq!(report.stats.handler_unsupported, 0);
    assert_eq!(report.stats.dns_errors, 0);
    drop(service);
}

#[test]
fn a_dns_factory_that_cannot_connect_fails_without_reply() {
    struct FailingFactory;

    impl DnsSocketFactory for FailingFactory {
        fn connect(&self, _target: SocketAddr) -> io::Result<std::net::UdpSocket> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }

    check_dns_factory_failure(Arc::new(FailingFactory));
}

#[cfg(target_os = "linux")]
#[test]
fn dns_dispatch_obeys_callback_refusal_and_revocation() {
    use xudao_android::protect::{ProtectorSlot, install_protect_fd};
    use xudao_common::net::OutboundSockets;

    struct ProtectedFactory(OutboundSockets);
    impl DnsSocketFactory for ProtectedFactory {
        fn connect(&self, target: SocketAddr) -> io::Result<std::net::UdpSocket> {
            let fd = rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
            self.0.protect(&fd, None).map_err(io::Error::other)?;
            let socket = std::net::UdpSocket::from(fd);
            socket.connect(target)?;
            Ok(socket)
        }
    }

    let slot = Arc::new(ProtectorSlot::default());
    let calls = Arc::new(AtomicU64::new(0));
    install_protect_fd(&slot, {
        let calls = calls.clone();
        move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            false
        }
    })
    .expect("install callback");
    let factory = Arc::new(ProtectedFactory(OutboundSockets::protected(slot.clone())));
    check_dns_factory_failure(factory.clone());
    slot.revoke();
    check_dns_factory_failure(factory);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(slot.failures(), 2);
}

fn check_dns_factory_failure(factory: Arc<dyn DnsSocketFactory>) {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let observer = Arc::new(Observer::default());
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").expect("listener");
    let listen = listener.local_addr().expect("listener address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let mut options = engine_options(&runtime, echo(&recorder, b"-handler"));
    options.dns = Some(DnsForwarding { listen, factory });
    options.observer = Some(Arc::clone(&observer) as Arc<dyn FailureObserver>);
    let engine = UdpPacketEngine::start(original.as_fd(), options).expect("engine");

    let query = dns_query("dns.example.", 8);
    let request = build_udp_packet(client(), "8.8.8.8:53".parse().expect("target"), &query, MTU)
        .expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(recv(&peer, QUIET).is_none(), "no fabricated DNS reply");

    assert!(wait_for(|| engine.stats().dns_errors == 1));
    assert_eq!(observer.failures(), vec![FlowFailure::Dns]);
    assert_eq!(
        listener.recv_from(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(recorder.flows().len(), 0);
    runtime.block_on(engine.stop());
}

#[test]
fn engine_options_reject_invalid_mtu_and_limits() {
    let (original, _peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let handler = echo(&Arc::new(Recorder::default()), b"");
    for mtu in [0, 27, MAX_PACKET_MTU + 1] {
        let options = engine_options(&runtime, Arc::clone(&handler));
        let error =
            match UdpPacketEngine::start(original.as_fd(), UdpEngineOptions { mtu, ..options }) {
                Ok(_) => panic!("MTU {mtu} must fail"),
                Err(error) => error,
            };
        assert_eq!(error.code(), 1);
    }

    let mut options = engine_options(&runtime, handler);
    options.limits = UdpLimits {
        max_flows: 0,
        ..UdpLimits::default()
    };
    let error = match UdpPacketEngine::start(original.as_fd(), options) {
        Ok(_) => panic!("zero flow cap must fail"),
        Err(error) => error,
    };
    assert_eq!(error.code(), 1);
}

#[test]
fn only_loopback_dns_listeners_are_accepted() {
    let (original, _peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let handler = echo(&Arc::new(Recorder::default()), b"");
    for listen in ["192.0.2.1:53", "127.0.0.1:0", "[2001:db8::1]:53"] {
        let mut options = engine_options(&runtime, Arc::clone(&handler));
        options.dns = Some(DnsForwarding {
            listen: listen.parse().expect("listen"),
            factory: Arc::new(LoopbackFactory),
        });
        let error = match UdpPacketEngine::start(original.as_fd(), options) {
            Ok(_) => panic!("{listen} must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.code(), 1);
    }
}

/// Handler that closes its reply sender, keeps running, then reports a failure.
/// A closed reply receiver must not be mistaken for a clean end of the flow.
struct DropRepliesThenFail;

#[async_trait]
impl TrafficHandler for DropRepliesThenFail {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> ProxyResult<()> {
        Err(ProxyError::Unsupported("tcp".to_string()))
    }

    async fn handle_udp(
        &self,
        _flow: UdpFlow,
        _packets: mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> ProxyResult<()> {
        drop(replies);
        tokio::time::sleep(Duration::from_millis(20)).await;
        Err(ProxyError::Unsupported("no udp relay".to_string()))
    }
}

#[test]
fn a_handler_that_drops_replies_and_then_fails_is_not_a_success() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let engine = start(
        original.as_fd(),
        &runtime,
        Arc::new(DropRepliesThenFail),
        UdpLimits::default(),
    );

    let request = build_udp_packet(client(), target(), b"ping", MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(wait_for(|| engine.stats().flows_failed == 1));

    let stats = engine.stats();
    assert_eq!(stats.handler_unsupported, 1);
    assert_eq!(stats.flows_closed, 0);
    assert_eq!(stats.egress_packets, 0);
    assert!(wait_for(|| engine.live_flows() == 0));
    runtime.block_on(engine.stop());
}

struct PanicHandler;

#[async_trait]
impl TrafficHandler for PanicHandler {
    async fn handle_tcp(
        &self,
        _target: Target,
        _stream: xudao_proxy::BoxedPeekableStream,
        _meta: ConnectionMeta,
    ) -> ProxyResult<()> {
        Err(ProxyError::Unsupported("tcp".to_string()))
    }

    async fn handle_udp(
        &self,
        _flow: UdpFlow,
        _packets: mpsc::Receiver<Vec<u8>>,
        _replies: mpsc::Sender<Vec<u8>>,
    ) -> ProxyResult<()> {
        panic!("handler panicked");
    }
}

#[test]
fn a_panicking_handler_releases_its_flow() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let engine = start(
        original.as_fd(),
        &runtime,
        Arc::new(PanicHandler),
        UdpLimits::default(),
    );

    let request = build_udp_packet(client(), target(), b"ping", MTU).expect("request");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(wait_for(|| engine.stats().handler_errors == 1));
    assert_eq!(engine.stats().flows_failed, 1);
    assert!(wait_for(|| engine.live_flows() == 0));
    runtime.block_on(engine.stop());
}

/// Idle expiry is owned by the supervisor, so a writer blocked on a full socket
/// must not keep an idle flow alive.
#[test]
fn idle_flows_expire_while_the_writer_is_blocked() {
    let (original, peer) = packet_pair();
    let runtime = Runtime::new().expect("runtime");
    let recorder = Arc::new(Recorder::default());
    let limits = UdpLimits {
        idle_timeout: Duration::from_millis(120),
        ..UdpLimits::default()
    };
    let engine = start(
        original.as_fd(),
        &runtime,
        echo(&recorder, b"-pong"),
        limits,
    );

    let queued = saturate(&original);
    let request = build_udp_packet(client(), target(), b"stuck", MTU).expect("packet");
    assert_eq!(write(&peer, &request).expect("send"), request.len());
    assert!(wait_for(|| engine.stats().forwarded_packets == 1));

    // The reply is stuck behind the full socket, yet the supervisor still
    // expires the flow on its own timer.
    assert!(wait_for(|| engine.stats().flows_idle == 1));
    assert_eq!(engine.stats().egress_packets, 0);
    assert_eq!(engine.live_flows(), 0);

    let started = Instant::now();
    let report = runtime.block_on(engine.stop());
    assert!(started.elapsed() < TIMEOUT, "stop was not prompt");
    assert_eq!(report.terminal, TerminalReason::Stopped);

    for _ in 0..queued {
        assert_eq!(recv(&peer, TIMEOUT).expect("prefill").len(), PREFILL.len());
    }
    assert!(recv(&peer, QUIET).is_none(), "the stuck reply was dropped");
}
