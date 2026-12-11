//! Bounded UDP flow dispatch between a `VpnService` descriptor and a
//! [`TrafficHandler`].
//!
//! One [`UdpPacketEngine`] owns three pieces of execution:
//!
//! - a dedicated OS thread that polls the packet fd, validates one raw IP/UDP
//!   packet per read, and hands the datagram to the supervisor;
//! - a dedicated OS thread that receives `(original key, payload)` and is the
//!   only place that builds and writes reply packets, reusing one scratch
//!   buffer;
//! - one Tokio supervisor task on the caller's runtime. It owns the live flow
//!   map and a `JoinSet` of handler tasks, so the per-datagram path takes no
//!   contended lock and no flow is admitted after shutdown.
//!
//! The reader reserves a bounded ingress slot before it copies the payload, the
//! supervisor drops per-flow ingress under backpressure, and the writer queue is
//! bounded, so every queue has an explicit cap. Each flow has one terminal
//! outcome, including "the handler does not implement UDP", which is reported
//! and never answered with a fabricated reply.
//!
//! Cancellation: one small latch holds the [`StopHandle`], so a stop, EOF, or
//! device fault closes the stop pipe and wakes both blocking poll directions.
//! The supervisor sweeps idle flows on its own Tokio timer, independent of a
//! writer that may be blocked on a full socket.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use thiserror::Error;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, Id as TaskId, JoinError, JoinHandle as TaskHandle, JoinSet};
use xudao_proxy::udp::{self, UdpSession};
use xudao_proxy::{
    ConnectionMeta, InboundType, ProxyError, Target, TargetHost, TrafficHandler, UdpFlow,
};

use crate::ip::{
    DropClass, IPV4_HEADER_LEN, UDP_HEADER_LEN, UdpPacketError, encode_udp_packet, parse_udp,
};
use crate::packet::{MAX_PACKET_MTU, PacketError, PacketRead, PacketWrite, PacketWriter};
use crate::{FdTun, OwnerProtocol, OwnerUidResolver, StopHandle};

/// Default cap on concurrent UDP flows.
pub const DEFAULT_MAX_FLOWS: usize = 1024;
/// Default number of queued client payloads per flow.
pub const DEFAULT_FLOW_QUEUE: usize = 16;
/// Default number of queued replies per flow.
pub const DEFAULT_REPLY_QUEUE: usize = 16;
/// Default number of built packets waiting for the writer thread.
pub const DEFAULT_WRITE_QUEUE: usize = 128;
/// Default number of validated datagrams waiting for the supervisor.
pub const DEFAULT_INGRESS_QUEUE: usize = 256;
/// Default admission limit for new flows in any one-second window.
pub const DEFAULT_NEW_FLOWS_PER_SECOND: u32 = 512;
/// Default idle lifetime of a flow without payload or reply activity.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Smallest accepted MTU: an IPv4 header plus a UDP header.
pub const MIN_PACKET_MTU: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN;

/// Largest accepted flow cap. Bounds the flow map and the `JoinSet`.
const MAX_FLOWS_LIMIT: usize = 65_536;
/// Largest accepted depth for any queue.
const MAX_QUEUE_LIMIT: usize = 8_192;
/// Largest accepted new-flow rate.
const MAX_NEW_FLOWS_LIMIT: u32 = 65_536;
/// Longest accepted idle timeout.
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// Length of the admission window.
const ADMISSION_WINDOW_MS: u64 = 1000;
/// UDP destination port captured by DNS forwarding.
const DNS_PORT: u16 = 53;
/// Shortest idle sweep interval.
const MIN_SWEEP: Duration = Duration::from_millis(10);
/// Longest idle sweep interval.
const MAX_SWEEP: Duration = Duration::from_millis(250);

/// Why the engine stopped polling and serving packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalReason {
    /// [`UdpPacketEngine::stop`] or a dropped engine asked for shutdown.
    Stopped,
    /// The packet descriptor reached EOF or hangup.
    EndOfStream,
    /// Reading or writing the packet descriptor failed.
    DeviceFault,
}

impl TerminalReason {
    /// Stable numeric code from ADR 0011, section 4.3, for a caller mapping this
    /// terminal state onto the JNI error surface.
    pub const fn code(self) -> i32 {
        match self {
            Self::Stopped => 0,
            Self::EndOfStream | Self::DeviceFault => 5,
        }
    }
}

/// A handler flow that ended in a reported failure instead of a clean close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowFailure {
    /// The handler does not implement UDP.
    Unsupported,
    /// The handler returned another error.
    Handler,
    /// DNS forwarding could not reach or use the loopback listener.
    Dns,
}

/// Receives terminal flow failures so the integration layer can surface a
/// stable status instead of only a counter.
pub trait FailureObserver: Send + Sync {
    /// Called once per failed flow, off the packet path.
    fn flow_failed(&self, failure: FlowFailure);
}

/// Limits for one engine. All fields are hard caps; nothing is read from the
/// network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpLimits {
    /// Maximum concurrent flows.
    pub max_flows: usize,
    /// Client payloads queued per flow before datagrams are dropped.
    pub flow_queue: usize,
    /// Handler replies queued per flow before the handler sees backpressure.
    pub reply_queue: usize,
    /// Built replies queued for the writer thread before replies are dropped.
    pub write_queue: usize,
    /// Validated datagrams queued for the supervisor before reads are dropped.
    pub ingress_queue: usize,
    /// New flows admitted per one-second window.
    pub new_flows_per_second: u32,
    /// Idle lifetime of a flow without payload or reply activity.
    pub idle_timeout: Duration,
}

impl Default for UdpLimits {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_FLOWS,
            flow_queue: DEFAULT_FLOW_QUEUE,
            reply_queue: DEFAULT_REPLY_QUEUE,
            write_queue: DEFAULT_WRITE_QUEUE,
            ingress_queue: DEFAULT_INGRESS_QUEUE,
            new_flows_per_second: DEFAULT_NEW_FLOWS_PER_SECOND,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

impl UdpLimits {
    /// Reject empty, unbounded, or non-finite settings before any channel or
    /// task exists.
    pub(crate) fn validate(&self) -> Result<(), UdpEngineError> {
        let reason = if !(1..=MAX_FLOWS_LIMIT).contains(&self.max_flows) {
            "max_flows must be between 1 and 65536"
        } else if !(1..=MAX_QUEUE_LIMIT).contains(&self.flow_queue) {
            "flow_queue must be between 1 and 8192"
        } else if !(1..=MAX_QUEUE_LIMIT).contains(&self.reply_queue) {
            "reply_queue must be between 1 and 8192"
        } else if !(1..=MAX_QUEUE_LIMIT).contains(&self.write_queue) {
            "write_queue must be between 1 and 8192"
        } else if !(1..=MAX_QUEUE_LIMIT).contains(&self.ingress_queue) {
            "ingress_queue must be between 1 and 8192"
        } else if !(1..=MAX_NEW_FLOWS_LIMIT).contains(&self.new_flows_per_second) {
            "new_flows_per_second must be between 1 and 65536"
        } else if self.idle_timeout.is_zero() || self.idle_timeout > MAX_IDLE_TIMEOUT {
            "idle_timeout must be greater than zero and at most 24 hours"
        } else {
            return Ok(());
        };
        Err(UdpEngineError::InvalidLimits { reason })
    }
}

/// Creates the socket used to reach the loopback DNS listener.
///
/// The Android integration protects the socket here, before binding,
/// connecting, or sending, so the forwarder never leaves the VPN through an
/// unprotected socket. Protection is the caller's contract, not something this
/// trait can verify. The returned socket must be connected to `target`; a
/// different peer is rejected and the flow fails.
pub trait DnsSocketFactory: Send + Sync {
    /// Create a connected UDP socket to `target`.
    fn connect(&self, target: SocketAddr) -> io::Result<std::net::UdpSocket>;
}

/// Opt-in UDP/53 forwarding to a DNS listener such as the loopback
/// `DnsService`.
///
/// Capture is by destination port, matching the Linux `dns-hijack` behavior, so
/// applications that query `8.8.8.8` directly are covered. `listen` must be a
/// loopback address with a non-zero port; an unspecified address is normalized
/// to loopback of the same family. Replies are built with the original
/// destination as the source.
#[derive(Clone)]
pub struct DnsForwarding {
    /// Loopback listener address. An unspecified address forwards to loopback.
    pub listen: SocketAddr,
    /// Socket factory, which is the socket-protection injection point.
    pub factory: Arc<dyn DnsSocketFactory>,
}

impl std::fmt::Debug for DnsForwarding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DnsForwarding")
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

/// Runtime options for [`UdpPacketEngine::start`].
pub struct UdpEngineOptions {
    /// Interface MTU. Ingress packets and synthesized replies must fit it.
    pub mtu: usize,
    /// Inbound name reported in [`ConnectionMeta::inbound`].
    pub inbound: Arc<str>,
    /// Inbound port reported in [`ConnectionMeta::inbound_port`].
    pub inbound_port: u16,
    /// Traffic handler, normally the embedded engine.
    pub handler: Arc<dyn TrafficHandler>,
    /// UID lookup for local handler flows, pinned to the service that owns this TUN.
    pub owner_uid: Option<OwnerUidResolver>,
    /// Opt-in UDP/53 forwarding. Without it, port 53 follows the normal handler
    /// path.
    pub dns: Option<DnsForwarding>,
    /// Hard caps.
    pub limits: UdpLimits,
    /// Runtime that owns the supervisor and flow tasks. The engine starts no
    /// runtime, and that runtime must provide a time driver.
    pub runtime: tokio::runtime::Handle,
    /// Optional terminal failure sink.
    pub observer: Option<Arc<dyn FailureObserver>>,
}

impl UdpEngineOptions {
    fn validate(&mut self) -> Result<(), UdpEngineError> {
        if !(MIN_PACKET_MTU..=MAX_PACKET_MTU).contains(&self.mtu) {
            return Err(UdpEngineError::InvalidMtu { mtu: self.mtu });
        }
        self.limits.validate()?;
        if let Some(dns) = &mut self.dns {
            dns.listen = validate_dns(dns.listen)?;
        }
        Ok(())
    }

    /// Options with default limits and no DNS forwarding.
    pub fn new(
        mtu: usize,
        inbound: impl Into<Arc<str>>,
        handler: Arc<dyn TrafficHandler>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            mtu,
            inbound: inbound.into(),
            inbound_port: 0,
            handler,
            owner_uid: OwnerUidResolver::for_vpn_service(),
            dns: None,
            limits: UdpLimits::default(),
            runtime,
            observer: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum UdpEngineError {
    #[error("MTU {mtu} is outside the supported range {MIN_PACKET_MTU}..={MAX_PACKET_MTU}")]
    InvalidMtu { mtu: usize },
    #[error("invalid UDP limits: {reason}")]
    InvalidLimits { reason: &'static str },
    #[error("invalid DNS forwarding address: {reason}")]
    InvalidDns { reason: &'static str },
    #[error(transparent)]
    Descriptor(#[from] crate::DescriptorError),
    #[error(transparent)]
    Packet(#[from] PacketError),
    #[error("could not start the {role} thread")]
    Thread {
        role: &'static str,
        #[source]
        source: io::Error,
    },
}

impl UdpEngineError {
    /// Stable numeric code from ADR 0011, section 4.3.
    pub const fn code(&self) -> i32 {
        match self {
            Self::InvalidMtu { .. } | Self::InvalidLimits { .. } | Self::InvalidDns { .. } => 1,
            Self::Descriptor(error) => error.code(),
            Self::Packet(error) => error.code(),
            Self::Thread { .. } => 11,
        }
    }
}

/// Counter set. Every field is monotonic and read with relaxed ordering.
#[derive(Debug, Default)]
pub struct UdpStats {
    ingress_packets: AtomicU64,
    forwarded_packets: AtomicU64,
    egress_packets: AtomicU64,
    oversized_reads: AtomicU64,
    drop_unsupported: AtomicU64,
    drop_malformed: AtomicU64,
    drop_mtu: AtomicU64,
    drop_flow_limit: AtomicU64,
    drop_admission: AtomicU64,
    drop_flow_queue: AtomicU64,
    drop_ingress_queue: AtomicU64,
    drop_reply_queue: AtomicU64,
    drop_stopping: AtomicU64,
    flows_opened: AtomicU64,
    flows_closed: AtomicU64,
    flows_idle: AtomicU64,
    flows_failed: AtomicU64,
    handler_unsupported: AtomicU64,
    handler_errors: AtomicU64,
    dns_errors: AtomicU64,
}

/// Plain snapshot of [`UdpStats`] suitable for `nativeStats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpStatsSnapshot {
    /// Datagrams accepted from the packet fd and handed to the supervisor.
    pub ingress_packets: u64,
    /// Datagrams queued to an existing flow.
    pub forwarded_packets: u64,
    /// Reply packets written to the packet fd.
    pub egress_packets: u64,
    /// Reads that exceeded the configured MTU.
    pub oversized_reads: u64,
    /// Valid packets this datapath does not serve.
    pub drop_unsupported: u64,
    /// Structurally invalid packets.
    pub drop_malformed: u64,
    /// Packets or replies that could not fit the MTU.
    pub drop_mtu: u64,
    /// New flows rejected because the flow table was full.
    pub drop_flow_limit: u64,
    /// New flows rejected by the admission rate limit.
    pub drop_admission: u64,
    /// Datagrams dropped because the per-flow ingress queue was full or closed.
    pub drop_flow_queue: u64,
    /// Datagrams dropped because the reader-to-supervisor queue was full.
    pub drop_ingress_queue: u64,
    /// Replies dropped because the writer queue was full.
    pub drop_reply_queue: u64,
    /// Packets or replies dropped after shutdown started.
    pub drop_stopping: u64,
    /// Flows opened.
    pub flows_opened: u64,
    /// Flows that ended without a failure.
    pub flows_closed: u64,
    /// Flows removed by the idle sweep.
    pub flows_idle: u64,
    /// Flows that ended with a reported failure.
    pub flows_failed: u64,
    /// Flows whose handler does not implement UDP.
    pub handler_unsupported: u64,
    /// Flows whose handler returned another error or panicked.
    pub handler_errors: u64,
    /// Flows whose DNS forwarding failed.
    pub dns_errors: u64,
}

impl UdpStats {
    /// Read all counters once.
    pub fn snapshot(&self) -> UdpStatsSnapshot {
        UdpStatsSnapshot {
            ingress_packets: self.ingress_packets.load(Ordering::Relaxed),
            forwarded_packets: self.forwarded_packets.load(Ordering::Relaxed),
            egress_packets: self.egress_packets.load(Ordering::Relaxed),
            oversized_reads: self.oversized_reads.load(Ordering::Relaxed),
            drop_unsupported: self.drop_unsupported.load(Ordering::Relaxed),
            drop_malformed: self.drop_malformed.load(Ordering::Relaxed),
            drop_mtu: self.drop_mtu.load(Ordering::Relaxed),
            drop_flow_limit: self.drop_flow_limit.load(Ordering::Relaxed),
            drop_admission: self.drop_admission.load(Ordering::Relaxed),
            drop_flow_queue: self.drop_flow_queue.load(Ordering::Relaxed),
            drop_ingress_queue: self.drop_ingress_queue.load(Ordering::Relaxed),
            drop_reply_queue: self.drop_reply_queue.load(Ordering::Relaxed),
            drop_stopping: self.drop_stopping.load(Ordering::Relaxed),
            flows_opened: self.flows_opened.load(Ordering::Relaxed),
            flows_closed: self.flows_closed.load(Ordering::Relaxed),
            flows_idle: self.flows_idle.load(Ordering::Relaxed),
            flows_failed: self.flows_failed.load(Ordering::Relaxed),
            handler_unsupported: self.handler_unsupported.load(Ordering::Relaxed),
            handler_errors: self.handler_errors.load(Ordering::Relaxed),
            dns_errors: self.dns_errors.load(Ordering::Relaxed),
        }
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn count_drop(stats: &UdpStats, error: &UdpPacketError) {
    bump(match error.class() {
        DropClass::Unsupported => &stats.drop_unsupported,
        DropClass::Malformed => &stats.drop_malformed,
        DropClass::Mtu => &stats.drop_mtu,
    });
}

/// Terminal state of one engine plus its counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpEngineReport {
    /// Why the engine stopped.
    pub terminal: TerminalReason,
    /// Counters at shutdown.
    pub stats: UdpStatsSnapshot,
}

/// Client and original destination of one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    client: SocketAddr,
    target: SocketAddr,
}

/// One validated datagram on its way from the reader thread to the supervisor.
#[derive(Debug)]
struct Ingress {
    key: FlowKey,
    payload: Vec<u8>,
}

/// One handler reply on its way from a flow task to the writer thread.
#[derive(Debug)]
struct Reply {
    key: FlowKey,
    payload: Vec<u8>,
}

/// One-shot shutdown latch. The first reason wins, dropping the stop handle
/// wakes blocking packet I/O, and the watch channel wakes idle consumers.
#[derive(Debug)]
struct LatchState {
    stop: Option<StopHandle>,
    terminal: Option<TerminalReason>,
}

#[derive(Debug)]
struct StopLatch {
    state: Mutex<LatchState>,
    stopped: AtomicBool,
    notify: watch::Sender<bool>,
}

impl StopLatch {
    fn new(stop: Option<StopHandle>) -> Self {
        Self {
            state: Mutex::new(LatchState {
                stop,
                terminal: None,
            }),
            stopped: AtomicBool::new(false),
            notify: watch::Sender::new(false),
        }
    }

    fn stop(&self, reason: TerminalReason) {
        let stop = {
            let mut state = lock(&self.state);
            if state.terminal.is_some() {
                return;
            }
            state.terminal = Some(reason);
            state.stop.take()
        };
        // Publish before waking, so a woken supervisor observes the atomic.
        self.stopped.store(true, Ordering::Release);
        // Closing the pipe is what wakes the pending poll calls.
        drop(stop);
        self.notify.send_replace(true);
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn terminal(&self) -> Option<TerminalReason> {
        lock(&self.state).terminal
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everything the reader, the writer, the supervisor, and the flow tasks read.
struct Shared {
    mtu: usize,
    inbound: Arc<str>,
    inbound_port: u16,
    handler: Arc<dyn TrafficHandler>,
    owner_uid: Option<OwnerUidResolver>,
    dns: Option<DnsForwarding>,
    limits: UdpLimits,
    stats: UdpStats,
    live: AtomicUsize,
    latch: StopLatch,
    writer: mpsc::Sender<Reply>,
    observer: Option<Arc<dyn FailureObserver>>,
    base: Instant,
}

impl Shared {
    fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    fn idle_ms(&self) -> u64 {
        u64::try_from(self.limits.idle_timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn sweep_interval(&self) -> Duration {
        (self.limits.idle_timeout / 4).clamp(MIN_SWEEP, MAX_SWEEP)
    }

    fn report(&self, failure: FlowFailure) {
        bump(&self.stats.flows_failed);
        if let Some(observer) = &self.observer {
            observer.flow_failed(failure);
        }
    }
}

/// One-second admission window. Only the supervisor touches it.
struct Admission {
    limit: u32,
    window_start_ms: u64,
    used: u32,
}

impl Admission {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            window_start_ms: 0,
            used: 0,
        }
    }

    fn admit(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.window_start_ms) >= ADMISSION_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.used = 0;
        }
        if self.used >= self.limit {
            return false;
        }
        self.used += 1;
        true
    }
}

/// One terminal outcome per flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowOutcome {
    Closed,
    Unsupported,
    Handler,
    Dns,
}

/// Supervisor-owned view of one live flow.
struct FlowRow {
    packets: mpsc::Sender<Vec<u8>>,
    activity: Arc<AtomicU64>,
    abort: AbortHandle,
}

enum Event {
    Stop,
    Reaped(Option<Result<(TaskId, FlowOutcome), JoinError>>),
    Ingress(Option<Ingress>),
    Tick,
}

/// Sole owner of the live flow map. Every mutation of flow state happens here,
/// so the ingress fast path never takes a lock.
struct Supervisor {
    shared: Arc<Shared>,
    ingress: mpsc::Receiver<Ingress>,
    flows: HashMap<FlowKey, FlowRow>,
    owners: HashMap<TaskId, FlowKey>,
    /// Aborted tasks whose flow row is already gone. Their slot stays counted
    /// until the join completes, so aborted work cannot exhaust the runtime.
    retiring: HashSet<TaskId>,
    tasks: JoinSet<FlowOutcome>,
    admission: Admission,
}

impl Supervisor {
    async fn run(mut self) {
        // Created here, not in `start`: a timer needs the runtime context.
        let mut sweep = tokio::time::interval(self.shared.sweep_interval());
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // A stop, EOF, or fault must win over a ready ingress queue, so the
        // supervisor ends without draining backlog or admitting new flows.
        let mut stopped = self.shared.latch.notify.subscribe();
        loop {
            // The atomic is the authority; the notification only wakes us.
            if self.shared.latch.is_stopped() {
                break;
            }
            let has_tasks = !self.tasks.is_empty();
            let has_flows = !self.flows.is_empty();
            let event = {
                let Self { tasks, ingress, .. } = &mut self;
                tokio::select! {
                    biased;
                    _ = stopped.changed() => Event::Stop,
                    // Idle expiry must stay live while ingress never empties.
                    _ = sweep.tick(), if has_flows => Event::Tick,
                    completion = tasks.join_next_with_id(), if has_tasks => {
                        Event::Reaped(completion)
                    }
                    packet = ingress.recv() => Event::Ingress(packet),
                }
            };
            match event {
                Event::Stop => break,
                Event::Reaped(Some(completion)) => self.reaped(completion),
                Event::Reaped(None) => {}
                Event::Ingress(Some(ingress)) => self.dispatch(ingress),
                // The reader thread exited without a stop, so the device faulted:
                // publish it so the writer wakes, then end without draining.
                Event::Ingress(None) => {
                    self.shared.latch.stop(TerminalReason::DeviceFault);
                    break;
                }
                Event::Tick => self.sweep_idle(),
            }
        }
        self.shutdown().await;
    }

    fn dispatch(&mut self, ingress: Ingress) {
        let now = self.shared.now_ms();
        if let Some(row) = self.flows.get(&ingress.key) {
            match row.packets.try_send(ingress.payload) {
                Ok(()) => {
                    row.activity.store(now, Ordering::Relaxed);
                    bump(&self.shared.stats.forwarded_packets);
                }
                Err(_) => bump(&self.shared.stats.drop_flow_queue),
            }
            return;
        }
        if self.flows.len() + self.retiring.len() >= self.shared.limits.max_flows {
            bump(&self.shared.stats.drop_flow_limit);
            return;
        }
        if !self.admission.admit(now) {
            bump(&self.shared.stats.drop_admission);
            return;
        }
        self.open_flow(ingress.key, ingress.payload, now);
    }

    fn open_flow(&mut self, key: FlowKey, payload: Vec<u8>, now: u64) {
        // Port zero is rejected by the codec, so this can only fail for a
        // destination this datapath cannot name.
        let target = match Target::new(TargetHost::Ip(key.target.ip()), key.target.port()) {
            Ok(target) => target,
            Err(_) => {
                bump(&self.shared.stats.drop_unsupported);
                return;
            }
        };
        let (packets, packets_rx) = mpsc::channel(self.shared.limits.flow_queue);
        let (reply_tx, replies_rx) = mpsc::channel(self.shared.limits.reply_queue);
        let activity = Arc::new(AtomicU64::new(now));
        let abort = self.tasks.spawn(flow_task(
            Arc::clone(&self.shared),
            key,
            target,
            Arc::clone(&activity),
            packets_rx,
            reply_tx,
            replies_rx,
        ));
        let id = abort.id();
        match packets.try_send(payload) {
            Ok(()) => bump(&self.shared.stats.forwarded_packets),
            // A fresh channel always has room; keep the accounting exact if
            // that ever changes.
            Err(_) => bump(&self.shared.stats.drop_flow_queue),
        }
        self.owners.insert(id, key);
        self.flows.insert(
            key,
            FlowRow {
                packets,
                activity,
                abort,
            },
        );
        self.shared.live.fetch_add(1, Ordering::AcqRel);
        bump(&self.shared.stats.flows_opened);
    }

    /// Remove the flow owned by `id`, if any, and release its live slot.
    fn release(&mut self, id: TaskId) -> bool {
        let Some(key) = self.owners.remove(&id) else {
            return false;
        };
        if self.flows.remove(&key).is_some() {
            self.shared.live.fetch_sub(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    fn reaped(&mut self, completion: Result<(TaskId, FlowOutcome), JoinError>) {
        match completion {
            Ok((id, outcome)) => {
                // An idle-swept task has no row left; joining frees its slot.
                if self.retiring.remove(&id) {
                    return;
                }
                if self.release(id) {
                    self.record(outcome);
                }
            }
            Err(error) => {
                let id = error.id();
                if self.retiring.remove(&id) {
                    return;
                }
                if self.release(id) {
                    bump(&self.shared.stats.handler_errors);
                    self.shared.report(FlowFailure::Handler);
                }
            }
        }
    }

    fn record(&self, outcome: FlowOutcome) {
        match outcome {
            FlowOutcome::Closed => bump(&self.shared.stats.flows_closed),
            FlowOutcome::Unsupported => {
                bump(&self.shared.stats.handler_unsupported);
                self.shared.report(FlowFailure::Unsupported);
            }
            FlowOutcome::Handler => {
                bump(&self.shared.stats.handler_errors);
                self.shared.report(FlowFailure::Handler);
            }
            FlowOutcome::Dns => {
                bump(&self.shared.stats.dns_errors);
                self.shared.report(FlowFailure::Dns);
            }
        }
    }

    /// Expire flows with no accepted ingress or reply since the idle deadline.
    /// This runs on the supervisor timer, so a blocked writer cannot delay it.
    fn sweep_idle(&mut self) {
        let now = self.shared.now_ms();
        let idle = self.shared.idle_ms();
        let expired: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, row)| now.saturating_sub(row.activity.load(Ordering::Relaxed)) >= idle)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            let Some(row) = self.flows.remove(&key) else {
                continue;
            };
            row.abort.abort();
            self.owners.remove(&row.abort.id());
            self.retiring.insert(row.abort.id());
            self.shared.live.fetch_sub(1, Ordering::AcqRel);
            bump(&self.shared.stats.flows_idle);
            bump(&self.shared.stats.flows_closed);
        }
    }

    /// Abort every remaining flow, wait for every task to finish, and release
    /// the supervisor. Nothing outlives this call.
    async fn shutdown(mut self) {
        for (_, row) in self.flows.drain() {
            row.abort.abort();
            self.shared.live.fetch_sub(1, Ordering::AcqRel);
            bump(&self.shared.stats.flows_closed);
        }
        self.owners.clear();
        while self.tasks.join_next().await.is_some() {}
        self.shared.live.store(0, Ordering::Release);
    }
}

/// Relay one flow between its bounded channels and the handler or DNS forwarder.
async fn flow_task(
    shared: Arc<Shared>,
    key: FlowKey,
    target: Target,
    activity: Arc<AtomicU64>,
    packets: mpsc::Receiver<Vec<u8>>,
    reply_tx: mpsc::Sender<Vec<u8>>,
    mut replies: mpsc::Receiver<Vec<u8>>,
) -> FlowOutcome {
    let relay_shared = Arc::clone(&shared);
    let relay = async move {
        match relay_shared
            .dns
            .clone()
            .filter(|_| key.target.port() == DNS_PORT)
        {
            Some(dns) => {
                dns_forward(
                    dns,
                    relay_shared.mtu,
                    relay_shared.limits.idle_timeout,
                    packets,
                    reply_tx,
                )
                .await
            }
            None => {
                let process = match &relay_shared.owner_uid {
                    Some(resolver) => {
                        resolver
                            .resolve(OwnerProtocol::Udp, key.client, key.target)
                            .await
                    }
                    None => None,
                };
                if relay_shared.latch.is_stopped() {
                    return FlowOutcome::Closed;
                }
                let flow = UdpFlow {
                    target,
                    client: key.client,
                    meta: ConnectionMeta {
                        inbound: Arc::clone(&relay_shared.inbound),
                        inbound_port: relay_shared.inbound_port,
                        source: key.client,
                        client_remote: Some(key.target),
                        process,
                    },
                };
                match relay_shared
                    .handler
                    .handle_udp_with_inbound_type(flow, packets, reply_tx, InboundType::Tun)
                    .await
                {
                    Ok(()) => FlowOutcome::Closed,
                    Err(error) => classify(&error),
                }
            }
        }
    };
    tokio::pin!(relay);

    // A handler may close its reply sender and then keep working or fail, so a
    // closed receiver is never a successful outcome on its own.
    let mut reply_open = true;
    let outcome = loop {
        if !reply_open {
            break relay.await;
        }
        tokio::select! {
            outcome = &mut relay => break outcome,
            reply = replies.recv() => match reply {
                Some(payload) => {
                    if !forward_reply(&shared, key, &activity, payload) {
                        break FlowOutcome::Closed;
                    }
                }
                None => reply_open = false,
            },
        }
    };
    // Close the handler's sender before draining: a cloned sender could
    // otherwise keep the bounded queue full and the drain unbounded.
    replies.close();
    // Drain the bounded queue the handler filled before it returned.
    while let Ok(payload) = replies.try_recv() {
        forward_reply(&shared, key, &activity, payload);
    }
    outcome
}

/// Hand one reply to the writer thread. Returns false when the engine is going
/// away and the flow should end.
fn forward_reply(shared: &Shared, key: FlowKey, activity: &AtomicU64, payload: Vec<u8>) -> bool {
    match shared.writer.try_send(Reply { key, payload }) {
        Ok(()) => {
            activity.store(shared.now_ms(), Ordering::Relaxed);
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            bump(&shared.stats.drop_reply_queue);
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            bump(&shared.stats.drop_stopping);
            false
        }
    }
}

fn classify(error: &ProxyError) -> FlowOutcome {
    match error {
        ProxyError::Unsupported(_) => FlowOutcome::Unsupported,
        // The supervisor observes idle itself; a handler timeout is its own error.
        _ => FlowOutcome::Handler,
    }
}

/// Forward one DNS flow to the loopback listener with a protected socket.
async fn dns_forward(
    dns: DnsForwarding,
    mtu: usize,
    idle: Duration,
    packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
) -> FlowOutcome {
    let target = dns.listen;
    // Every creation and relay failure is a DNS failure, never a handler error.
    let socket = match dns.factory.connect(target) {
        Ok(socket) => socket,
        Err(_) => return FlowOutcome::Dns,
    };
    if socket.set_nonblocking(true).is_err() {
        return FlowOutcome::Dns;
    }
    let socket = match TokioUdpSocket::from_std(socket) {
        Ok(socket) => socket,
        Err(_) => return FlowOutcome::Dns,
    };
    if socket.peer_addr().ok() != Some(target) {
        return FlowOutcome::Dns;
    }
    let session = DnsUdpSession {
        socket,
        // The extra byte detects a datagram that cannot fit the MTU instead of
        // forwarding a silently truncated answer.
        buffer: vec![0u8; mtu + 1],
    };
    match udp::run(Box::new(session), packets, replies, idle, None).await {
        Ok(()) => FlowOutcome::Closed,
        Err(_) => FlowOutcome::Dns,
    }
}

/// Normalize an unspecified listener address to loopback, as the Linux TUN does.
fn forward_address(listen: SocketAddr) -> SocketAddr {
    if !listen.ip().is_unspecified() {
        return listen;
    }
    match listen.ip() {
        std::net::IpAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, listen.port())),
        std::net::IpAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, listen.port())),
    }
}

/// Validate and normalize the DNS listener: loopback only, non-zero port.
fn validate_dns(listen: SocketAddr) -> Result<SocketAddr, UdpEngineError> {
    let listen = forward_address(listen);
    let reason = if listen.port() == 0 {
        "port must be non-zero"
    } else if !listen.ip().is_loopback() {
        "listen address must be loopback"
    } else {
        return Ok(listen);
    };
    Err(UdpEngineError::InvalidDns { reason })
}

struct DnsUdpSession {
    socket: TokioUdpSocket,
    buffer: Vec<u8>,
}

#[async_trait]
impl UdpSession for DnsUdpSession {
    async fn send(&mut self, payload: &[u8]) -> xudao_proxy::Result<()> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&mut self) -> xudao_proxy::Result<Vec<u8>> {
        let length = self.socket.recv(&mut self.buffer).await?;
        if length == self.buffer.len() {
            return Err(ProxyError::Protocol(
                "DNS reply exceeds the packet MTU".to_string(),
            ));
        }
        Ok(self.buffer[..length].to_vec())
    }
}

/// Packet-facing half of the UDP supervisor. The unified pump borrows its own
/// ingress buffer and prepares replies in one reusable egress buffer.
pub(crate) struct UdpDispatch {
    shared: Arc<Shared>,
    ingress: mpsc::Sender<Ingress>,
    replies: mpsc::Receiver<Reply>,
}

impl UdpDispatch {
    fn new(options: UdpEngineOptions, stop: Option<StopHandle>) -> (Self, Supervisor) {
        let limits = options.limits;
        let (writer, replies) = mpsc::channel(limits.write_queue);
        let (ingress, incoming) = mpsc::channel(limits.ingress_queue);
        let shared = Arc::new(Shared {
            mtu: options.mtu,
            inbound: options.inbound,
            inbound_port: options.inbound_port,
            handler: options.handler,
            owner_uid: options.owner_uid,
            dns: options.dns,
            limits,
            stats: UdpStats::default(),
            live: AtomicUsize::new(0),
            latch: StopLatch::new(stop),
            writer,
            observer: options.observer,
            base: Instant::now(),
        });
        let supervisor = Supervisor {
            shared: Arc::clone(&shared),
            ingress: incoming,
            flows: HashMap::new(),
            owners: HashMap::new(),
            retiring: HashSet::new(),
            tasks: JoinSet::new(),
            admission: Admission::new(limits.new_flows_per_second),
        };
        (
            Self {
                shared,
                ingress,
                replies,
            },
            supervisor,
        )
    }

    pub(crate) fn start(
        mut options: UdpEngineOptions,
    ) -> Result<(Self, TaskHandle<()>), UdpEngineError> {
        options.validate()?;
        let runtime = options.runtime.clone();
        let (dispatch, supervisor) = Self::new(options, None);
        Ok((dispatch, runtime.spawn(supervisor.run())))
    }

    pub(crate) fn receive(&self, packet: &[u8]) {
        submit_udp(packet, &self.ingress, &self.shared);
    }

    /// One channel receive per call, including an unencodable reply. The caller
    /// can service stop, TCP and ingress between dropped datagrams.
    pub(crate) async fn next_reply(&mut self, scratch: &mut Vec<u8>) -> bool {
        let Some(reply) = self.replies.recv().await else {
            return false;
        };
        scratch.clear();
        encode_reply(&self.shared, reply, scratch);
        true
    }

    pub(crate) fn written(&self) {
        bump(&self.shared.stats.egress_packets);
    }

    pub(crate) fn stats(&self) -> UdpStatsSnapshot {
        self.shared.stats.snapshot()
    }

    pub(crate) fn stop(&self, reason: TerminalReason) {
        self.shared.latch.stop(reason);
    }
}

fn submit_udp(packet: &[u8], ingress: &mpsc::Sender<Ingress>, shared: &Shared) {
    let datagram = match parse_udp(packet, shared.mtu) {
        Ok(datagram) => datagram,
        Err(error) => {
            count_drop(&shared.stats, &error);
            return;
        }
    };
    match ingress.try_reserve() {
        Ok(permit) => {
            bump(&shared.stats.ingress_packets);
            permit.send(Ingress {
                key: FlowKey {
                    client: datagram.source,
                    target: datagram.destination,
                },
                payload: datagram.payload.to_vec(),
            });
        }
        Err(mpsc::error::TrySendError::Full(())) => bump(&shared.stats.drop_ingress_queue),
        Err(mpsc::error::TrySendError::Closed(())) => bump(&shared.stats.drop_stopping),
    }
}

fn encode_reply(shared: &Shared, reply: Reply, scratch: &mut Vec<u8>) -> bool {
    match encode_udp_packet(
        scratch,
        reply.key.target,
        reply.key.client,
        &reply.payload,
        shared.mtu,
    ) {
        Ok(()) => true,
        Err(error) => {
            count_drop(&shared.stats, &error);
            false
        }
    }
}

/// Poll the packet fd, validate one packet, and reserve ingress capacity before
/// copying the payload.
fn reader_loop(
    mut reader: crate::PacketReader,
    ingress: mpsc::Sender<Ingress>,
    shared: Arc<Shared>,
) {
    loop {
        match reader.read_packet() {
            Ok(PacketRead::Packet(packet)) => submit_udp(packet, &ingress, &shared),
            Ok(PacketRead::Oversized) => bump(&shared.stats.oversized_reads),
            Ok(PacketRead::EndOfStream) => {
                shared.latch.stop(TerminalReason::EndOfStream);
                return;
            }
            Ok(PacketRead::Cancelled) => return,
            Err(_) => {
                shared.latch.stop(TerminalReason::DeviceFault);
                return;
            }
        }
    }
}

/// The UDP-only entry point runs these blocking writes on its egress thread.
async fn writer_loop(
    mut writer: PacketWriter,
    mut replies: mpsc::Receiver<Reply>,
    shared: Arc<Shared>,
) {
    let mut scratch = Vec::with_capacity(shared.mtu);
    let mut stopped = shared.latch.notify.subscribe();
    while !shared.latch.is_stopped() {
        let reply = tokio::select! {
            biased;
            _ = stopped.changed() => return,
            reply = replies.recv() => reply,
        };
        let Some(reply) = reply else { return };
        if !encode_reply(&shared, reply, &mut scratch) {
            continue;
        }
        match writer.write_packet(&scratch) {
            Ok(PacketWrite::Written) => bump(&shared.stats.egress_packets),
            Ok(PacketWrite::Cancelled) => return,
            Err(PacketError::WriteHangup) => {
                shared.latch.stop(TerminalReason::EndOfStream);
                return;
            }
            Err(_) => {
                shared.latch.stop(TerminalReason::DeviceFault);
                return;
            }
        }
    }
}

/// Bounded UDP datapath over one borrowed `VpnService` descriptor.
///
/// The engine duplicates the descriptor through [`FdTun::attach`], owns only
/// that duplicate, and never closes or changes the caller's descriptor. Drop
/// the engine, or await [`UdpPacketEngine::stop`], to end both threads and the
/// flow tasks.
pub struct UdpPacketEngine {
    shared: Arc<Shared>,
    supervisor: Option<TaskHandle<()>>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
    runtime: tokio::runtime::Handle,
}

impl UdpPacketEngine {
    /// Start packet I/O and bounded UDP dispatch over `packet`.
    ///
    /// `packet` must be the nonblocking raw-IP descriptor from
    /// `VpnService.Builder.establish()`; it is only borrowed for duplication.
    pub fn start(
        packet: BorrowedFd<'_>,
        mut options: UdpEngineOptions,
    ) -> Result<Self, UdpEngineError> {
        options.validate()?;
        let runtime = options.runtime.clone();
        let (tun, stop) = FdTun::attach(packet)?;
        let (reader, writer) = tun.into_packet_io(options.mtu)?;
        let (dispatch, supervisor) = UdpDispatch::new(options, Some(stop));
        let UdpDispatch {
            shared,
            ingress,
            replies,
        } = dispatch;

        let reader_thread = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("xudao-udp-ingress".to_string())
                .spawn(move || reader_loop(reader, ingress, shared))
                .map_err(|source| UdpEngineError::Thread {
                    role: "ingress",
                    source,
                })?
        };
        let writer_thread = {
            let writer_shared = Arc::clone(&shared);
            let runtime = runtime.clone();
            match thread::Builder::new()
                .name("xudao-udp-egress".to_string())
                .spawn(move || runtime.block_on(writer_loop(writer, replies, writer_shared)))
            {
                Ok(thread) => thread,
                Err(source) => {
                    shared.latch.stop(TerminalReason::Stopped);
                    let _ = reader_thread.join();
                    return Err(UdpEngineError::Thread {
                        role: "egress",
                        source,
                    });
                }
            }
        };
        let supervisor = runtime.spawn(supervisor.run());

        Ok(Self {
            shared,
            supervisor: Some(supervisor),
            reader: Some(reader_thread),
            writer: Some(writer_thread),
            runtime,
        })
    }

    /// Counters, including drops and terminal flow failures.
    pub fn stats(&self) -> UdpStatsSnapshot {
        self.shared.stats.snapshot()
    }

    /// Terminal reason once the engine stopped on its own; `None` while live.
    pub fn terminal(&self) -> Option<TerminalReason> {
        self.shared.latch.terminal()
    }

    /// Number of flows currently in the table.
    pub fn live_flows(&self) -> usize {
        self.shared.live.load(Ordering::Relaxed)
    }

    /// Stop both threads and every flow task, then report the final state.
    ///
    /// The blocking joins and the supervisor's task joins are awaited, so no
    /// flow survives this call. Cancellation happens first, so a full socket or
    /// queue cannot delay it.
    pub async fn stop(mut self) -> UdpEngineReport {
        self.shared.latch.stop(TerminalReason::Stopped);
        let reader = self.reader.take();
        let writer = self.writer.take();
        let join = self.runtime.spawn_blocking(move || {
            if let Some(thread) = reader {
                let _ = thread.join();
            }
            if let Some(thread) = writer {
                let _ = thread.join();
            }
        });
        let _ = join.await;
        if let Some(supervisor) = self.supervisor.take() {
            let _ = supervisor.await;
        }
        UdpEngineReport {
            terminal: self
                .shared
                .latch
                .terminal()
                .unwrap_or(TerminalReason::Stopped),
            stats: self.shared.stats.snapshot(),
        }
    }
}

impl Drop for UdpPacketEngine {
    fn drop(&mut self) {
        // Cancellation wakes both poll threads even if no runtime is polled.
        self.shared.latch.stop(TerminalReason::Stopped);
        if let Some(thread) = self.reader.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.writer.take() {
            let _ = thread.join();
        }
        // Dropping the supervisor aborts its JoinSet, so no flow task survives
        // the runtime that owns it.
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_listeners_are_normalized_and_must_be_loopback() {
        assert_eq!(
            validate_dns("0.0.0.0:1053".parse().expect("addr")).expect("v4 loopback"),
            "127.0.0.1:1053".parse::<SocketAddr>().expect("loopback")
        );
        assert_eq!(
            validate_dns("[::]:1053".parse().expect("addr")).expect("v6 loopback"),
            "[::1]:1053".parse::<SocketAddr>().expect("loopback")
        );
        assert_eq!(
            validate_dns("127.0.0.1:1053".parse().expect("addr")).expect("kept"),
            "127.0.0.1:1053".parse::<SocketAddr>().expect("kept")
        );
        for (address, reason) in [
            ("127.0.0.1:0", "port must be non-zero"),
            ("192.0.2.1:53", "listen address must be loopback"),
            ("0.0.0.0:0", "port must be non-zero"),
        ] {
            let error = validate_dns(address.parse().expect("addr")).expect_err("invalid");
            assert!(matches!(error, UdpEngineError::InvalidDns { reason: got } if got == reason));
            assert_eq!(error.code(), 1);
        }
    }

    #[test]
    fn limits_reject_zero_and_unbounded_budgets() {
        assert!(UdpLimits::default().validate().is_ok());
        for limits in [
            UdpLimits {
                max_flows: 0,
                ..UdpLimits::default()
            },
            UdpLimits {
                max_flows: MAX_FLOWS_LIMIT + 1,
                ..UdpLimits::default()
            },
            UdpLimits {
                flow_queue: 0,
                ..UdpLimits::default()
            },
            UdpLimits {
                reply_queue: MAX_QUEUE_LIMIT + 1,
                ..UdpLimits::default()
            },
            UdpLimits {
                write_queue: 0,
                ..UdpLimits::default()
            },
            UdpLimits {
                ingress_queue: MAX_QUEUE_LIMIT + 1,
                ..UdpLimits::default()
            },
            UdpLimits {
                new_flows_per_second: 0,
                ..UdpLimits::default()
            },
            UdpLimits {
                new_flows_per_second: MAX_NEW_FLOWS_LIMIT + 1,
                ..UdpLimits::default()
            },
            UdpLimits {
                idle_timeout: Duration::ZERO,
                ..UdpLimits::default()
            },
            UdpLimits {
                idle_timeout: MAX_IDLE_TIMEOUT + Duration::from_secs(1),
                ..UdpLimits::default()
            },
        ] {
            let error = limits.validate().expect_err("invalid limits");
            assert_eq!(error.code(), 1);
        }
    }

    #[test]
    fn admission_caps_new_flows_per_window() {
        let mut admission = Admission::new(3);
        assert!(admission.admit(1_000));
        assert!(admission.admit(1_000));
        assert!(admission.admit(1_000));
        assert!(!admission.admit(1_000));
        assert!(!admission.admit(1_999));
        // A new window resets the budget.
        assert!(admission.admit(2_000));
        assert!(admission.admit(2_000));
        assert!(admission.admit(2_000));
        assert!(!admission.admit(2_000));
    }

    #[test]
    fn handler_errors_are_classified_truthfully() {
        assert_eq!(
            classify(&ProxyError::Unsupported("no udp".to_string())),
            FlowOutcome::Unsupported
        );
        assert_eq!(
            classify(&ProxyError::Timeout("handler gave up".to_string())),
            FlowOutcome::Handler
        );
        assert_eq!(
            classify(&ProxyError::Protocol("bad".to_string())),
            FlowOutcome::Handler
        );
        assert_eq!(TerminalReason::Stopped.code(), 0);
        assert_eq!(TerminalReason::EndOfStream.code(), 5);
    }
}
