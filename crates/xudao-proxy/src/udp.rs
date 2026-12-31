//! UDP datagram flow plumbing shared by datapaths and outbounds.
//!
//! A datapath creates a [`UdpFlow`] plus two bounded channels: client payloads
//! flow into [`run`] and replies flow back to the client. Outbounds provide a
//! [`UdpSession`] that knows how to put those payloads on the wire. Transparent
//! capture (TUN/TPROXY/eBPF) is a separate package; this module only defines
//! the userspace contract.

#[cfg(test)]
mod observed_tests;
#[cfg(test)]
mod queued_tests;
mod queues;

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout, timeout_at};

pub use queues::{Queued, UdpBudgetSnapshot, UdpQueueSnapshot, UdpQueues};

use crate::error::{ProxyError, Result};
use crate::inbound::ConnectionMeta;
use crate::sniff::{
    QuicInitialConnection, QuicInitialId, quic_initial_connection, quic_initial_id,
};
use crate::target::Target;

/// Capacity of each direction's payload channel.
pub const UDP_CHANNEL_CAPACITY: usize = 256;

/// Drop a UDP flow that has seen no payload or reply for this long.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Upper bound for a single UDP payload. Larger datagrams are rejected rather
/// than fragmented in the userspace relay.
pub const MAX_UDP_DATAGRAM: usize = 65_535;

const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_SEND_GAP: Duration = Duration::from_millis(200);
const INITIAL_REPLY_TIMEOUT: Duration = Duration::from_secs(2);
const QUIC_STALL_MIN_SPAN: Duration = Duration::from_secs(1);
const QUIC_STALL_TIMEOUT: Duration = Duration::from_secs(4);

thread_local! {
    static RECV_SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0; MAX_UDP_DATAGRAM]);
}

/// Connected sockets rely on kernel peer filtering. For an unconnected socket,
/// discard packets from other sources before passing the datagram to the decoder.
pub(crate) async fn recv_datagram(
    socket: &UdpSocket,
    expected_source: Option<SocketAddr>,
    mut decode: impl FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    // Keep the borrow inside a single poll so pending receives can share a
    // worker, be cancelled, or resume on another thread.
    poll_fn(|cx| {
        RECV_SCRATCH
            .try_with(|scratch| {
                let mut scratch = scratch
                    .try_borrow_mut()
                    .map_err(|_| io::Error::other("reentrant UDP receive"))?;
                loop {
                    let mut buf = ReadBuf::new(&mut scratch);
                    if let Some(source) = expected_source {
                        if ready!(socket.poll_recv_from(cx, &mut buf))? != source {
                            continue;
                        }
                    } else {
                        ready!(socket.poll_recv(cx, &mut buf))?;
                    }
                    return Poll::Ready(decode(buf.filled()));
                }
            })
            .map_err(|_| io::Error::other("UDP receive scratch unavailable"))?
    })
    .await
}

/// Receive an owned datagram from a connected socket using shared worker scratch.
pub async fn recv_connected(socket: &UdpSocket) -> Result<Vec<u8>> {
    recv_datagram(socket, None, |datagram| Ok(datagram.to_vec())).await
}

/// A UDP flow accepted by an inbound or datapath.
#[derive(Debug, Clone)]
pub struct UdpFlow {
    /// Original destination after any datapath translation.
    pub target: Target,
    /// Client address that owns this flow.
    pub client: SocketAddr,
    /// Inbound metadata used for rule matching and tracking.
    pub meta: ConnectionMeta,
}

/// Optional Linux handler for transparent flows sharing one set of queue budgets.
#[cfg(target_os = "linux")]
#[async_trait]
pub trait QueuedUdpHandler: Send + Sync {
    fn queues(&self) -> Arc<UdpQueues>;

    async fn handle_queued_udp(
        &self,
        flow: UdpFlow,
        packets: InboundPackets,
        replies: OutboundReplies,
        inbound_type: crate::InboundType,
    ) -> crate::Result<()>;

    /// Dispatch the first admitted datagram's evidence with the charged flow.
    async fn handle_queued_udp_with_ingress(
        &self,
        flow: UdpFlow,
        packets: InboundPackets,
        replies: OutboundReplies,
        ingress: crate::IngressMetadata,
    ) -> crate::Result<()> {
        self.handle_queued_udp(flow, packets, replies, ingress.inbound_type)
            .await
    }
}

/// Client datagrams available to the sniffer and the relay.
pub enum InboundPackets {
    Plain(mpsc::Receiver<Vec<u8>>),
    Charged(mpsc::Receiver<Queued<Box<[u8]>>>),
}

impl InboundPackets {
    fn is_closed(&self) -> bool {
        match self {
            Self::Plain(rx) => rx.is_closed(),
            Self::Charged(rx) => rx.is_closed(),
        }
    }

    /// Release ingress bytes at first dequeue and reuse the packet allocation.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Plain(rx) => rx.recv().await,
            Self::Charged(rx) => Some(rx.recv().await?.into_inner().into_vec()),
        }
    }
}

/// A per-client check for Initials that cannot use the active route.
pub trait QuicInitialFilter: Sync {
    fn discard_initial(&self, id: QuicInitialConnection) -> bool;
}

/// Return path from the session to the per-flow reply queue.
pub enum OutboundReplies {
    Plain(mpsc::Sender<Vec<u8>>),
    Charged(mpsc::Sender<Queued<Vec<u8>>>, Arc<UdpQueues>),
}

impl OutboundReplies {
    fn is_closed(&self) -> bool {
        match self {
            Self::Plain(tx) => tx.is_closed(),
            Self::Charged(tx, _) => tx.is_closed(),
        }
    }

    /// Wait for the client to stop accepting replies while between sessions.
    pub async fn closed(&self) {
        match self {
            Self::Plain(tx) => tx.closed().await,
            Self::Charged(tx, _) => tx.closed().await,
        }
    }

    /// Only channel closure ends the flow. A byte refusal drops one reply.
    async fn send(&self, reply: Vec<u8>) -> std::result::Result<(), ()> {
        match self {
            Self::Plain(tx) => tx.send(reply).await.map_err(|_| ()),
            Self::Charged(tx, queues) => {
                if tx.is_closed() {
                    return Err(());
                }
                let Some(reply) = queues.try_reply(reply) else {
                    return Ok(());
                };
                // Keep the reservation while waiting for a per-flow slot. Cancelling
                // this future or dropping a failed send releases it automatically.
                tx.send(reply).await.map_err(|_| ())
            }
        }
    }
}

/// Byte counters updated as payloads cross the relay.
#[derive(Clone, Copy)]
pub struct UdpCounters<'a> {
    /// Client-to-remote bytes.
    pub upload: &'a AtomicU64,
    /// Remote-to-client bytes.
    pub download: &'a AtomicU64,
}

/// A protocol-specific UDP session for one fixed target.
#[async_trait]
pub trait UdpSession: Send {
    /// Send one datagram to the flow target.
    async fn send(&mut self, payload: &[u8]) -> Result<()>;

    /// Receive one datagram from the flow target.
    async fn recv(&mut self) -> Result<Vec<u8>>;

    /// Optional handle for sending while `recv` is pending on the same session.
    /// The relay requests this once and keeps at most one send in flight.
    fn independent_sender(&self) -> Option<Box<dyn UdpSender>> {
        None
    }
}

/// An upload must be able to progress independently of a pending receive.
#[async_trait]
pub trait UdpSender: Send {
    async fn send(&mut self, payload: &[u8]) -> Result<()>;
}

/// Passive, per-flow feedback for the outbound selected by the caller.
pub trait UdpObserver: Sync {
    /// The session sent its first datagram successfully, before the first reply.
    /// Linux-only so other platforms pay nothing for the extra callback.
    #[cfg(target_os = "linux")]
    fn on_first_send(&self) {}

    /// The session returned its first valid datagram, before reply queue admission.
    fn on_reply(&self);

    /// The relay's idle timer expired before the first valid reply.
    #[cfg(target_os = "linux")]
    fn on_idle(&self) {}

    /// Called at most once for unanswered QUIC Initial retries. Return `true`
    /// to retire this session, or `false` to keep relaying and await a late reply.
    fn on_unanswered_initials(&self) -> bool;

    /// Sustained sends after a QUIC reply went unanswered. Reported at most
    /// once per session, without retiring it or replaying any payload.
    fn on_quic_stall(&self) {}

    /// The session failed to send or receive, including a relay send timeout.
    /// The caller decides which errors are transient.
    fn on_relay_error(&self, _error: &ProxyError) {}

    /// The session failed to receive while a successfully sent QUIC Initial
    /// still awaited its first reply. The default preserves the ordinary error
    /// feedback for existing observers.
    fn on_pending_receive_error(&self, error: &ProxyError) {
        self.on_relay_error(error);
    }
}

enum Initials {
    Waiting,
    First {
        id: QuicInitialId,
        sent: Instant,
    },
    Retried {
        id: QuicInitialId,
        deadline: Instant,
    },
    Reported,
}

impl Initials {
    fn sent(&mut self, payload: &[u8]) {
        if matches!(self, Self::Reported) {
            return;
        }
        let Some(id) = quic_initial_id(payload) else {
            return;
        };
        match self {
            Self::First { id: first, sent } if *first == id => {
                if sent.elapsed() >= QUIC_SEND_GAP {
                    *self = Self::Retried {
                        id,
                        deadline: *sent + INITIAL_REPLY_TIMEOUT,
                    };
                }
            }
            Self::Retried { id: armed, .. } if *armed == id => {}
            // The client can reuse a UDP socket for a new connection. Never
            // carry a previous connection's send time into its retry window.
            _ => {
                *self = Self::First {
                    id,
                    sent: Instant::now(),
                }
            }
        }
    }
}

enum Observation {
    AwaitingReply(Initials),
    AwaitingNewReply,
    Established,
    Sampling {
        first: Instant,
        second: Option<Instant>,
        // Latest send between an eligible second and the one-second span. It
        // preserves a qualifying window once the first sample expires.
        successor: Option<Instant>,
    },
    Armed {
        deadline: Instant,
    },
    Done,
}

impl Observation {
    fn sent(&mut self, payload: &[u8]) {
        match self {
            Self::AwaitingReply(initials) => initials.sent(payload),
            Self::AwaitingNewReply | Self::Done => {}
            // A reused tuple can carry another connection. Discard its predecessor's
            // samples and deadline without re-enabling Initial retirement.
            _ if payload.first().is_some_and(|byte| byte & 0x80 != 0)
                && quic_initial_id(payload).is_some() =>
            {
                *self = Self::AwaitingNewReply;
            }
            Self::Established => {
                *self = Self::Sampling {
                    first: Instant::now(),
                    second: None,
                    successor: None,
                };
            }
            Self::Sampling {
                first,
                second,
                successor,
            } => {
                let now = Instant::now();
                if now - *first >= QUIC_STALL_TIMEOUT {
                    // Discard expired samples. A fresh second and its successor
                    // keep the qualifying suffix; a fresh successor alone starts
                    // the next window from that send.
                    let fresh_second = second
                        .take()
                        .filter(|&sent| now - sent < QUIC_STALL_TIMEOUT);
                    let fresh_successor = successor
                        .take()
                        .filter(|&sent| now - sent < QUIC_STALL_TIMEOUT);
                    match fresh_second {
                        Some(promoted) => {
                            *first = promoted;
                            *second = fresh_successor;
                        }
                        None => *first = fresh_successor.unwrap_or(now),
                    }
                }
                let span = now - *first;
                if let Some(second) = second {
                    // Keep the earliest eligible second send. A burst between it
                    // and the third send cannot move the deadline or shorten the span.
                    if span >= QUIC_STALL_MIN_SPAN && now - *second >= QUIC_SEND_GAP {
                        *self = Self::Armed {
                            deadline: *first + QUIC_STALL_TIMEOUT,
                        };
                    } else if span < QUIC_STALL_MIN_SPAN && now - *second >= QUIC_SEND_GAP {
                        // Retain the latest qualifying send so an expired first
                        // sample cannot mask this window on the next send.
                        *successor = Some(now);
                    }
                } else if span >= QUIC_SEND_GAP {
                    *second = Some(now);
                }
            }
            Self::Armed { .. } => {}
        }
    }

    fn reply(&mut self, observer: &dyn UdpObserver) {
        match self {
            Self::AwaitingReply(initials) => {
                // Only a successfully forwarded Initial before the first reply
                // identifies the session. Later QUIC payloads can stay opaque.
                *self = if matches!(initials, Initials::Waiting) {
                    Self::Done
                } else {
                    Self::Established
                };
                observer.on_reply();
            }
            Self::AwaitingNewReply | Self::Sampling { .. } | Self::Armed { .. } => {
                *self = Self::Established;
            }
            Self::Established | Self::Done => {}
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::AwaitingReply(Initials::Retried { deadline, .. }) | Self::Armed { deadline } => {
                Some(*deadline)
            }
            _ => None,
        }
    }

    /// Report a receive error while a successfully sent QUIC Initial still
    /// awaits its first reply. Every other state keeps the ordinary feedback.
    fn report_receive_error(&self, observer: Option<&dyn UdpObserver>, error: &ProxyError) {
        let Some(observer) = observer else {
            return;
        };
        match self {
            Self::AwaitingReply(Initials::First { .. } | Initials::Retried { .. }) => {
                observer.on_pending_receive_error(error);
            }
            _ => observer.on_relay_error(error),
        }
    }

    /// Only unanswered Initials can relinquish the client channels.
    fn expire(&mut self, observer: Option<&dyn UdpObserver>) -> bool {
        match self {
            Self::AwaitingReply(initials) => {
                *initials = Initials::Reported;
                observer.is_some_and(UdpObserver::on_unanswered_initials)
            }
            Self::Armed { .. } => {
                *self = Self::Done;
                if let Some(observer) = observer {
                    observer.on_quic_stall();
                }
                false
            }
            _ => false,
        }
    }
}

/// Relay datagrams between the caller channels and an outbound session.
///
/// The flow ends cleanly when either channel closes. An idle period longer than
/// `idle` returns [`ProxyError::Timeout`]; the session is dropped in every exit
/// path, which closes sockets and control connections.
pub async fn run(
    session: Box<dyn UdpSession>,
    packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
) -> Result<()> {
    run_with_first_packet(session, packets, replies, idle, counters, None).await
}

/// Relay datagrams, sending an inspected first packet ahead of the queue.
pub async fn run_with_first_packet(
    session: Box<dyn UdpSession>,
    packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
    first_packet: Option<Vec<u8>>,
) -> Result<()> {
    run_queued(
        session,
        InboundPackets::Plain(packets),
        OutboundReplies::Plain(replies),
        idle,
        counters,
        first_packet,
    )
    .await
}

/// Relay plain or charged datagrams. An inspected first packet has already
/// left the ingress queue and is sent once before receiving more packets.
pub async fn run_queued(
    session: Box<dyn UdpSession>,
    packets: InboundPackets,
    replies: OutboundReplies,
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
    first_packet: Option<Vec<u8>>,
) -> Result<()> {
    run_queued_observed(
        session,
        packets,
        replies,
        idle,
        counters,
        first_packet,
        None,
    )
    .await
    .map(|_| ())
}

/// A stalled outbound relinquishes the existing client flow. No previously
/// sent payload is retained. Wait for a new datagram before opening a session.
pub enum RelayExit {
    Closed,
    Stalled {
        packets: InboundPackets,
        replies: OutboundReplies,
        idle_deadline: Instant,
    },
}

enum Datagram {
    Upload(Vec<u8>),
    Reply(Vec<u8>),
}

/// Relay like [`run_queued`], optionally observing session progress and errors.
/// Two matching QUIC Initials sent at least 200 ms apart arm a retirement
/// deadline two seconds from the first send. A later retry can arm it immediately.
/// After a reply, three sends spaced at least 200 ms apart over at least one
/// second can signal a stall four seconds from the first send. A new Initial
/// clears the window and pauses sampling until another reply. Relaying continues.
pub async fn run_queued_observed(
    session: Box<dyn UdpSession>,
    mut packets: InboundPackets,
    replies: OutboundReplies,
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
    first_packet: Option<Vec<u8>>,
    observer: Option<&dyn UdpObserver>,
) -> Result<RelayExit> {
    match run_queued_session(
        session,
        (&mut packets, &replies),
        idle,
        counters,
        first_packet,
        observer,
        None,
    )
    .await?
    {
        Some(idle_deadline) => Ok(RelayExit::Stalled {
            packets,
            replies,
            idle_deadline,
        }),
        None => Ok(RelayExit::Closed),
    }
}

/// Run one outbound while the caller retains its client channels on all exits.
/// Only an observer-authorized stall returns a deadline for a replacement.
pub async fn run_queued_session(
    mut session: Box<dyn UdpSession>,
    (packets, replies): (&mut InboundPackets, &OutboundReplies),
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
    mut first_packet: Option<Vec<u8>>,
    observer: Option<&dyn UdpObserver>,
    initial_filter: Option<&dyn QuicInitialFilter>,
) -> Result<Option<Instant>> {
    let report_error = |error: &ProxyError| {
        if let Some(observer) = observer {
            observer.on_relay_error(error);
        }
    };
    let forward_reply = |reply: Vec<u8>, observation: &mut Observation| {
        if reply.len() > MAX_UDP_DATAGRAM {
            return Err(ProxyError::Protocol(format!(
                "UDP reply is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                reply.len()
            )));
        }
        if let Some(observer) = observer {
            observation.reply(observer);
        }
        if let Some(counters) = &counters {
            counters
                .download
                .fetch_add(reply.len() as u64, Ordering::Relaxed);
        }
        Ok(replies.send(reply))
    };
    let mut sender = session.independent_sender();
    let mut observation = Observation::AwaitingReply(Initials::Waiting);
    #[cfg(target_os = "linux")]
    let mut first_send_reported = false;
    loop {
        let idle_timer = sleep(idle);
        tokio::pin!(idle_timer);
        let mut recv = session.recv();
        let datagram = loop {
            let deadline = observation
                .deadline()
                .filter(|&at| at < idle_timer.deadline());
            tokio::select! {
                packet = async {
                    if let Some(payload) = first_packet.take() {
                        return Some(payload);
                    }
                    let (Observation::AwaitingReply(_), Some(at)) = (&observation, deadline) else {
                        return packets.recv().await;
                    };
                    // The select can stay parked across expiry. Check on each poll so
                    // the receive timeout below gets the last look at the session
                    // before either session takes the next queued datagram.
                    let mut next = std::pin::pin!(packets.recv());
                    poll_fn(|cx| {
                        if Instant::now() >= at {
                            return Poll::Pending;
                        }
                        next.as_mut().poll(cx)
                    }).await
                } => match packet {
                    // Stay in this select loop so a discard preserves the receive
                    // future, idle timer and any outstanding observation deadline.
                    Some(payload) if initial_filter.is_some_and(|filter| {
                        quic_initial_connection(&payload).is_some_and(|id| filter.discard_initial(id))
                    }) => continue,
                    Some(payload) => break Datagram::Upload(payload),
                    None => return Ok(None),
                },
                // Poll the session before declaring silence. Borrow the receive so
                // declining retirement preserves both it and the original idle timer.
                reply = async {
                    match deadline {
                        Some(at) => timeout_at(at, &mut recv).await.ok(),
                        None => Some((&mut recv).await),
                    }
                } => {
                    if let Some(reply) = reply {
                        break Datagram::Reply(
                            reply.inspect_err(|error| {
                                observation.report_receive_error(observer, error);
                            })?,
                        );
                    }
                    let active = observer.filter(|_| {
                        !packets.is_closed() && !replies.is_closed() && !idle_timer.is_elapsed()
                    });
                    if observation.expire(active) {
                        return Ok(Some(idle_timer.deadline()));
                    }
                }
                _ = &mut idle_timer => {
                    #[cfg(target_os = "linux")]
                    if let Observation::AwaitingReply(_) = observation
                        && let Some(observer) = observer
                    {
                        observer.on_idle();
                    }
                    return Err(ProxyError::Timeout(format!("UDP flow idle for {}s", idle.as_secs())));
                }
            }
        };
        match datagram {
            Datagram::Upload(payload) => {
                if payload.len() > MAX_UDP_DATAGRAM {
                    return Err(ProxyError::Protocol(format!(
                        "UDP payload is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                        payload.len()
                    )));
                }
                let mut delivery = std::pin::pin!(None);
                let sent = if let Some(sender) = &mut sender {
                    // Keep one send and deadline across all fragments and replies.
                    // Poll it first even when replies are continuously ready or full.
                    let mut send = std::pin::pin!(timeout(UDP_SEND_TIMEOUT, sender.send(&payload)));
                    loop {
                        tokio::select! {
                            biased;
                            result = &mut send => break result,
                            reply = &mut recv, if delivery.is_none() => {
                                drop(recv);
                                let reply = reply.inspect_err(|error| {
                                    observation.report_receive_error(observer, error);
                                })?;
                                delivery.set(Some(forward_reply(reply, &mut observation)?));
                                recv = session.recv();
                            }
                            Some(result) = async { Some(delivery.as_mut().as_pin_mut()?.await) } => {
                                if result.is_err() {
                                    return Ok(None);
                                }
                                delivery.set(None);
                            }
                        }
                    }
                } else {
                    drop(recv);
                    timeout(UDP_SEND_TIMEOUT, session.send(&payload)).await
                };
                sent.unwrap_or_else(|_| Err(ProxyError::Timeout("UDP send timed out".to_string())))
                    .inspect_err(report_error)?;
                if observer.is_some() {
                    #[cfg(target_os = "linux")]
                    if !first_send_reported
                        && let Observation::AwaitingReply(_) = observation
                        && let Some(observer) = observer
                    {
                        first_send_reported = true;
                        observer.on_first_send();
                    }
                    observation.sent(&payload);
                }
                if let Some(counters) = &counters {
                    counters
                        .upload
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
                // A successful send must not cancel a reply waiting for a client slot.
                if let Some(pending) = delivery.as_mut().as_pin_mut()
                    && pending.await.is_err()
                {
                    return Ok(None);
                }
            }
            Datagram::Reply(reply) => {
                drop(recv);
                if forward_reply(reply, &mut observation)?.await.is_err() {
                    return Ok(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    struct SilentSession;

    #[async_trait]
    impl UdpSession for SilentSession {
        async fn send(&mut self, _payload: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn recv(&mut self) -> Result<Vec<u8>> {
            std::future::pending().await
        }
    }

    struct EchoSession;

    #[async_trait]
    impl UdpSession for EchoSession {
        async fn send(&mut self, _payload: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn recv(&mut self) -> Result<Vec<u8>> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn reentrant_receive_fails_without_consuming_the_datagram() -> Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(socket.local_addr()?).await?;
        socket.send(b"queued").await?;
        let receive = || recv_connected(&socket);
        let mut nested = std::pin::pin!(receive());
        let result = RECV_SCRATCH.with(|scratch| {
            let _guard = scratch.try_borrow_mut().expect("outer receive");
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            nested.as_mut().poll(&mut cx)
        });
        assert!(matches!(result, Poll::Ready(Err(ProxyError::Io(_)))));
        let reply = timeout(Duration::from_secs(2), receive())
            .await
            .expect("queued reply")?;
        assert_eq!(reply, b"queued");
        Ok(())
    }

    #[tokio::test]
    async fn pending_connected_receives_share_scratch_and_return_owned_datagrams() -> Result<()> {
        let idle = UdpSocket::bind("127.0.0.1:0").await?;
        idle.connect(idle.local_addr()?).await?;
        let mut pending = std::pin::pin!(recv_connected(&idle));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(pending.as_mut().poll(&mut cx).is_pending());

        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(socket.local_addr()?).await?;
        let original = vec![42; 65_507];
        socket.send(&original).await?;
        let large = timeout(Duration::from_secs(2), recv_connected(&socket))
            .await
            .expect("large datagram")?;
        socket.send(b"next").await?;
        let small = timeout(Duration::from_secs(2), recv_connected(&socket))
            .await
            .expect("next datagram")?;
        assert_eq!(small, b"next");
        assert_eq!(large, original);
        Ok(())
    }

    #[tokio::test]
    async fn idle_flows_time_out() {
        let (_packets_tx, packets_rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let (replies_tx, _replies_rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let started = Instant::now();
        let result = run(
            Box::new(SilentSession),
            packets_rx,
            replies_tx,
            Duration::from_millis(50),
            None,
        )
        .await;
        assert!(matches!(result, Err(ProxyError::Timeout(_))), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn closing_the_packet_channel_ends_the_flow() {
        let (packets_tx, packets_rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let (replies_tx, _replies_rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        drop(packets_tx);
        let result = run(
            Box::new(EchoSession),
            packets_rx,
            replies_tx,
            UDP_IDLE_TIMEOUT,
            None,
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
    }
}
