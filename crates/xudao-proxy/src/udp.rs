//! UDP datagram flow plumbing shared by datapaths and outbounds.
//!
//! A datapath creates a [`UdpFlow`] plus two bounded channels: client payloads
//! flow into [`run`] and replies flow back to the client. Outbounds provide a
//! [`UdpSession`] that knows how to put those payloads on the wire. Transparent
//! capture (TUN/TPROXY/eBPF) is a separate package; this module only defines
//! the userspace contract.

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
use tokio::time::{sleep, timeout};

pub use queues::{Queued, UdpBudgetSnapshot, UdpQueueSnapshot, UdpQueues};

use crate::error::{ProxyError, Result};
use crate::inbound::ConnectionMeta;
use crate::target::Target;

/// Capacity of each direction's payload channel.
pub const UDP_CHANNEL_CAPACITY: usize = 256;

/// Drop a UDP flow that has seen no payload or reply for this long.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Upper bound for a single UDP payload. Larger datagrams are rejected rather
/// than fragmented in the userspace relay.
pub const MAX_UDP_DATAGRAM: usize = 65_535;

const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);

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
}

/// Client datagrams available to the sniffer and the relay.
pub enum InboundPackets {
    Plain(mpsc::Receiver<Vec<u8>>),
    Charged(mpsc::Receiver<Queued<Box<[u8]>>>),
}

impl InboundPackets {
    /// Release ingress bytes at first dequeue and reuse the packet allocation.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Plain(rx) => rx.recv().await,
            Self::Charged(rx) => Some(rx.recv().await?.into_inner().into_vec()),
        }
    }
}

/// Return path from the session to the per-flow reply queue.
pub enum OutboundReplies {
    Plain(mpsc::Sender<Vec<u8>>),
    Charged(mpsc::Sender<Queued<Vec<u8>>>, Arc<UdpQueues>),
}

impl OutboundReplies {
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
/// left the ingress queue and is replayed once before receiving more packets.
pub async fn run_queued(
    mut session: Box<dyn UdpSession>,
    mut packets: InboundPackets,
    replies: OutboundReplies,
    idle: Duration,
    counters: Option<UdpCounters<'_>>,
    mut first_packet: Option<Vec<u8>>,
) -> Result<()> {
    loop {
        let idle_timer = sleep(idle);
        tokio::pin!(idle_timer);

        tokio::select! {
            packet = async {
                match first_packet.take() {
                    Some(payload) => Some(payload),
                    None => packets.recv().await,
                }
            } => {
                let Some(payload) = packet else {
                    return Ok(());
                };
                if payload.len() > MAX_UDP_DATAGRAM {
                    return Err(ProxyError::Protocol(format!(
                        "UDP payload is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                        payload.len()
                    )));
                }
                let send = timeout(UDP_SEND_TIMEOUT, session.send(&payload))
                    .await
                    .map_err(|_| ProxyError::Timeout("UDP send timed out".to_string()))?;
                send?;
                if let Some(counters) = &counters {
                    counters
                        .upload
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
            reply = session.recv() => {
                let reply = reply?;
                if reply.len() > MAX_UDP_DATAGRAM {
                    return Err(ProxyError::Protocol(format!(
                        "UDP reply is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                        reply.len()
                    )));
                }
                if let Some(counters) = &counters {
                    counters
                        .download
                        .fetch_add(reply.len() as u64, Ordering::Relaxed);
                }
                if replies.send(reply).await.is_err() {
                    return Ok(());
                }
            }
            _ = &mut idle_timer => {
                return Err(ProxyError::Timeout(format!(
                    "UDP flow idle for {}s",
                    idle.as_secs()
                )));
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
