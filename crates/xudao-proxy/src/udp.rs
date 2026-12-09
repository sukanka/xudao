//! UDP datagram flow plumbing shared by datapaths and outbounds.
//!
//! A datapath creates a [`UdpFlow`] plus two bounded channels: client payloads
//! flow into [`run`] and replies flow back to the client. Outbounds provide a
//! [`UdpSession`] that knows how to put those payloads on the wire. Transparent
//! capture (TUN/TPROXY/eBPF) is a separate package; this module only defines
//! the userspace contract.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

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
    mut session: Box<dyn UdpSession>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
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
