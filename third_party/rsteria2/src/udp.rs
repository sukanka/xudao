//! UDP relay over QUIC unreliable datagrams (Go: core/client/udp.go +
//! the `udpIOImpl` in client.go).
//!
//! A single background task reads datagrams off the QUIC connection, parses
//! them into [`UdpMessage`]s and dispatches them to the owning session by
//! Session ID. Each [`UdpSession`] reassembles fragments locally and sends with
//! automatic fragmentation when a payload exceeds the current datagram limit.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, Weak,
    },
};

use bytes::Bytes;
use rand::Rng;
use tokio::sync::mpsc;

use crate::{
    error::{Error, Result},
    protocol::{frag_udp_message, Defragger, UdpMessage, MAX_DATAGRAM_FRAME_SIZE, MAX_UDP_SIZE},
};

/// Per-session inbound queue depth. Like Go's `udpMessageChanSize`, the queue
/// is bounded and messages are dropped when full (UDP is lossy by nature), so a
/// stalled reader can't grow memory without bound.
const SESSION_CHAN_SIZE: usize = 1024;

/// Aggregate UDP observations shared by the sessions that opt into this handle.
#[derive(Debug, Default)]
pub struct UdpStats {
    fragmented_sends: AtomicU64,
    pub(crate) fragments_received: AtomicU64,
    pub(crate) reassembled: AtomicU64,
    pub(crate) reassembly_drops: AtomicU64,
    queue_drops: AtomicU64,
}

/// Independent counter readings. These observations cannot establish packet loss.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UdpSnapshot {
    /// Multi-fragment messages counted once Quinn accepts the last fragment.
    pub fragmented_sends: u64,
    /// Valid fragments processed by reassembly, including duplicates and late arrivals.
    pub fragments_received: u64,
    /// Complete messages reconstructed from multiple fragments.
    pub reassembled: u64,
    /// Incomplete messages discarded on expiry, eviction, orphaning or conflict.
    pub reassembly_drops: u64,
    /// Inbound datagrams discarded because a session queue was full.
    pub queue_drops: u64,
}

impl UdpStats {
    pub fn snapshot(&self) -> UdpSnapshot {
        UdpSnapshot {
            fragmented_sends: self.fragmented_sends.load(Ordering::Relaxed),
            fragments_received: self.fragments_received.load(Ordering::Relaxed),
            reassembled: self.reassembled.load(Ordering::Relaxed),
            reassembly_drops: self.reassembly_drops.load(Ordering::Relaxed),
            queue_drops: self.queue_drops.load(Ordering::Relaxed),
        }
    }
}

struct SessionDispatch {
    tx: mpsc::Sender<UdpMessage>,
    stats: Option<Arc<UdpStats>>,
}

impl SessionDispatch {
    fn dispatch(&self, msg: UdpMessage) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.tx.try_send(msg) {
            if let Some(stats) = &self.stats {
                stats.queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Routes inbound UDP datagrams to per-session channels.
pub(crate) struct UdpSessionManager {
    conn: quinn::Connection,
    sessions: Mutex<HashMap<u32, SessionDispatch>>,
    next_id: AtomicU32,
}

impl UdpSessionManager {
    /// Spawn the receive loop and return the manager.
    pub(crate) fn new(conn: quinn::Connection) -> Arc<UdpSessionManager> {
        let mgr = Arc::new(UdpSessionManager {
            conn: conn.clone(),
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
        });
        let weak = Arc::downgrade(&mgr);
        tokio::spawn(receive_loop(conn, weak));
        mgr
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<u32, SessionDispatch>> {
        self.sessions.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Open a new UDP session with a fresh Session ID.
    pub(crate) fn new_session(
        self: &Arc<Self>,
        stats: Option<Arc<UdpStats>>,
    ) -> Result<UdpSession> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(SESSION_CHAN_SIZE);
        {
            // Check under the same lock as receive-loop cleanup. If Quinn closes
            // after this check, cleanup will still see and drop this sender.
            let mut sessions = self.sessions();
            if let Some(reason) = self.conn.close_reason() {
                return Err(reason.into());
            }
            sessions.insert(
                id,
                SessionDispatch {
                    tx,
                    stats: stats.clone(),
                },
            );
        }
        Ok(UdpSession {
            sender: UdpSender {
                id,
                conn: self.conn.clone(),
                stats: stats.clone(),
            },
            rx,
            defrag: Defragger::new(stats),
            mgr: Arc::downgrade(self),
        })
    }

    fn dispatch(&self, msg: UdpMessage) {
        let sessions = self.sessions();
        if let Some(session) = sessions.get(&msg.session_id) {
            session.dispatch(msg);
        }
    }

    fn remove(&self, id: u32) {
        self.sessions().remove(&id);
    }
}

async fn receive_loop(conn: quinn::Connection, mgr: Weak<UdpSessionManager>) {
    while let Ok(data) = conn.read_datagram().await {
        if let Some(msg) = UdpMessage::parse(&data) {
            match mgr.upgrade() {
                Some(m) => m.dispatch(msg),
                None => return, // manager dropped
            }
        }
    }
    // A cached client can outlive Quinn. Drop the senders so receivers drain
    // their queues before observing the connection's close reason.
    if let Some(mgr) = mgr.upgrade() {
        mgr.sessions().clear();
    }
}

fn send_error(error: quinn::SendDatagramError) -> Error {
    match error {
        quinn::SendDatagramError::ConnectionLost(reason) => Error::Connection(reason),
        other => Error::Protocol(format!("send datagram: {other}")),
    }
}

/// A UDP relay session. Send and receive datagrams to/from arbitrary
/// destination addresses through the proxy.
pub struct UdpSession {
    sender: UdpSender,
    rx: mpsc::Receiver<UdpMessage>,
    defrag: Defragger,
    mgr: Weak<UdpSessionManager>,
}

/// Send handle for an existing session. The session owns reply registration.
#[derive(Clone)]
pub struct UdpSender {
    id: u32,
    conn: quinn::Connection,
    stats: Option<Arc<UdpStats>>,
}

impl UdpSender {
    /// Send `data` to `addr` (`host:port`) through the proxy, fragmenting if the
    /// payload exceeds the current QUIC datagram limit. Wait for queue space
    /// without evicting earlier datagrams on the shared connection. The caller
    /// bounds the whole send. Cancellation leaves any queued fragments in place.
    pub async fn send(&self, data: &[u8], addr: &str) -> Result<()> {
        let msg = UdpMessage {
            session_id: self.id,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: addr.to_string(),
            data: data.to_vec(),
        };

        // Fast path: try to send unfragmented.
        let mut buf = vec![0u8; msg.size().max(MAX_UDP_SIZE)];
        if let Some(n) = msg.serialize(&mut buf) {
            let frame = Bytes::copy_from_slice(&buf[..n]);
            drop(buf);
            match self.conn.send_datagram_wait(frame).await {
                Ok(()) => return Ok(()),
                Err(quinn::SendDatagramError::TooLarge) => { /* fall through to fragment */ }
                Err(e) => return Err(send_error(e)),
            }
        }

        // Fragment to the current datagram limit and send each piece.
        let max = self
            .conn
            .max_datagram_size()
            .unwrap_or(MAX_DATAGRAM_FRAME_SIZE as usize);
        let fragments = {
            let mut frag = msg;
            frag.packet_id = rand::rng().random_range(1..=u16::MAX);
            frag_udp_message(&frag, max)
        };
        if fragments.is_empty() {
            return Err(Error::Protocol("UDP message cannot be fragmented".into()));
        }
        let fragmented = fragments.len() > 1;
        for f in fragments {
            let mut fbuf = vec![0u8; f.size()];
            f.serialize(&mut fbuf)
                .ok_or_else(|| Error::Protocol("UDP fragment cannot be encoded".into()))?;
            self.conn
                .send_datagram_wait(Bytes::from(fbuf))
                .await
                .map_err(send_error)?;
        }
        if fragmented {
            if let Some(stats) = &self.stats {
                stats.fragmented_sends.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

impl UdpSession {
    /// The Session ID assigned by the client.
    pub fn id(&self) -> u32 {
        self.sender.id
    }

    /// Send while the original session continues receiving replies.
    pub fn sender(&self) -> UdpSender {
        self.sender.clone()
    }

    /// Send one payload, waiting for space for all its fragments.
    pub async fn send(&self, data: &[u8], addr: &str) -> Result<()> {
        self.sender.send(data, addr).await
    }

    /// Receive the next datagram, returning `(payload, source_addr)`.
    /// Returns an error once the session or connection is closed.
    pub async fn recv(&mut self) -> Result<(Vec<u8>, String)> {
        loop {
            let msg = self.rx.recv().await.ok_or_else(|| {
                self.sender
                    .conn
                    .close_reason()
                    .map(Error::Connection)
                    .unwrap_or_else(|| Error::Protocol("udp session closed".into()))
            })?;
            if let Some(full) = self.defrag.feed(msg) {
                return Ok((full.data, full.addr));
            }
            // Incomplete fragmented packet — wait for more.
        }
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        if let Some(mgr) = self.mgr.upgrade() {
            mgr.remove(self.id());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_counts_only_full_queue_drops() {
        let stats = Arc::new(UdpStats::default());
        let (tx, mut rx) = mpsc::channel(1);
        let session = SessionDispatch {
            tx,
            stats: Some(stats.clone()),
        };
        let message = |byte| UdpMessage {
            session_id: 1,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:53".into(),
            data: vec![byte],
        };
        session.dispatch(message(1));
        assert_eq!(stats.snapshot(), UdpSnapshot::default());
        session.dispatch(message(2));
        assert_eq!(stats.snapshot().queue_drops, 1);
        assert_eq!(rx.try_recv().unwrap().data, [1]);
        session.dispatch(message(3));
        assert_eq!(rx.try_recv().unwrap().data, [3]);
        drop(rx);
        session.dispatch(message(4));
        assert_eq!(
            stats.snapshot(),
            UdpSnapshot {
                queue_drops: 1,
                ..UdpSnapshot::default()
            }
        );
    }
}
