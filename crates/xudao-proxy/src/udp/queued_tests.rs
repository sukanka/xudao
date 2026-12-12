use std::pin::Pin;
use std::task::{Context, Waker};

use super::*;

// A single slot in each direction lets tests stall a real relay at either send.
struct Peer {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

fn session_pair() -> (Box<dyn UdpSession>, Peer) {
    let (up, uploads) = mpsc::channel(1);
    let (down, downloads) = mpsc::channel(1);
    (
        Box::new(Peer {
            tx: up,
            rx: downloads,
        }),
        Peer {
            tx: down,
            rx: uploads,
        },
    )
}

#[async_trait]
impl UdpSession for Peer {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.tx.send(payload.to_vec()).await.expect("peer open");
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        Ok(self.rx.recv().await.expect("peer open"))
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test]
async fn sniffed_packet_is_replayed_once_before_the_next_upload() {
    let queues = UdpQueues::new(64, 0);
    let (tx, rx) = mpsc::channel(1);
    let mut packets = InboundPackets::Charged(rx);
    tx.try_send(queues.try_ingress(b"first").expect("first"))
        .expect("queued");
    let first = packets.recv().await.expect("sniffed");
    assert_eq!(first.capacity(), first.len());
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    tx.try_send(queues.try_ingress(b"second").expect("reused bytes"))
        .expect("queued");
    drop(tx);

    let (session, mut peer) = session_pair();
    let (replies, _rx) = mpsc::channel(1);
    let upload = AtomicU64::new(0);
    let download = AtomicU64::new(0);
    let mut relay = std::pin::pin!(run_queued(
        session,
        packets,
        OutboundReplies::Plain(replies),
        UDP_IDLE_TIMEOUT,
        Some(UdpCounters {
            upload: &upload,
            download: &download,
        }),
        Some(first),
    ));
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    assert_eq!(upload.load(Ordering::Relaxed), 5);
    assert_eq!(peer.rx.try_recv().expect("first upload"), b"first");
    assert!(matches!(poll_once(relay.as_mut()), Poll::Ready(Ok(()))));
    assert_eq!(peer.rx.try_recv().expect("second upload"), b"second");
    assert_eq!(upload.load(Ordering::Relaxed), 11);
    assert_eq!(queues.snapshot().ingress.byte_drops, 0);
}

#[tokio::test]
async fn dropping_unpolled_and_stalled_relays_drains_queued_ingress() {
    for poll in [false, true] {
        let queues = UdpQueues::new(192, 0);
        let (tx, rx) = mpsc::channel(3);
        for byte in 0..3 {
            tx.try_send(queues.try_ingress(&[byte]).expect("reserved"))
                .expect("queued");
        }
        let (session, _peer) = session_pair();
        let (replies, _rx) = mpsc::channel(1);
        let mut relay = Box::pin(run_queued(
            session,
            InboundPackets::Charged(rx),
            OutboundReplies::Plain(replies),
            UDP_IDLE_TIMEOUT,
            None,
            None,
        ));
        assert_eq!(queues.snapshot().ingress.charged_bytes, 192);
        if poll {
            // The first upload fills the slot, the second is in flight, the third stays queued.
            assert!(poll_once(relay.as_mut()).is_pending());
            assert_eq!(queues.snapshot().ingress.charged_bytes, 64);
        }
        drop(relay);
        assert!(tx.is_closed());
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    }
}

#[tokio::test]
async fn pending_reply_owns_its_capacity_until_cancellation_or_channel_closure() {
    for close in [false, true] {
        let queues = Arc::new(UdpQueues::new(64, 160));
        let (session, peer) = session_pair();
        let (packets, rx) = mpsc::channel(1);
        let (tx, mut replies) = mpsc::channel(1);
        let mut relay = Box::pin(run_queued(
            session,
            InboundPackets::Charged(rx),
            OutboundReplies::Charged(tx, Arc::clone(&queues)),
            UDP_IDLE_TIMEOUT,
            None,
            None,
        ));
        peer.tx.try_send(vec![1]).expect("first reply");
        assert!(poll_once(relay.as_mut()).is_pending());
        peer.tx
            .try_send(Vec::with_capacity(96))
            .expect("second reply");
        assert!(poll_once(relay.as_mut()).is_pending());
        assert_eq!(queues.snapshot().replies.charged_bytes, 160);
        packets
            .try_send(queues.try_ingress(b"waiting").expect("ingress"))
            .expect("queued");
        if close {
            replies.close();
            assert!(matches!(poll_once(relay.as_mut()), Poll::Ready(Ok(()))));
        }
        drop(relay);
        let snapshot = queues.snapshot();
        assert_eq!(snapshot.ingress.charged_bytes, 0);
        assert_eq!(snapshot.replies.charged_bytes, 64);
        assert_eq!(snapshot.replies.peak_bytes, 160);
        assert_eq!(snapshot.replies.byte_drops, 0);
        drop(replies);
        assert_eq!(queues.snapshot().replies.charged_bytes, 0);
    }
}

#[tokio::test]
async fn reply_pressure_drops_one_datagram_then_recovers_after_writer_dequeue() {
    let queues = Arc::new(UdpQueues::new(0, 64));
    let (session, peer) = session_pair();
    let (_packets, rx) = mpsc::channel(1);
    let (tx, mut replies) = mpsc::channel(1);
    let (writer, mut pending) = mpsc::channel(1);
    let mut relay = std::pin::pin!(run_queued(
        session,
        InboundPackets::Plain(rx),
        OutboundReplies::Charged(tx, Arc::clone(&queues)),
        UDP_IDLE_TIMEOUT,
        None,
        None,
    ));
    peer.tx.try_send(vec![1]).expect("first");
    assert!(poll_once(relay.as_mut()).is_pending());
    writer
        .try_send(replies.try_recv().expect("reply"))
        .expect("handoff");
    assert_eq!(queues.snapshot().replies.charged_bytes, 64);
    peer.tx.try_send(vec![2]).expect("excess");
    assert!(poll_once(relay.as_mut()).is_pending());
    assert!(replies.is_empty());
    assert_eq!(queues.snapshot().replies.byte_drops, 1);
    assert_eq!(pending.try_recv().expect("writer").into_inner(), [1]);
    assert_eq!(queues.snapshot().replies.charged_bytes, 0);

    peer.tx.try_send(vec![3]).expect("recovered");
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(replies.try_recv().expect("reply").into_inner(), [3]);
    drop(replies);
    peer.tx.try_send(vec![4; 65]).expect("after close");
    assert!(matches!(poll_once(relay.as_mut()), Poll::Ready(Ok(()))));
    let snapshot = queues.snapshot();
    assert_eq!(snapshot.replies.charged_bytes, 0);
    assert_eq!(snapshot.replies.peak_bytes, 64);
    assert_eq!(snapshot.replies.byte_drops, 1);
    assert_eq!(snapshot.writer_slot_drops, 0);
}

#[test]
fn failed_nonblocking_sends_return_the_reservation_with_the_packet() {
    let queues = UdpQueues::new(128, 0);
    let (tx, rx) = mpsc::channel(1);
    let packet = || queues.try_ingress(b"payload").expect("reserved");
    tx.try_send(packet()).expect("queued");
    let full = tx.try_send(packet()).expect_err("full");
    assert_eq!(queues.snapshot().ingress.charged_bytes, 128);
    drop(full);
    assert_eq!(queues.snapshot().ingress.charged_bytes, 64);
    drop(rx);
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    let closed = tx.try_send(packet()).expect_err("closed");
    assert_eq!(queues.snapshot().ingress.charged_bytes, 64);
    drop(closed);
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    assert_eq!(queues.snapshot().ingress.byte_drops, 0);
}
