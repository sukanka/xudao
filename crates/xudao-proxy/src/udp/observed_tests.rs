use std::pin::Pin;
use std::task::{Context, Waker};

use tokio::time::advance;

use super::*;

const V1: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
const V2: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9369-client-initial.bin");
const DATA: &[u8] = b"\x40opaque QUIC payload";

#[derive(Default)]
struct Observer {
    retire: bool,
    unanswered: AtomicU64,
    stalls: AtomicU64,
    replies: AtomicU64,
    errors: AtomicU64,
    pending: AtomicU64,
    timeouts: AtomicU64,
    #[cfg(target_os = "linux")]
    idle: AtomicU64,
}

impl Observer {
    fn retiring() -> Self {
        Self {
            retire: true,
            ..Self::default()
        }
    }

    fn counts(&self) -> (u64, u64) {
        (
            self.unanswered.load(Ordering::Relaxed),
            self.replies.load(Ordering::Relaxed),
        )
    }
}

impl UdpObserver for Observer {
    fn on_reply(&self) {
        self.replies.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(target_os = "linux")]
    fn on_idle(&self) {
        self.idle.fetch_add(1, Ordering::Relaxed);
    }

    fn on_unanswered_initials(&self) -> bool {
        self.unanswered.fetch_add(1, Ordering::Relaxed);
        self.retire
    }

    fn on_quic_stall(&self) {
        self.stalls.fetch_add(1, Ordering::Relaxed);
    }

    fn on_relay_error(&self, error: &ProxyError) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if matches!(error, ProxyError::Timeout(_)) {
            self.timeouts.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn on_pending_receive_error(&self, error: &ProxyError) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        self.on_relay_error(error);
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct FirstSendObserver {
    first_sends: AtomicU64,
    replies: AtomicU64,
}

#[cfg(target_os = "linux")]
impl UdpObserver for FirstSendObserver {
    fn on_first_send(&self) {
        self.first_sends.fetch_add(1, Ordering::Relaxed);
    }

    fn on_reply(&self) {
        self.replies.fetch_add(1, Ordering::Relaxed);
    }

    fn on_unanswered_initials(&self) -> bool {
        false
    }
}

#[derive(Default)]
struct PlainObserver {
    errors: AtomicU64,
}

impl UdpObserver for PlainObserver {
    fn on_reply(&self) {}

    fn on_unanswered_initials(&self) -> bool {
        false
    }

    fn on_relay_error(&self, _error: &ProxyError) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
}

struct Peer {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

fn pair() -> (Peer, Peer) {
    let (up, uploads) = mpsc::channel(1);
    let (down, downloads) = mpsc::channel(1);
    (
        Peer {
            tx: up,
            rx: downloads,
        },
        Peer {
            tx: down,
            rx: uploads,
        },
    )
}

#[async_trait]
impl UdpSession for Peer {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.tx
            .send(payload.to_vec())
            .await
            .map_err(|_| ProxyError::Rejected)
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.rx.recv().await.ok_or(ProxyError::Rejected)
    }
}

struct Duplex(Peer);
struct Sender(mpsc::Sender<Vec<u8>>);

#[async_trait]
impl UdpSender for Sender {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.0
            .send(payload.to_vec())
            .await
            .map_err(|_| ProxyError::Rejected)
    }
}

#[async_trait]
impl UdpSession for Duplex {
    fn independent_sender(&self) -> Option<Box<dyn UdpSender>> {
        Some(Box::new(Sender(self.0.tx.clone())))
    }

    async fn send(&mut self, _: &[u8]) -> Result<()> {
        panic!("the relay must use the independent sender")
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.0.recv().await
    }
}

// Drive only the relay at each explicit time. No background task or automatic
// clock advance can race assertions about an in-flight send or ready reply.
fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

struct Flow<'a> {
    client: Peer,
    remote: Peer,
    relay: Pin<Box<dyn Future<Output = Result<RelayExit>> + Send + 'a>>,
}

impl<'a> Flow<'a> {
    fn new(observer: Option<&'a dyn UdpObserver>, idle: Duration) -> Self {
        let (inbound, client) = pair();
        let (session, remote) = pair();
        let relay = Box::pin(run_queued_observed(
            Box::new(session),
            InboundPackets::Plain(inbound.rx),
            OutboundReplies::Plain(inbound.tx),
            idle,
            None,
            None,
            observer,
        ));
        Self {
            client,
            remote,
            relay,
        }
    }

    fn pending(&mut self) {
        assert!(poll_once(self.relay.as_mut()).is_pending());
    }

    fn send(&mut self, payload: &[u8]) {
        self.client.tx.try_send(payload.to_vec()).expect("enqueue");
        self.pending();
        assert_eq!(self.remote.rx.try_recv().expect("sent"), payload);
    }

    fn reply(&mut self, payload: &[u8]) {
        self.remote.tx.try_send(payload.to_vec()).expect("reply");
        self.pending();
        assert_eq!(self.client.rx.try_recv().expect("delivered"), payload);
    }

    fn establish(&mut self) {
        self.send(V1);
        self.reply(b"handshake");
    }

    async fn uploads(&mut self, gaps_ms: &[u64]) {
        self.send(DATA);
        for &gap in gaps_ms {
            advance(Duration::from_millis(gap)).await;
            self.send(DATA);
        }
    }

    async fn retry(&mut self) {
        self.send(V1);
        advance(Duration::from_millis(200)).await;
        self.send(V1);
    }
}

fn assert_retired(result: Result<RelayExit>) {
    assert!(matches!(result.unwrap(), RelayExit::Stalled { .. }));
}

#[tokio::test(start_paused = true)]
async fn matching_retry_arms_one_deadline_from_the_first_successful_send() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    // Fill the only outbound slot so the first Initial stalls in send.
    flow.client.tx.try_send(vec![1]).expect("fill slot");
    flow.pending();
    flow.client.tx.try_send(V1.to_vec()).expect("enqueue");
    flow.pending();
    advance(Duration::from_secs(3)).await;
    assert_eq!(flow.remote.rx.try_recv().expect("before QUIC"), [1]);
    let first_sent = Instant::now();
    flow.pending();
    assert_eq!(flow.remote.rx.try_recv().expect("initial"), V1);
    advance(Duration::from_millis(200)).await;
    flow.send(V1);
    advance(Duration::from_millis(1799)).await;
    flow.send(V1);
    assert_eq!(observer.counts(), (0, 0));
    assert_retired(flow.relay.await);
    assert_eq!(first_sent.elapsed(), Duration::from_secs(2));
    assert_eq!(observer.counts(), (1, 0));
    assert!(flow.remote.rx.is_empty());
}

#[tokio::test(start_paused = true)]
async fn sniffed_charged_initial_and_late_retry_are_sent_once_before_retirement() {
    let queues = Arc::new(UdpQueues::new(V2.len(), 64));
    let (tx, rx) = mpsc::channel(1);
    let mut packets = InboundPackets::Charged(rx);
    let enqueue = || {
        tx.try_send(queues.try_ingress(V2).expect("charge"))
            .expect("queue")
    };
    enqueue();
    let first = packets.recv().await.expect("sniffed");
    let (replies, mut rx) = mpsc::channel(1);
    let (session, mut remote) = pair();
    let observer = Observer::retiring();
    let upload = AtomicU64::new(0);
    let download = AtomicU64::new(0);
    let mut relay = std::pin::pin!(run_queued_observed(
        Box::new(session),
        packets,
        OutboundReplies::Charged(replies, Arc::clone(&queues)),
        UDP_IDLE_TIMEOUT,
        Some(UdpCounters {
            upload: &upload,
            download: &download,
        }),
        Some(first),
        Some(&observer),
    ));
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(remote.rx.try_recv().expect("first"), V2);
    advance(Duration::from_secs(3)).await;
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(observer.counts(), (0, 0));
    let retry = Instant::now();
    enqueue();
    let RelayExit::Stalled {
        mut packets,
        replies,
        idle_deadline,
    } = relay.await.unwrap()
    else {
        panic!("expected stalled session");
    };
    assert_eq!(idle_deadline, retry + UDP_IDLE_TIMEOUT);
    assert_eq!(retry.elapsed(), Duration::ZERO);
    assert_eq!(remote.rx.try_recv().expect("retry"), V2);
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    assert_eq!(upload.load(Ordering::Relaxed), 2 * V2.len() as u64);
    assert_eq!(download.load(Ordering::Relaxed), 0);
    assert_eq!(observer.counts(), (1, 0));
    assert!(remote.rx.is_closed());
    assert!(remote.rx.is_empty());
    tx.try_send(queues.try_ingress(b"fresh").unwrap()).unwrap();
    assert_eq!(packets.recv().await.unwrap(), b"fresh");
    assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
    replies.send(b"reply".to_vec()).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().into_inner(), b"reply");
    assert_eq!(queues.snapshot().replies.charged_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn discarded_initials_leave_idle_and_retirement_deadlines_unchanged() {
    struct Discard(QuicInitialConnection);
    impl QuicInitialFilter for Discard {
        fn discard_initial(&self, id: QuicInitialConnection) -> bool {
            id == self.0
        }
    }
    let discard = Discard(quic_initial_connection(V2).unwrap());
    for retire in [false, true] {
        let observer = Observer::retiring();
        let queues = Arc::new(UdpQueues::new(V2.len(), 64));
        let (tx, rx) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let (session, mut remote) = pair();
        let upload = AtomicU64::new(0);
        let download = AtomicU64::new(0);
        let mut packets = InboundPackets::Charged(rx);
        let replies = OutboundReplies::Plain(replies);
        let mut relay = std::pin::pin!(run_queued_session(
            Box::new(session),
            (&mut packets, &replies),
            UDP_IDLE_TIMEOUT,
            Some(UdpCounters {
                upload: &upload,
                download: &download,
            }),
            Some(V2.to_vec()),
            Some(&observer),
            Some(&discard),
        ));
        let start = Instant::now();
        assert!(poll_once(relay.as_mut()).is_pending());
        assert!(remote.rx.is_empty());
        if retire {
            for gap in [0, 200] {
                advance(Duration::from_millis(gap)).await;
                tx.try_send(queues.try_ingress(V1).unwrap()).unwrap();
                assert!(poll_once(relay.as_mut()).is_pending());
                assert_eq!(remote.rx.try_recv().unwrap(), V1);
            }
        }
        let idle_deadline = Instant::now() + UDP_IDLE_TIMEOUT;
        advance(Duration::from_secs(if retire { 1 } else { 59 })).await;
        tx.try_send(queues.try_ingress(V2).unwrap()).unwrap();
        assert!(poll_once(relay.as_mut()).is_pending());
        assert!(remote.rx.is_empty());
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
        if retire {
            assert_eq!(
                relay.await.unwrap(),
                Some(idle_deadline),
                "a discarded ID must not reset the Initial retry window"
            );
            assert_eq!(start.elapsed(), INITIAL_REPLY_TIMEOUT);
            assert_eq!(observer.counts(), (1, 0));
            assert_eq!(upload.load(Ordering::Relaxed), 2 * V1.len() as u64);
        } else {
            assert!(matches!(relay.await, Err(ProxyError::Timeout(_))));
            assert_eq!(Instant::now(), idle_deadline);
            assert_eq!(observer.counts(), (0, 0));
            assert_eq!(upload.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn expired_initial_deadline_leaves_the_queued_retry_for_the_replacement() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    // Put the exact deadline between Tokio's millisecond timer ticks.
    advance(Duration::from_micros(500)).await;
    flow.retry().await;
    let idle = Instant::now() + UDP_IDLE_TIMEOUT;

    // The relay is already parked. Make expiry and ingress ready on the same poll.
    advance(Duration::from_millis(1800)).await;
    flow.client.tx.try_send(V1.to_vec()).unwrap();
    let RelayExit::Stalled {
        mut packets,
        idle_deadline,
        ..
    } = flow.relay.await.unwrap()
    else {
        panic!("expected retirement");
    };
    assert_eq!(observer.counts(), (1, 0));
    assert!(flow.remote.rx.is_empty());
    assert_eq!(idle_deadline, idle);
    drop(flow.client.tx);
    assert_eq!(packets.recv().await.as_deref(), Some(V1));
    assert!(packets.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn ready_reply_at_initial_deadline_precedes_a_blocked_retry() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.retry().await;
    // Fill the outbound slot so sending the retry first would hide the reply.
    flow.client.tx.try_send(DATA.to_vec()).unwrap();
    flow.pending();
    advance(Duration::from_millis(1800)).await;
    flow.client.tx.try_send(V1.to_vec()).unwrap();
    flow.reply(b"ready");
    assert_eq!(observer.counts(), (0, 1));
    assert_eq!(flow.remote.rx.try_recv().unwrap(), DATA);
    flow.pending();
    assert_eq!(flow.remote.rx.try_recv().unwrap(), V1);
    assert!(flow.remote.rx.is_empty());
}

#[tokio::test(start_paused = true)]
async fn declining_retirement_sends_the_queued_retry_once_on_the_same_session() {
    let observer = Observer::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.retry().await;
    advance(Duration::from_millis(1801)).await;
    flow.send(V1);
    assert_eq!(observer.counts(), (1, 0));
    flow.reply(b"late");
    assert!(flow.remote.rx.is_empty());
    assert_eq!(observer.counts(), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn ready_reply_wins_at_deadline_and_permanently_disables_retirement() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.retry().await;
    advance(Duration::from_millis(1800)).await;
    for reply in [b"first", b"again"] {
        flow.reply(reply);
    }
    flow.retry().await;
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
    assert_eq!(observer.counts(), (0, 1));
    #[cfg(target_os = "linux")]
    assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn declining_retirement_allows_late_success_without_reporting_again() {
    let observer = Observer::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.retry().await;
    advance(Duration::from_millis(1800)).await;
    flow.pending();
    assert_eq!(observer.counts(), (1, 0));
    flow.retry().await;
    advance(Duration::from_secs(3)).await;
    for byte in [1, 2] {
        flow.remote.tx.try_send(vec![byte]).expect("reply");
        flow.pending();
        assert_eq!(flow.client.rx.try_recv().expect("late reply"), [byte]);
    }
    assert_eq!(observer.counts(), (1, 1));
    flow.uploads(&[200, 800]).await;
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn quic_stall_reports_once_without_retirement_replay_or_losing_late_replies() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.establish();
    flow.uploads(&[200, 800]).await;
    advance(Duration::from_millis(2999)).await;
    flow.send(DATA);
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    advance(Duration::from_millis(1)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
    assert!(flow.remote.rx.is_empty());

    flow.reply(b"late reply");
    flow.send(V2);
    flow.reply(b"new connection");
    flow.uploads(&[800, 200]).await;
    advance(Duration::from_secs(4)).await;
    flow.pending();
    flow.reply(b"still connected");
    assert_eq!(observer.counts(), (0, 1));
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
    drop(flow.remote.tx);
    assert!(matches!(flow.relay.await, Err(ProxyError::Rejected)));
    assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn post_reply_initial_cannot_complete_the_previous_connections_sample() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.establish();
    flow.uploads(&[200]).await;
    advance(Duration::from_millis(3799)).await;
    flow.send(V2);
    advance(Duration::from_millis(1)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);

    advance(Duration::from_millis(9)).await;
    flow.reply(b"new handshake");
    flow.uploads(&[200, 800]).await;
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
    assert_eq!(observer.counts(), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn post_reply_initial_cancels_an_armed_deadline_until_a_reply() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.establish();
    flow.uploads(&[200, 800]).await;
    advance(Duration::from_millis(2999)).await;
    // Even a retry with the same version and IDs starts a fresh window.
    flow.send(V1);
    advance(Duration::from_millis(1)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);

    advance(Duration::from_millis(199)).await;
    flow.send(V1);
    flow.uploads(&[200, 800]).await;
    advance(Duration::from_secs(4)).await;
    flow.pending();
    assert!(flow.remote.rx.is_empty());
    flow.reply(b"late handshake");
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    assert_eq!(observer.counts(), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn any_reply_resets_partial_samples_and_wins_at_the_stall_deadline() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V2);
    flow.reply(b"first");
    flow.uploads(&[200]).await;
    advance(Duration::from_millis(800)).await;
    flow.reply(b"progress");
    flow.send(DATA);
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);

    flow.reply(b"progress");
    flow.uploads(&[800, 200]).await;
    advance(Duration::from_secs(3)).await;
    flow.reply(b"");
    advance(Duration::from_secs(5)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    flow.uploads(&[200, 200, 600]).await;
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
    assert_eq!(observer.counts(), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn stalls_require_a_recognized_initial_before_the_first_reply() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V1);
    flow.uploads(&[200, 800]).await;
    assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
    assert_eq!(observer.counts(), (0, 0));
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);

    for first in [None, Some(b"ordinary UDP".as_slice()), Some(&V1[..1199])] {
        let observer = Observer::retiring();
        let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
        if let Some(payload) = first {
            flow.send(payload);
        }
        flow.reply(b"first");
        flow.establish();
        flow.uploads(&[200, 800]).await;
        assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
        assert_eq!(observer.counts(), (0, 1));
        assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn bursts_short_spans_and_idle_expiry_are_not_stalls() {
    for gaps in [[0, 0], [199, 801], [801, 199], [200, 799]] {
        let observer = Observer::retiring();
        let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
        flow.establish();
        flow.uploads(&gaps).await;
        assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
        assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
        assert_eq!(observer.errors.load(Ordering::Relaxed), 0);
    }
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), Duration::from_secs(3));
    flow.establish();
    flow.uploads(&[200, 800]).await;
    assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    #[cfg(target_os = "linux")]
    assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn only_recent_sends_survive_an_incomplete_window() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.establish();
    flow.uploads(&[3900, 200, 800]).await;
    let last_send = Instant::now();
    advance(Duration::from_millis(2999)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    advance(Duration::from_millis(1)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
    assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
    assert_eq!(last_send.elapsed(), UDP_IDLE_TIMEOUT);
    assert_eq!(observer.errors.load(Ordering::Relaxed), 0);
    #[cfg(target_os = "linux")]
    assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_blocked_send_cannot_complete_a_stale_window() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.establish();
    flow.send(DATA);
    advance(Duration::from_millis(200)).await;
    flow.client.tx.try_send(DATA.to_vec()).expect("fill slot");
    flow.pending();
    advance(Duration::from_millis(800)).await;
    flow.client.tx.try_send(DATA.to_vec()).expect("blocked");
    flow.pending();
    advance(Duration::from_secs(6)).await;
    assert_eq!(flow.remote.rx.try_recv().expect("second"), DATA);
    flow.pending();
    assert_eq!(flow.remote.rx.try_recv().expect("third"), DATA);
    advance(Duration::from_millis(200)).await;
    flow.uploads(&[800]).await;
    advance(Duration::from_millis(2999)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    advance(Duration::from_millis(1)).await;
    flow.pending();
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn ordinary_first_reply_is_observed_before_a_blocked_enqueue() {
    let observer = Observer::retiring();
    let (inbound, mut client) = pair();
    inbound.tx.try_send(vec![0]).expect("fill reply slot");
    let (session, remote) = pair();
    let mut relay = std::pin::pin!(run_queued_observed(
        Box::new(session),
        InboundPackets::Plain(inbound.rx),
        OutboundReplies::Plain(inbound.tx),
        UDP_IDLE_TIMEOUT,
        None,
        None,
        Some(&observer),
    ));
    remote.tx.try_send(vec![1]).expect("first reply");
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(observer.counts(), (0, 1));
    assert_eq!(client.rx.try_recv().expect("old reply"), [0]);
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(client.rx.try_recv().expect("first reply"), [1]);
}

#[tokio::test(start_paused = true)]
async fn reply_pressure_cannot_hide_success_or_later_progress() {
    let queues = Arc::new(UdpQueues::new(0, 0));
    let (tx, rx) = mpsc::channel(1);
    let (replies, mut client) = mpsc::channel(1);
    let (session, mut remote) = pair();
    let observer = Observer::retiring();
    let mut relay = std::pin::pin!(run_queued_observed(
        Box::new(session),
        InboundPackets::Plain(rx),
        OutboundReplies::Charged(replies, Arc::clone(&queues)),
        UDP_IDLE_TIMEOUT,
        None,
        Some(V1.to_vec()),
        Some(&observer),
    ));
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(remote.rx.try_recv().expect("initial"), V1);
    remote.tx.try_send(vec![1]).expect("reply");
    assert!(poll_once(relay.as_mut()).is_pending());
    assert!(client.try_recv().is_err());
    assert_eq!(queues.snapshot().replies.byte_drops, 1);
    for gap in [0, 200, 800] {
        advance(Duration::from_millis(gap)).await;
        tx.try_send(DATA.to_vec()).expect("enqueue");
        assert!(poll_once(relay.as_mut()).is_pending());
        assert_eq!(remote.rx.try_recv().expect("sent"), DATA);
    }
    remote.tx.try_send(vec![2]).expect("progress");
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(queues.snapshot().replies.byte_drops, 2);
    advance(Duration::from_secs(4)).await;
    assert!(poll_once(relay.as_mut()).is_pending());
    assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
    assert_eq!(observer.counts(), (0, 1));
    assert_eq!(observer.errors.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn burst_unrelated_or_malformed_datagrams_do_not_count_as_retries() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V1);
    advance(Duration::from_millis(199)).await;
    flow.send(V1);
    let mut other = V1.to_vec();
    other[6] ^= 1;
    let mut malformed = V1.to_vec();
    malformed[16] = 0x7f;
    for packet in [
        V2,
        &other,
        &V1[..1199],
        &malformed,
        b"ordinary UDP",
        b"ordinary UDP",
    ] {
        advance(Duration::from_secs(1)).await;
        flow.send(packet);
    }
    advance(Duration::from_secs(3)).await;
    flow.pending();
    assert_eq!(observer.counts(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_new_connection_gets_its_own_retry_window() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V1);
    advance(Duration::from_secs(3)).await;
    let start = Instant::now();
    flow.send(V2);
    advance(Duration::from_millis(200)).await;
    flow.send(V2);
    assert_retired(flow.relay.await);
    assert_eq!(start.elapsed(), Duration::from_secs(2));
    assert_eq!(observer.counts(), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_new_connection_replaces_an_armed_retry_deadline() {
    let mut second = V1.to_vec();
    second[6] ^= 1; // Same QUIC version, different destination connection ID.
    for reply in [true, false] {
        let observer = Observer::retiring();
        let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
        flow.send(V1);
        advance(Duration::from_millis(250)).await;
        flow.send(V1);
        advance(Duration::from_millis(1700)).await;
        let switched = Instant::now();
        flow.send(&second);

        // The previous connection's deadline is only 50 ms away.
        advance(Duration::from_millis(50)).await;
        flow.pending();
        assert_eq!(observer.counts(), (0, 0));
        advance(Duration::from_millis(200)).await;
        if reply {
            flow.remote.tx.try_send(vec![42]).expect("reply to B");
            flow.pending();
            assert_eq!(flow.client.rx.try_recv().expect("delivered"), [42]);
            advance(Duration::from_secs(2)).await;
            flow.pending();
            assert_eq!(observer.counts(), (0, 1));
        } else {
            flow.send(&second);
            assert_retired(flow.relay.await);
            assert_eq!(switched.elapsed(), Duration::from_secs(2));
            assert_eq!(observer.counts(), (1, 0));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn failed_send_reports_an_error_but_local_size_checks_do_not() {
    let observer = Observer::retiring();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V1);
    advance(Duration::from_secs(3)).await;
    flow.remote.rx.close();
    flow.client.tx.try_send(V1.to_vec()).expect("retry");
    assert!(matches!(
        poll_once(flow.relay.as_mut()),
        Poll::Ready(Err(ProxyError::Rejected))
    ));

    assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
    for upload in [true, false] {
        let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
        flow.retry().await;
        let peer = if upload { &flow.client } else { &flow.remote };
        peer.tx
            .try_send(vec![0; MAX_UDP_DATAGRAM + 1])
            .expect("oversized");
        assert!(matches!(
            poll_once(flow.relay.as_mut()),
            Poll::Ready(Err(ProxyError::Protocol(_)))
        ));
        assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
        assert_eq!(observer.counts(), (0, 0));
    }
}

#[tokio::test(start_paused = true)]
async fn session_error_releases_the_outbound_but_leaves_client_channels_with_the_caller() {
    let (inbound, mut client) = pair();
    let (session, mut remote) = pair();
    remote.rx.close();
    let mut packets = InboundPackets::Plain(inbound.rx);
    let replies = OutboundReplies::Plain(inbound.tx);
    let observer = Observer::retiring();
    let result = run_queued_session(
        Box::new(session),
        (&mut packets, &replies),
        UDP_IDLE_TIMEOUT,
        None,
        Some(V1.to_vec()),
        Some(&observer),
        None,
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Rejected)));
    assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
    assert_eq!(observer.counts(), (0, 0));
    assert!(remote.tx.is_closed());
    client.tx.try_send(V2.to_vec()).unwrap();
    assert_eq!(packets.recv().await.as_deref(), Some(V2));
    replies.send(vec![1]).await.unwrap();
    assert_eq!(client.rx.try_recv().unwrap(), [1]);
}

#[tokio::test(start_paused = true)]
async fn session_send_and_receive_errors_remain_visible_after_a_reply() {
    for upload in [true, false] {
        let observer = Observer::default();
        let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
        flow.send(b"ordinary UDP");
        flow.reply(b"reply");
        if upload {
            flow.remote.rx.close();
            flow.client.tx.try_send(vec![1]).expect("enqueue");
        } else {
            drop(flow.remote.tx);
        }
        assert!(matches!(
            poll_once(flow.relay.as_mut()),
            Poll::Ready(Err(ProxyError::Rejected))
        ));
        assert_eq!(observer.counts(), (0, 1));
        assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
        assert_eq!(observer.timeouts.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_and_channel_shutdown_are_not_silence() {
    for established in [false, true] {
        for close in [None, Some(true), Some(false)] {
            let observer = Observer::retiring();
            let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
            if established {
                flow.establish();
                flow.uploads(&[200, 800]).await;
                advance(Duration::from_secs(3)).await;
            } else {
                flow.retry().await;
                advance(Duration::from_secs(2)).await;
            }
            match close {
                None => drop(flow),
                Some(true) => {
                    drop(flow.client.tx);
                    assert!(matches!(
                        poll_once(flow.relay.as_mut()),
                        Poll::Ready(Ok(RelayExit::Closed))
                    ));
                }
                Some(false) => {
                    flow.client.rx.close();
                    flow.pending();
                }
            }
            assert_eq!(observer.counts(), (0, u64::from(established)));
            assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
            assert_eq!(observer.errors.load(Ordering::Relaxed), 0);
            #[cfg(target_os = "linux")]
            assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn observation_never_extends_or_replaces_an_earlier_idle_timeout() {
    for (idle, reports) in [(1, 0), (3, 1)] {
        let observer = Observer::default();
        let mut flow = Flow::new(Some(&observer), Duration::from_secs(idle));
        flow.retry().await;
        if reports == 1 {
            advance(Duration::from_millis(1800)).await;
            flow.pending();
            advance(Duration::from_millis(1200)).await;
        } else {
            advance(Duration::from_secs(idle)).await;
        }
        assert!(matches!(
            poll_once(flow.relay.as_mut()),
            Poll::Ready(Err(ProxyError::Timeout(_)))
        ));
        assert_eq!(observer.counts(), (reports, 0));
        assert_eq!(observer.errors.load(Ordering::Relaxed), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(observer.idle.load(Ordering::Relaxed), 1);
    }

    let mut flow = Flow::new(None, UDP_IDLE_TIMEOUT);
    flow.retry().await;
    advance(Duration::from_secs(3)).await;
    flow.pending();
}

#[tokio::test(start_paused = true)]
async fn duplex_blocked_send_keeps_its_deadline_and_pending_reply_charge() {
    enum Finish {
        Sent,
        TimedOut,
        Cancelled,
    }
    for finish in [Finish::Sent, Finish::TimedOut, Finish::Cancelled] {
        let observer = Observer::retiring();
        let (session, mut remote) = pair();
        let queues = Arc::new(UdpQueues::new(64, 128));
        let (tx, rx) = mpsc::channel(1);
        let (replies, mut client) = mpsc::channel(1);
        let upload = AtomicU64::new(0);
        let download = AtomicU64::new(0);
        let mut relay = Box::pin(run_queued_observed(
            Box::new(Duplex(session)),
            InboundPackets::Charged(rx),
            OutboundReplies::Charged(replies, Arc::clone(&queues)),
            Duration::from_secs(1),
            Some(UdpCounters {
                upload: &upload,
                download: &download,
            }),
            Some(V1.to_vec()),
            Some(&observer),
        ));
        // The Initial fills the upload slot. One more upload can be in flight.
        tx.try_send(queues.try_ingress(DATA).unwrap()).unwrap();
        let start = Instant::now();
        assert!(poll_once(relay.as_mut()).is_pending());
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
        tx.try_send(queues.try_ingress(b"next").unwrap()).unwrap();
        for byte in [1, 2] {
            advance(Duration::from_secs(4)).await;
            remote.tx.try_send(vec![byte]).unwrap();
            assert!(poll_once(relay.as_mut()).is_pending());
        }
        assert_eq!(observer.counts(), (0, 1));
        assert_eq!(download.load(Ordering::Relaxed), 2);
        assert_eq!(upload.load(Ordering::Relaxed), V1.len() as u64);
        assert_eq!(queues.snapshot().ingress.charged_bytes, 64);
        assert_eq!(queues.snapshot().replies.charged_bytes, 128);

        if matches!(finish, Finish::Sent) {
            // The upload must still progress with a full client channel. Its
            // completion cannot cancel or re-charge the second reply.
            assert_eq!(remote.rx.try_recv().unwrap(), V1);
            assert!(poll_once(relay.as_mut()).is_pending());
            assert_eq!(remote.rx.try_recv().unwrap(), DATA);
            assert_eq!(
                upload.load(Ordering::Relaxed),
                (V1.len() + DATA.len()) as u64
            );
            assert_eq!(queues.snapshot().replies.charged_bytes, 128);
            assert_eq!(client.try_recv().unwrap().into_inner(), [1]);
            assert!(poll_once(relay.as_mut()).is_pending());
            assert_eq!(client.try_recv().unwrap().into_inner(), [2]);
            assert_eq!(remote.rx.try_recv().unwrap(), b"next");
        } else {
            if matches!(finish, Finish::TimedOut) {
                assert!(matches!(relay.await, Err(ProxyError::Timeout(_))));
                assert_eq!(start.elapsed(), UDP_SEND_TIMEOUT);
            } else {
                drop(relay);
            }
            assert_eq!(upload.load(Ordering::Relaxed), V1.len() as u64);
            assert_eq!(queues.snapshot().replies.charged_bytes, 64);
            assert_eq!(client.try_recv().unwrap().into_inner(), [1]);
            assert!(client.is_empty());
        }
        assert_eq!(observer.counts(), (0, 1));
        let timeouts = u64::from(matches!(finish, Finish::TimedOut));
        assert_eq!(observer.errors.load(Ordering::Relaxed), timeouts);
        assert_eq!(observer.timeouts.load(Ordering::Relaxed), timeouts);
        assert_eq!(observer.stalls.load(Ordering::Relaxed), 0);
        assert_eq!(queues.snapshot().replies.charged_bytes, 0);
        assert_eq!(queues.snapshot().replies.byte_drops, 0);
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
        #[cfg(target_os = "linux")]
        assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_blocked_send_reports_a_timeout_without_reporting_idle() {
    let observer = Observer::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.client.tx.try_send(vec![1]).expect("fill slot");
    flow.pending();
    flow.client.tx.try_send(vec![2]).expect("enqueue");
    let started = Instant::now();
    assert!(matches!(flow.relay.await, Err(ProxyError::Timeout(_))));
    assert_eq!(started.elapsed(), UDP_SEND_TIMEOUT);
    assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
    assert_eq!(observer.timeouts.load(Ordering::Relaxed), 1);
    #[cfg(target_os = "linux")]
    assert_eq!(observer.idle.load(Ordering::Relaxed), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn first_send_is_reported_once_across_uploads() {
    let observer = FirstSendObserver::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    for payload in [b"one".as_slice(), b"two", V1, b"three"] {
        flow.send(payload);
    }
    assert_eq!(observer.first_sends.load(Ordering::Relaxed), 1);
    assert_eq!(observer.replies.load(Ordering::Relaxed), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn first_send_is_reported_before_the_first_reply() {
    let observer = FirstSendObserver::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(b"upload");
    assert_eq!(observer.first_sends.load(Ordering::Relaxed), 1);
    assert_eq!(observer.replies.load(Ordering::Relaxed), 0);
    flow.reply(b"reply");
    flow.send(b"another upload");
    flow.reply(b"another reply");
    assert_eq!(observer.replies.load(Ordering::Relaxed), 1);
    assert_eq!(observer.first_sends.load(Ordering::Relaxed), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn failed_send_does_not_report_first_send() {
    let observer = FirstSendObserver::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.remote.rx.close();
    flow.client
        .tx
        .try_send(b"upload".to_vec())
        .expect("enqueue");
    assert!(matches!(
        poll_once(flow.relay.as_mut()),
        Poll::Ready(Err(ProxyError::Rejected))
    ));
    assert_eq!(observer.first_sends.load(Ordering::Relaxed), 0);
}

#[test]
fn only_a_sent_unanswered_initial_uses_the_pending_callback() {
    let observer = Observer::default();
    let id = quic_initial_id(V1).expect("client Initial");
    let now = Instant::now();
    let error = ProxyError::XudpPeerError;
    for (observation, pending) in [
        (Observation::AwaitingReply(Initials::Waiting), false),
        (
            Observation::AwaitingReply(Initials::First { id, sent: now }),
            true,
        ),
        (
            Observation::AwaitingReply(Initials::Retried { id, deadline: now }),
            true,
        ),
        (Observation::AwaitingReply(Initials::Reported), false),
        (Observation::AwaitingNewReply, false),
        (Observation::Established, false),
        (Observation::Armed { deadline: now }, false),
        (Observation::Done, false),
    ] {
        let before = observer.pending.load(Ordering::Relaxed);
        observation.report_receive_error(Some(&observer), &error);
        let called = observer.pending.load(Ordering::Relaxed) - before;
        assert_eq!(called, u64::from(u8::from(pending)));
    }
    // The default callback keeps existing observers on the ordinary path.
    let plain = PlainObserver::default();
    Observation::AwaitingReply(Initials::First { id, sent: now })
        .report_receive_error(Some(&plain), &error);
    assert_eq!(plain.errors.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn pending_receive_error_reaches_the_new_callback() {
    let observer = Observer::default();
    let mut flow = Flow::new(Some(&observer), UDP_IDLE_TIMEOUT);
    flow.send(V1);
    drop(flow.remote.tx);
    assert!(matches!(
        poll_once(flow.relay.as_mut()),
        Poll::Ready(Err(ProxyError::Rejected))
    ));
    assert_eq!(observer.pending.load(Ordering::Relaxed), 1);
    assert_eq!(observer.errors.load(Ordering::Relaxed), 1);
}
