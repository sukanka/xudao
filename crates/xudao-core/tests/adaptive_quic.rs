//! ADR 0074 end-to-end: a silent retried Initial plus a post-reply stall cool
//! one explicit Hysteria2 path. A fresh Initial is then rejected before any
//! upstream datagram while established, ordinary and other-host traffic flow.
//! The offline peer lives in `support/hy2.rs`; every wait is bounded.
#![cfg(target_os = "linux")]

#[path = "support/hy2.rs"]
mod hy2;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use hy2::{Peer, STEP, V1, endpoint, engine, serve};
use xudao_core::{Engine, QuicFallbackSnapshot};
use xudao_proxy::{ConnectionMeta, InboundType, ProxyError, Target, TrafficHandler, UdpFlow};

struct Flow {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    task: JoinHandle<Result<(), ProxyError>>,
}

impl Flow {
    fn start(engine: &Arc<Engine>, target: &str, port: u16) -> Self {
        let source = ([127, 0, 0, 1], port).into();
        let flow = UdpFlow {
            client: source,
            target: Target::parse_authority(target).unwrap(),
            meta: ConnectionMeta {
                inbound: "tun".into(),
                inbound_port: 7893,
                source,
                client_remote: None,
                process: None,
            },
        };
        let (tx, input) = mpsc::channel(2);
        let (output, rx) = mpsc::channel(2);
        let engine = Arc::clone(engine);
        let task = tokio::spawn(async move {
            engine
                .handle_udp_with_inbound_type(flow, input, output, InboundType::Tun)
                .await
        });
        Self { tx, rx, task }
    }

    async fn send(&self, payload: impl AsRef<[u8]>) {
        self.tx.send(payload.as_ref().to_vec()).await.unwrap();
    }

    async fn close(self) {
        let Self { tx, rx, task } = self;
        drop(tx);
        let result = task.await.unwrap();
        drop(rx);
        result.unwrap();
    }
}

async fn wait_seen(peer: &Peer, at_least: usize) {
    let done = async {
        while peer.datagrams() < at_least {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(STEP, done)
        .await
        .expect("peer saw no upstream traffic");
}

async fn wait_snapshot(engine: &Engine, done: impl Fn(&QuicFallbackSnapshot) -> bool) {
    let ready = async {
        while !done(&engine.quic_fallback_snapshot()) {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(STEP, ready)
        .await
        .expect("fallback snapshot did not update");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adaptive_quic_cools_one_explicit_hysteria2_path() {
    let endpoint = endpoint();
    let port = endpoint.local_addr().unwrap().port();
    let peer = Arc::new(Peer::default());
    let (stop, stopped) = oneshot::channel();
    let server = serve(endpoint, Arc::clone(&peer), stopped);
    let driver = async move {
        let engine = Arc::new(engine(port));
        let quality = engine.tracker().udp_quality_snapshot();

        // Silent retried Initial: one unanswered session.
        let silent = Flow::start(&engine, "quic.test:443", 41001);
        silent.send(V1).await;
        wait_seen(&peer, 1).await;
        sleep(Duration::from_millis(300)).await;
        silent.send(V1).await;
        wait_snapshot(&engine, |s| s.unanswered_initials == 1).await;
        silent.close().await;

        // Echo the first Hy2 payload, then three spaced non-Initial sends arm a
        // post-reply stall: with the silent session this starts the cooldown.
        peer.echo(true);
        let mut stalled = Flow::start(&engine, "quic.test:443", 41002);
        stalled.send(V1).await;
        let echoed = timeout(STEP, stalled.rx.recv()).await.unwrap().unwrap();
        assert_eq!(echoed.as_slice(), V1);
        for (wait_ms, payload) in [(0, &b"p1"[..]), (500, &b"p2"[..]), (1200, &b"p3"[..])] {
            sleep(Duration::from_millis(wait_ms)).await;
            stalled.send(payload).await;
        }
        wait_snapshot(&engine, |s| s.quic_stalls == 1).await;
        peer.echo(false);

        let s = engine.quic_fallback_snapshot();
        assert!(s.enabled && s.active_cooldowns == 1);
        assert_eq!(
            (s.unanswered_initials, s.quic_stalls, s.suppressed_initials),
            (1, 1, 0)
        );
        assert!(s.max_remaining_ms > 0 && s.max_remaining_ms <= 60_000);

        // A fresh Initial on the cooled pair is rejected before any upstream datagram.
        let before = peer.datagrams();
        let cooled = Flow::start(&engine, "quic.test:443", 41003);
        cooled.send(V1).await;
        let error = timeout(STEP, cooled.task)
            .await
            .expect("cooled Initial hung")
            .unwrap();
        assert!(matches!(error, Err(ProxyError::Rejected)), "{error:?}");
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(peer.datagrams(), before);

        // Established traffic, ordinary UDP and another known domain keep flowing.
        let before = peer.datagrams();
        stalled.send(b"established").await;
        wait_seen(&peer, before + 1).await;
        for (target, port, payload) in [
            ("quic.test:443", 41004, &b"ordinary"[..]),
            ("other.test:443", 41005, V1),
        ] {
            let flow = Flow::start(&engine, target, port);
            let before = peer.datagrams();
            flow.send(payload).await;
            wait_seen(&peer, before + 1).await;
            flow.close().await;
        }

        // The explicit path only feeds the fallback counters, not udpQuality.
        assert_eq!(engine.tracker().udp_quality_snapshot(), quality);
        stalled.close().await;
        let _ = stop.send(());
    };
    let run = async { tokio::join!(server, driver) };
    timeout(Duration::from_secs(30), run)
        .await
        .expect("adaptive QUIC regression timed out");
}
