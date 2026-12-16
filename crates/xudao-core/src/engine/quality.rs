//! Passive path selection for one frozen Linux isolation environment.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use xudao_config::PathObjective;
use xudao_proxy::{AsyncStream, BoxedStream, Outbound, Target, udp};
use xudao_rules::Network;

const MAX_TARGETS: usize = 512;
const SAMPLE_TTL: Duration = Duration::from_secs(300);
const COLD_RETRY: Duration = Duration::from_secs(10);
const COOLDOWN: Duration = Duration::from_secs(10);

pub(super) struct Policy {
    objective: PathObjective,
    candidates: Vec<(String, u32)>,
    history: Mutex<History>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    prefix: IpNet,
    udp: bool,
}

impl Key {
    fn new(target: &Target, network: Network) -> Option<Self> {
        let ip = target.ip()?.to_canonical();
        if target.port == 0 || ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        Some(Self {
            prefix: IpNet::new(ip, if ip.is_ipv4() { 24 } else { 48 })
                .ok()?
                .trunc(),
            udp: network == Network::Udp,
        })
    }
}

#[derive(Default)]
struct History {
    targets: HashMap<Key, TargetHistory>,
    order: VecDeque<Key>,
}

struct TargetHistory {
    // Indices never change during the lifetime of this isolated engine.
    leaves: Box<[Observation]>,
    next_cold: Option<(usize, Instant)>,
}

#[derive(Clone, Default)]
struct Observation {
    latency: Option<(Duration, Instant)>,
    explore_after: Option<Instant>,
    cooling_until: Option<Instant>,
}

impl Observation {
    fn latency(&self, now: Instant) -> Option<Duration> {
        self.latency
            .filter(|&(_, until)| now < until)
            .map(|(ewma, _)| ewma)
    }

    fn record(&mut self, now: Instant, elapsed: Option<Duration>) {
        if let Some(sample) = elapsed {
            let ewma = self
                .latency(now)
                .map_or(sample, |old| (old * 3 + sample) / 4);
            // Success on a concurrent flow must not undo a recent failure.
            self.latency = Some((ewma, now + SAMPLE_TTL));
        } else {
            self.cooling_until = Some(now + COOLDOWN);
        }
    }
}

impl History {
    fn target(&mut self, key: Key, count: usize) -> &mut TargetHistory {
        // FIFO bounds both structures without a table sweep under the lock.
        if !self.targets.contains_key(&key) {
            if self.order.len() == MAX_TARGETS
                && let Some(old) = self.order.pop_front()
            {
                self.targets.remove(&old);
            }
            self.order.push_back(key);
        }
        self.targets.entry(key).or_insert_with(|| TargetHistory {
            leaves: vec![Observation::default(); count].into_boxed_slice(),
            next_cold: None,
        })
    }
}

impl Policy {
    pub(super) fn new(objective: PathObjective, candidates: Vec<(String, u32)>) -> Self {
        const MAX_CANDIDATES: usize = 64;
        // Keep one slot per canonical leaf so a duplicate cannot escape cooldown.
        let mut unique: Vec<(String, u32)> =
            Vec::with_capacity(candidates.len().min(MAX_CANDIDATES));
        for (name, cost) in candidates {
            if unique
                .iter()
                .any(|(leaf, _)| name.eq_ignore_ascii_case(leaf))
            {
                continue;
            }
            if unique.len() == MAX_CANDIDATES {
                // Never silently truncate an invalid pool to a different policy.
                unique.clear();
                break;
            }
            unique.push((name, cost));
        }
        Self {
            objective,
            candidates: unique,
            history: Mutex::default(),
        }
    }

    pub(super) fn pick(&self, target: &Target, network: Network) -> Option<&str> {
        let key = Key::new(target, network)?;
        let mut history = self.history.lock().ok()?;
        let target = history.target(key, self.candidates.len());
        let now = Instant::now();
        let mut ready = target
            .leaves
            .iter()
            .enumerate()
            .filter(|(_, leaf)| leaf.cooling_until.is_none_or(|until| now >= until));
        let index = match self.objective {
            PathObjective::Availability => ready.next()?.0,
            PathObjective::LowestCost => ready.min_by_key(|&(i, _)| self.candidates[i].1)?.0,
            PathObjective::LowestLatency => {
                // Try an unmeasured leaf once per interval ahead of measured
                // paths. Pending or one-way flows never make a leaf unavailable.
                let next = target
                    .next_cold
                    .filter(|&(_, until)| now < until)
                    .map_or(0, |(i, _)| i);
                let (index, leaf) = ready.min_by_key(|&(i, leaf)| {
                    let latency = leaf.latency(now);
                    let recent = latency.is_none() && leaf.explore_after.is_some_and(|at| now < at);
                    (recent, latency, latency.is_none() && i < next)
                })?;
                if leaf.latency(now).is_none() {
                    target.leaves[index].explore_after = Some(now + COLD_RETRY);
                    target.next_cold = Some((index + 1, now + SAMPLE_TTL));
                }
                index
            }
        };
        Some(&self.candidates[index].0)
    }

    pub(super) fn tcp_setup<'a>(
        &'a self,
        target: &'a Target,
        route: &super::Route<'a>,
        started: Instant,
        setup: xudao_proxy::Result<BoxedStream>,
    ) -> xudao_proxy::Result<Box<dyn AsyncStream + 'a>> {
        let name = route.outbound_name;
        let inner = setup.inspect_err(|_| self.record(target, Network::Tcp, name, None))?;
        let elapsed = started.elapsed();
        // These streams return before the response header or mux status is read.
        // Keep the setup duration independent of application response time.
        if matches!(
            route.outbound,
            Outbound::Vless { .. }
                | Outbound::Vmess { .. }
                | Outbound::Trojan { smux: Some(_), .. }
        ) {
            return Ok(Box::new(PendingTcpSetup {
                inner,
                policy: self,
                target,
                name,
                elapsed: Some(elapsed),
                deadline: started + super::OUTBOUND_SETUP_TIMEOUT,
            }));
        }
        self.record(target, Network::Tcp, name, Some(elapsed));
        Ok(inner)
    }

    fn record(&self, target: &Target, network: Network, name: &str, elapsed: Option<Duration>) {
        let Some(key) = Key::new(target, network) else {
            return;
        };
        let Some(index) = self.candidates.iter().position(|(leaf, _)| leaf == name) else {
            return;
        };
        if let Ok(mut history) = self.history.lock() {
            let target = history.target(key, self.candidates.len());
            target.leaves[index].record(Instant::now(), elapsed);
        }
    }
}

// Observe only the upstream read. The combined relay error loses the direction,
// and a codec task can expose a handshake error as an indistinguishable clean EOF.
struct PendingTcpSetup<'a> {
    inner: BoxedStream,
    policy: &'a Policy,
    target: &'a Target,
    name: &'a str,
    elapsed: Option<Duration>,
    deadline: Instant,
}

impl AsyncRead for PendingTcpSetup<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use io::ErrorKind::{ConnectionRefused, ConnectionReset, InvalidData, UnexpectedEof};

        let this = self.get_mut();
        let before = buf.remaining();
        let result = ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
        if before > 0
            && let Some(elapsed) = this.elapsed.take()
            && Instant::now() < this.deadline
        {
            let sample = match result.as_ref().err().map(io::Error::kind) {
                None if buf.remaining() < before => Some(elapsed),
                Some(ConnectionRefused | ConnectionReset | InvalidData | UnexpectedEof) => None,
                _ => return Poll::Ready(result),
            };
            this.policy
                .record(this.target, Network::Tcp, this.name, sample);
        }
        Poll::Ready(result)
    }
}

impl AsyncWrite for PendingTcpSetup<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Client EOF can itself trigger a remote close.
        self.elapsed = None;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) struct UdpFeedback<'a> {
    policy: &'a Policy,
    target: &'a Target,
    name: &'a str,
    first_send: OnceLock<Instant>,
    finished: OnceLock<()>,
}

impl<'a> UdpFeedback<'a> {
    pub(super) fn new(policy: &'a Policy, target: &'a Target, name: &'a str) -> Self {
        Self {
            policy,
            target,
            name,
            first_send: OnceLock::new(),
            finished: OnceLock::new(),
        }
    }

    // Only the first outcome counts, even when the relay later returns an error.
    fn report(&self, elapsed: Option<Duration>) {
        self.finished.get_or_init(|| {
            self.policy
                .record(self.target, Network::Udp, self.name, elapsed);
        });
    }

    fn finish_neutral(&self) {
        let _ = self.finished.set(());
    }

    pub(super) fn failed(&self) {
        self.report(None);
    }
}

impl udp::UdpObserver for UdpFeedback<'_> {
    fn on_first_send(&self) {
        self.first_send.get_or_init(Instant::now);
    }

    fn on_reply(&self) {
        if let Some(sent) = self.first_send.get() {
            self.report(Some(sent.elapsed()));
        } else {
            // Even an unsolicited reply detaches the observer before idle expiry.
            self.finish_neutral();
        }
    }

    fn on_idle(&self) {
        self.finish_neutral();
    }

    fn on_unanswered_initials(&self) -> bool {
        self.failed();
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::mpsc;
    use tokio::time::{advance, pause, resume, timeout};
    use xudao_config::Mode;
    use xudao_proxy::udp::UdpObserver;
    use xudao_proxy::{ConnectionMeta, ProxyError, TrafficHandler, UdpFlow};
    use xudao_rules::Network::{Tcp, Udp};

    use super::*;
    use crate::engine::{Engine, SharedState};

    fn target(address: &str) -> Target {
        Target::parse_authority(address).unwrap()
    }

    fn pair(objective: PathObjective) -> Policy {
        Policy::new(objective, vec![("a".into(), 8), ("b".into(), 1)])
    }

    #[tokio::test(start_paused = true)]
    async fn latency_explores_pending_leaves_and_expires_each_average_independently() {
        let policy = pair(PathObjective::LowestLatency);
        let dst = target("192.0.2.4:53");
        let sample = |name, ms| policy.record(&dst, Tcp, name, Some(Duration::from_millis(ms)));
        for _ in 0..2 {
            assert_eq!(policy.pick(&dst, Tcp), Some("a"));
            assert_eq!(policy.pick(&dst, Tcp), Some("b"));
        }
        sample("a", 20);
        assert_eq!(policy.pick(&dst, Tcp), Some("a")); // b is already pending.
        sample("b", 20);
        assert_eq!(policy.pick(&dst, Tcp), Some("a"));
        sample("a", 60); // 30 ms
        sample("b", 40); // 25 ms
        assert_eq!(policy.pick(&dst, Tcp), Some("b"));
        sample("a", 26); // 29 ms, still slower despite the faster latest sample.
        assert_eq!(policy.pick(&dst, Tcp), Some("b"));
        advance(Duration::from_secs(1)).await;
        sample("b", 25);
        advance(SAMPLE_TTL - Duration::from_secs(1)).await;
        assert_eq!(policy.pick(&dst, Tcp), Some("a"));
        sample("a", 20);
        assert_eq!(policy.pick(&dst, Tcp), Some("a"));
        advance(SAMPLE_TTL).await;
        assert_eq!(policy.pick(&dst, Tcp), Some("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_cold_leaf_yields_to_samples_until_the_next_trial() {
        let policy = pair(PathObjective::LowestLatency);
        let dns = target("192.0.2.4:53");
        let same = target("192.0.2.254:443");
        let other = target("192.0.3.4:53");
        for (dst, network) in [(&dns, Udp), (&other, Udp), (&dns, Tcp)] {
            assert_eq!(policy.pick(dst, network), Some("a"));
            policy.record(dst, network, "a", Some(Duration::from_millis(20)));
        }
        assert_eq!(policy.pick(&dns, Udp), Some("b"));
        let silent = UdpFeedback::new(&policy, &dns, "b");
        silent.on_first_send();
        for _ in 0..8 {
            assert_eq!(policy.pick(&dns, Udp), Some("a"));
        }
        assert_eq!(policy.pick(&other, Udp), Some("b"));
        assert_eq!(policy.pick(&dns, Tcp), Some("b"));
        advance(COLD_RETRY - Duration::from_millis(1)).await;
        assert_eq!(policy.pick(&same, Udp), Some("a"));
        advance(Duration::from_millis(1)).await;
        assert_eq!(policy.pick(&same, Udp), Some("b"));
        assert_eq!(policy.pick(&dns, Udp), Some("a"));
        // A recent trial remains usable when the measured alternative fails.
        policy.record(&dns, Udp, "a", None);
        assert_eq!(policy.pick(&dns, Udp), Some("b"));
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_is_private_to_environment_prefix_and_transport() {
        for (address, same, adjacent) in [
            ("192.0.2.1:443", "192.0.2.254:53", "192.0.3.1:443"),
            (
                "[2001:db8:1::1]:53",
                "[2001:db8:1:ffff::1]:443",
                "[2001:db8:2::1]:53",
            ),
        ] {
            let policy = pair(PathObjective::Availability);
            let dst = target(address);
            policy.record(&dst, Tcp, "a", None);
            policy.record(&dst, Tcp, "a", Some(Duration::ZERO));
            assert_eq!(policy.pick(&target(same), Tcp), Some("b"));
            assert_eq!(policy.pick(&target(adjacent), Tcp), Some("a"));
            assert_eq!(policy.pick(&dst, Udp), Some("a"));
            assert_eq!(pair(PathObjective::Availability).pick(&dst, Tcp), Some("a"));
            policy.record(&dst, Tcp, "b", None);
            advance(COOLDOWN - Duration::from_millis(1)).await;
            assert_eq!(policy.pick(&dst, Tcp), None);
            advance(Duration::from_millis(1)).await;
            assert_eq!(policy.pick(&dst, Tcp), Some("a"));
        }
    }

    #[test]
    fn cost_and_availability_keep_stable_priorities_without_exploration() {
        let dst = target("192.0.2.3:80");
        for (objective, best, next) in [
            (PathObjective::Availability, "a", "b"),
            (PathObjective::LowestCost, "b", "c"),
        ] {
            let policy = Policy::new(
                objective,
                vec![("a".into(), u32::MAX), ("b".into(), 0), ("c".into(), 0)],
            );
            policy.record(&dst, Udp, best, Some(Duration::from_secs(1)));
            for _ in 0..3 {
                assert_eq!(policy.pick(&dst, Udp), Some(best));
            }
            policy.record(&dst, Udp, best, None);
            assert_eq!(policy.pick(&dst, Udp), Some(next));
        }
    }

    #[test]
    fn duplicate_leaves_share_cooldown_and_an_oversized_pool_fails_closed() {
        let dst = target("192.0.2.4:53");
        let policy = Policy::new(
            PathObjective::Availability,
            vec![("a".into(), 0), ("A".into(), 0)],
        );
        policy.record(&dst, Tcp, "a", None);
        assert_eq!(policy.pick(&dst, Tcp), None);
        let candidates = (0..65).map(|i| (i.to_string(), 0)).collect();
        let oversized = Policy::new(PathObjective::Availability, candidates);
        assert_eq!(oversized.pick(&dst, Udp), None);
    }

    #[test]
    fn observations_and_fifo_are_bounded_under_prefix_churn() {
        let policy = pair(PathObjective::Availability);
        for i in 0..=MAX_TARGETS {
            let dst = target(&format!("10.{}.{}.7:80", i / 256, i % 256));
            policy.pick(&dst, Tcp);
            policy.record(&dst, Tcp, "a", None);
        }
        let history = policy.history.lock().unwrap();
        assert_eq!(history.targets.len(), MAX_TARGETS);
        assert_eq!(history.order.len(), MAX_TARGETS);
        assert!(
            !history
                .targets
                .contains_key(&Key::new(&target("10.0.0.7:80"), Tcp).unwrap())
        );
    }

    fn engine(policy: Policy, port: u16) -> Engine {
        engine_with_primary(policy, port, "type: socks5")
    }

    fn engine_with_primary(policy: Policy, port: u16, primary: &str) -> Engine {
        let config = xudao_config::parse_mihomo(&format!(
            "mixed-port: 7890
proxies:
  - {{name: a, {primary}, server: 127.0.0.1, port: {port}}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {port}}}
rules: ['MATCH,a']"
        ))
        .unwrap()
        .config;
        let shared = SharedState {
            isolated_exec: true,
            isolated_policy: Some(policy),
            ..SharedState::new()
        };
        Engine::with_shared(config, Arc::new(shared)).unwrap()
    }

    fn meta() -> ConnectionMeta {
        ConnectionMeta {
            inbound: "exec".into(),
            inbound_port: 0,
            source: "192.0.2.1:1234".parse().unwrap(),
            client_remote: None,
            process: None,
        }
    }

    async fn socks_request(listener: &TcpListener, expected: [u8; 10]) -> TcpStream {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        peer.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        peer
    }

    #[tokio::test]
    async fn tcp_records_socks_refusal_and_setup_before_relay_finishes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = engine(pair(PathObjective::Availability), addr.port());
        let policy = engine.shared.isolated_policy().unwrap();
        let dst = target("192.0.2.42:53");
        timeout(Duration::from_secs(5), async {
            for refused in [true, false] {
                let mut app = TcpStream::connect(addr).await.unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let connect = engine.handle_tcp(dst.clone(), Box::new(stream), meta());
                let proxy = async {
                    let mut peer =
                        socks_request(&listener, [5, 1, 0, 1, 192, 0, 2, 42, 0, 53]).await;
                    if refused {
                        peer.write_all(&[5, 5, 0, 1]).await.unwrap();
                        return;
                    }
                    peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                        .await
                        .unwrap();
                    peer.write_u8(42).await.unwrap();
                    assert_eq!(app.read_u8().await.unwrap(), 42);
                    drop(app);
                    let key = Key::new(&dst, Tcp).unwrap();
                    let history = policy.history.lock().unwrap();
                    assert!(history.targets[&key].leaves[1].latency.is_some());
                };
                let (result, ()) = tokio::join!(connect, proxy);
                if refused {
                    assert!(matches!(result, Err(ProxyError::Protocol(_))));
                    assert_eq!(policy.pick(&dst, Tcp), Some("b"));
                } else {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_initial_upstream_rejection_cools_the_path_without_a_success_sample() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let engine = engine_with_primary(
            pair(PathObjective::Availability),
            addr.port(),
            "type: vless, uuid: 00000000-0000-0000-0000-000000000000, udp: true, \
             smux: {enabled: true, protocol: smux}",
        );
        let policy = engine.shared.isolated_policy().unwrap();
        let dst = target("192.0.2.42:53");
        timeout(Duration::from_secs(5), async {
            let _client = TcpStream::connect(addr).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let relay = engine.handle_tcp(dst.clone(), Box::new(stream), meta());
            let reject = async {
                let (mut peer, _) = listener.accept().await.unwrap();
                // VLESS domain header, mux host, preface, SYN and PSH frames.
                let mut header = [0; 23];
                peer.read_exact(&mut header).await.unwrap();
                let mut open = vec![0; usize::from(header[22]) + 2 + 8 + 8];
                peer.read_exact(&mut open).await.unwrap();
                let mut request = [0; 9];
                peer.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [0, 0, 1, 192, 0, 2, 42, 0, 53]);
                // VLESS success followed by a sing-mux refusal on stream 3.
                peer.write_all(&[0, 0, 1, 2, 1, 0, 3, 0, 0, 0, 1])
                    .await
                    .unwrap();
                peer
            };
            let (result, _) = tokio::join!(relay, reject);
            assert!(matches!(
                result, Err(ProxyError::Io(err)) if err.kind() == io::ErrorKind::ConnectionRefused
            ));
        })
        .await
        .unwrap();
        assert_eq!(policy.pick(&dst, Tcp), Some("b"));
        let history = policy.history.lock().unwrap();
        assert!(
            history.targets[&Key::new(&dst, Tcp).unwrap()].leaves[0]
                .latency
                .is_none()
        );
    }

    #[tokio::test]
    async fn tcp_codec_errors_exposed_as_clean_eof_are_neutral() {
        for protocol in ["vmess, cipher: auto", "vless"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let state = engine_with_primary(
                pair(PathObjective::Availability),
                listener.local_addr().unwrap().port(),
                &format!("type: {protocol}, uuid: 00000000-0000-0000-0000-000000000000, udp: true"),
            )
            .current();
            let dst = target("192.0.2.42:53");
            let route = state.resolve_policy(Mode::Rule, &dst, Tcp, None).unwrap();
            let policy = state.shared.isolated_policy().unwrap();
            timeout(Duration::from_secs(5), async {
                let started = Instant::now();
                let setup = route.outbound.connect(&dst, &state.dialer).await;
                let mut remote = policy.tcp_setup(&dst, &route, started, setup).unwrap();
                let (mut peer, _) = listener.accept().await.unwrap();
                // Invalid version for VLESS and invalid authenticated length for VMess.
                peer.write_all(&[1; 18]).await.unwrap();
                assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
            })
            .await
            .unwrap();
            let history = policy.history.lock().unwrap();
            let leaf = &history.targets[&Key::new(&dst, Tcp).unwrap()].leaves[0];
            assert!(leaf.cooling_until.is_none() && leaf.latency.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_deferred_setup_only_counts_confirmed_upstream_data_within_the_budget() {
        let state = engine_with_primary(
            pair(PathObjective::Availability),
            1080,
            "type: vmess, uuid: 00000000-0000-0000-0000-000000000000, cipher: auto, udp: true",
        )
        .current();
        let dst = target("192.0.2.42:53");
        let route = state.resolve_policy(Mode::Rule, &dst, Tcp, None).unwrap();
        let policy = state.shared.isolated_policy().unwrap();
        let open = |started| {
            let (stream, peer) = tokio::io::duplex(32);
            let stream = policy
                .tcp_setup(&dst, &route, started, Ok(Box::new(stream)))
                .unwrap();
            (stream, peer)
        };
        let sample = || {
            let history = policy.history.lock().unwrap();
            let leaf = &history.targets[&Key::new(&dst, Tcp).unwrap()].leaves[0];
            assert!(leaf.cooling_until.is_none());
            leaf.latency(Instant::now())
        };

        drop(open(Instant::now())); // Cancel before the first read.
        let (stream, mut peer) = open(Instant::now());
        let (client, app) = tokio::io::duplex(32);
        drop(app);
        peer.write_u8(1).await.unwrap();
        let result = xudao_proxy::relay::relay(client, stream).await;
        assert!(
            matches!(result, Err(ProxyError::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe)
        );

        let (mut stream, mut peer) = open(Instant::now());
        advance(crate::engine::OUTBOUND_SETUP_TIMEOUT).await;
        peer.write_u8(2).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 2);
        assert_eq!(sample(), None);

        let started = Instant::now();
        let setup = Duration::from_millis(15);
        advance(setup).await;
        let (mut stream, mut peer) = open(started);
        assert_eq!(sample(), None);
        advance(Duration::from_secs(1)).await;
        peer.write_u8(3).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 3);
        assert_eq!(sample(), Some(setup));
    }

    #[tokio::test(start_paused = true)]
    async fn udp_times_only_the_first_successful_send_to_the_first_reply() {
        let policy = pair(PathObjective::Availability);
        let dst = target("192.0.2.42:53");
        let path = UdpFeedback::new(&policy, &dst, "a");
        advance(Duration::from_secs(3)).await;
        path.on_first_send();
        advance(Duration::from_millis(40)).await;
        path.on_first_send();
        advance(Duration::from_millis(10)).await;
        path.on_reply();
        advance(Duration::from_secs(1)).await;
        path.on_reply();
        path.failed();
        assert_eq!(policy.pick(&dst, Udp), Some("a"));
        let key = Key::new(&dst, Udp).unwrap();
        let history = policy.history.lock().unwrap();
        assert_eq!(
            history.targets[&key].leaves[0].latency(Instant::now()),
            Some(Duration::from_millis(50))
        );
    }

    #[test]
    fn udp_idle_and_unsolicited_replies_leave_no_sample_or_cooldown() {
        let policy = pair(PathObjective::Availability);
        let dst = target("192.0.2.42:53");
        let idle = UdpFeedback::new(&policy, &dst, "a");
        idle.on_first_send();
        idle.on_idle();
        idle.failed();

        let unsolicited = UdpFeedback::new(&policy, &dst, "b");
        unsolicited.on_reply();
        unsolicited.failed();
        assert!(policy.history.lock().unwrap().targets.is_empty());
    }

    #[tokio::test]
    async fn udp_local_encoding_errors_preserve_a_healthy_path() {
        for protocol in ["vmess, cipher: auto", "vless, packet-encoding: xudp"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let engine = engine_with_primary(
                pair(PathObjective::Availability),
                listener.local_addr().unwrap().port(),
                &format!("type: {protocol}, uuid: 00000000-0000-0000-0000-000000000000, udp: true"),
            );
            let policy = engine.shared.isolated_policy().unwrap();
            let dst = target("192.0.2.42:53");
            let sample = Duration::from_millis(15);
            policy.record(&dst, Udp, "a", Some(sample));
            let flow = UdpFlow {
                client: meta().source,
                target: dst.clone(),
                meta: meta(),
            };
            let (tx, packets) = mpsc::channel(1);
            let (replies, _rx) = mpsc::channel(1);
            tx.try_send(Vec::new()).unwrap();
            let result = timeout(
                Duration::from_secs(5),
                engine.handle_udp(flow, packets, replies),
            )
            .await
            .unwrap();
            assert!(matches!(
                result,
                Err(ProxyError::Protocol(_) | ProxyError::Unsupported(_))
            ));
            assert_eq!(policy.pick(&dst, Udp), Some("a"), "{protocol}");
            let history = policy.history.lock().unwrap();
            let leaf = &history.targets[&Key::new(&dst, Udp).unwrap()].leaves[0];
            assert_eq!(leaf.latency(Instant::now()), Some(sample));
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum End {
        Refused,
        Cancelled,
        LostControl,
        Replied,
        Idle,
        Unanswered,
    }

    #[tokio::test]
    async fn udp_only_cools_failed_flows_and_never_replays_or_reselects() {
        const INITIAL: &[u8] =
            include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
        for end in [
            End::Refused,
            End::Cancelled,
            End::LostControl,
            End::Replied,
            End::Idle,
            End::Unanswered,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let engine = engine(
                pair(PathObjective::Availability),
                listener.local_addr().unwrap().port(),
            );
            let policy = engine.shared.isolated_policy().unwrap();
            let dst = target("192.0.2.42:443");
            let flow = UdpFlow {
                client: meta().source,
                target: dst.clone(),
                meta: meta(),
            };
            let (tx, packets) = mpsc::channel(1);
            let (replies, mut rx) = mpsc::channel(1);
            let relay = engine.handle_udp(flow, packets, replies);
            let proxy = async {
                let mut peer = socks_request(&listener, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                if end == End::Cancelled {
                    rx.close();
                    return peer;
                }
                if end == End::Refused {
                    peer.write_all(&[5, 5, 0, 1]).await.unwrap();
                    return peer;
                }
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let [hi, lo] = socket.local_addr().unwrap().port().to_be_bytes();
                peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                    .await
                    .unwrap();
                let payload = if end == End::Unanswered {
                    INITIAL
                } else {
                    b"hello"
                };
                let send = async || {
                    tx.try_send(payload.to_vec()).unwrap();
                    let mut buf = [0; 1500];
                    let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..10], &[0, 0, 0, 1, 192, 0, 2, 42, 1, 187]);
                    assert_eq!(&buf[10..n], payload);
                    (buf[..n].to_vec(), from)
                };
                let (packet, from) = send().await;
                if end == End::Replied {
                    socket.send_to(&packet, from).await.unwrap();
                    assert_eq!(rx.recv().await.unwrap(), payload);
                }
                match end {
                    End::Idle => pause(),
                    End::Unanswered => {
                        pause();
                        advance(Duration::from_millis(250)).await;
                        resume();
                        send().await;
                        pause();
                    }
                    _ => peer.shutdown().await.unwrap(),
                }
                // Keep the control connection alive across the virtual deadline.
                peer
            };
            let mut limit = Duration::from_secs(5);
            if end == End::Idle {
                limit += udp::UDP_IDLE_TIMEOUT;
            }
            let (result, _) = timeout(limit, async { tokio::join!(relay, proxy) })
                .await
                .unwrap();
            if matches!(end, End::Idle | End::Unanswered) {
                resume();
            }
            match end {
                End::Refused => assert!(matches!(result, Err(ProxyError::Protocol(_)))),
                End::Cancelled => result.unwrap(),
                End::LostControl | End::Replied => {
                    assert!(matches!(result, Err(ProxyError::Io(_))))
                }
                End::Idle => assert!(matches!(result, Err(ProxyError::Timeout(_)))),
                End::Unanswered => {
                    assert!(
                        matches!(result, Err(ProxyError::Timeout(reason)) if reason.contains("udp-quic-no-reply"))
                    );
                    assert_eq!(engine.tracker().totals(), (2 * INITIAL.len() as u64, 0));
                }
            }
            assert!(tx.is_closed());
            let failed = matches!(end, End::Refused | End::LostControl | End::Unanswered);
            assert_eq!(
                policy.pick(&dst, Udp),
                Some(if failed { "b" } else { "a" }),
                "{end:?}"
            );
            let key = Key::new(&dst, Udp).unwrap();
            let history = policy.history.lock().unwrap();
            assert_eq!(
                history.targets[&key].leaves[0].latency.is_some(),
                end == End::Replied
            );
        }
    }

    #[test]
    fn only_a_checked_pick_can_route_even_with_a_valid_fallback_rule() {
        let state = engine(pair(PathObjective::LowestCost), 1080).current();
        let dst = target("192.0.2.1:53");
        let route =
            |dst: &Target| state.resolve_policy(Mode::Rule, dst, Udp, Some(("a", "Match".into())));
        let chosen = route(&dst).unwrap();
        assert_eq!(chosen.outbound_name, "b");
        assert!(chosen.udp.is_none() && chosen.groups.is_empty());
        let mut zero_port = dst.clone();
        zero_port.port = 0;
        for invalid in [target("example.test:53"), target("[::]:53"), zero_port] {
            assert!(matches!(route(&invalid), Err(ProxyError::Rejected)));
        }
        let policy = state.shared.isolated_policy().unwrap();
        for name in ["a", "b"] {
            policy.record(&dst, Udp, name, None);
        }
        assert!(matches!(route(&dst), Err(ProxyError::Rejected)));
        for name in ["missing", "DIRECT", "REJECT", "GLOBAL"] {
            let policy = Policy::new(PathObjective::Availability, vec![(name.into(), 0)]);
            let state = engine(policy, 1080).current();
            assert!(matches!(
                state.resolve_policy(Mode::Direct, &dst, Tcp, None),
                Err(ProxyError::Rejected)
            ));
        }
    }
}
