use std::borrow::Cow;

use super::*;

const MAX_PATHS: usize = 1024;
const PAIR_WINDOW: Duration = Duration::from_secs(60);
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);
const COOLDOWNS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(900),
];

/// Aggregate observations for the current routing snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicFallbackSnapshot {
    pub enabled: bool,
    pub active_cooldowns: u64,
    pub max_remaining_ms: u64,
    pub quic_stalls: u64,
    pub unanswered_initials: u64,
    pub suppressed_initials: u64,
    pub xudp_peer_errors: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key<'a> {
    host: Cow<'a, str>,
    leaf: usize,
}

fn hostname(host: &str) -> Option<Cow<'_, str>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    })
}

struct History {
    first_failure: Option<Instant>,
    cooldown_until: Instant,
    next_level: usize,
}

impl History {
    fn last_activity(&self) -> Instant {
        self.first_failure.unwrap_or(self.cooldown_until)
    }

    fn record(&mut self, now: Instant) {
        if now < self.cooldown_until {
            return;
        }
        if now - self.last_activity() >= FORGET_AFTER {
            self.next_level = 0;
        }
        if self
            .first_failure
            .is_some_and(|first| now - first < PAIR_WINDOW)
        {
            self.first_failure = None;
            self.cooldown_until = now + COOLDOWNS[self.next_level];
            self.next_level = (self.next_level + 1).min(COOLDOWNS.len() - 1);
        } else {
            self.first_failure = Some(now);
        }
    }
}

#[derive(Default)]
struct Cache {
    paths: HashMap<Key<'static>, History>,
    counters: QuicFallbackSnapshot,
}

impl Cache {
    fn record(&mut self, key: &Key<'_>) {
        let now = Instant::now();
        if self.paths.len() == MAX_PATHS && !self.paths.contains_key(key) {
            // A new host cannot displace an active cooldown, even under churn.
            let Some(oldest) = self
                .paths
                .iter()
                .filter(|(_, history)| history.cooldown_until <= now)
                .min_by_key(|(_, history)| history.last_activity())
                .map(|(key, _)| key.clone())
            else {
                return;
            };
            self.paths.remove(&oldest);
        }
        let key = Key {
            host: Cow::Owned(key.host.to_string()),
            leaf: key.leaf,
        };
        self.paths
            .entry(key)
            .or_insert(History {
                first_failure: None,
                cooldown_until: now,
                next_level: 0,
            })
            .record(now);
    }
}

/// Only admission, once-per-session failures and diagnostics access this lock.
#[derive(Default)]
pub(super) struct Fallback(Mutex<Cache>);

impl Fallback {
    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn snapshot(&self) -> QuicFallbackSnapshot {
        let mut cache = self.cache();
        let now = Instant::now();
        let mut snapshot = QuicFallbackSnapshot {
            enabled: true,
            ..cache.counters
        };
        cache.paths.retain(|_, history| {
            if history.cooldown_until > now {
                snapshot.active_cooldowns += 1;
                let remaining = history.cooldown_until - now;
                let millis = remaining.as_nanos().div_ceil(1_000_000) as u64;
                snapshot.max_remaining_ms = snapshot.max_remaining_ms.max(millis);
            }
            now.saturating_duration_since(history.last_activity()) < FORGET_AFTER
        });
        snapshot
    }
}

pub(super) struct Session<'a> {
    fallback: &'a Fallback,
    key: Key<'a>,
    reported: AtomicBool,
}

impl EngineState {
    pub(super) fn quic_session<'a>(
        &'a self,
        route: &Route<'_>,
        flow: &'a domain::FlowTarget,
    ) -> Option<Session<'a>> {
        let fallback = self.quic_fallback.as_ref()?;
        if flow.target.port != 443
            || !matches!(
                route.outbound,
                ProxyOutbound::Hysteria2(_)
                    | ProxyOutbound::Vless {
                        udp: VlessUdpMode::Xudp,
                        ..
                    }
            )
        {
            return None;
        }
        #[cfg(target_os = "linux")]
        if self.shared.isolated_exec {
            return None;
        }
        let host = hostname(flow.quic_host()?)?;
        // The immutable outbound table and cache have the same lifetime. All
        // aliases resolve to one leaf, without retaining arbitrary proxy names.
        let leaf = std::ptr::from_ref(route.outbound).addr();
        Some(Session {
            fallback,
            key: Key { host, leaf },
            reported: AtomicBool::new(false),
        })
    }
}

pub(super) enum Failure {
    Stall,
    UnansweredInitials,
    XudpPeerError,
}

impl Session<'_> {
    pub(super) fn host(&self) -> &str {
        &self.key.host
    }

    pub(super) fn admit(self, datagram: &[u8]) -> xudao_proxy::Result<Option<Self>> {
        if !sniff::is_quic_initial(datagram) {
            return Ok(None);
        }
        if self.suppress_until().is_some() {
            return Err(ProxyError::Rejected);
        }
        Ok(Some(self))
    }

    /// Charge a suppression once at admission. The client can discard retries
    /// with the same connection IDs until this deadline without taking the lock.
    pub(super) fn suppress_until(&self) -> Option<Instant> {
        let mut cache = self.fallback.cache();
        let until = cache.paths.get(&self.key)?.cooldown_until;
        if Instant::now() >= until {
            return None;
        }
        cache.counters.suppressed_initials += 1;
        Some(until)
    }

    pub(super) fn report(&self, failure: Failure) {
        // An unanswered Initial can still receive a late reply and then stall.
        if self.reported.swap(true, Ordering::Relaxed) {
            return;
        }
        let mut cache = self.fallback.cache();
        match failure {
            Failure::Stall => cache.counters.quic_stalls += 1,
            Failure::UnansweredInitials => cache.counters.unanswered_initials += 1,
            Failure::XudpPeerError => cache.counters.xudp_peer_errors += 1,
        }
        cache.record(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    const V1: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
    const V2: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9369-client-initial.bin");

    fn session<'a>(fallback: &'a Fallback, host: &'a str, leaf: usize) -> Session<'a> {
        Session {
            fallback,
            key: Key {
                host: hostname(host).unwrap(),
                leaf,
            },
            reported: AtomicBool::new(false),
        }
    }

    #[test]
    fn only_valid_routing_names_can_be_keys() {
        assert!(matches!(
            hostname("video.test."),
            Some(Cow::Borrowed("video.test"))
        ));
        assert_eq!(hostname("ViDeO.Test.").as_deref(), Some("video.test"));
        for host in [
            "",
            ".",
            "bad..test",
            "bad.test..",
            "-bad.test",
            "bad-.test",
            "bad/path",
            "name@host",
            "bad\ntest",
            "127.0.0.1.",
            "[::1]",
            "::1",
            &"a".repeat(64),
            &"a.".repeat(128),
        ] {
            assert!(hostname(host).is_none(), "{host:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cooldowns_need_fresh_pairs_and_forget_quiet_paths() {
        let cache = Fallback::default();
        let open = || session(&cache, "video.test", 1).admit(V1).unwrap().unwrap();
        open().report(Failure::Stall);
        advance(Duration::from_secs(61)).await;
        for seconds in [60, 300, 900, 900] {
            let first = open();
            first.report(Failure::UnansweredInitials);
            first.report(Failure::Stall);
            assert_eq!(cache.snapshot().active_cooldowns, 0);
            advance(Duration::from_secs(59)).await;
            open().report(Failure::Stall);
            assert_eq!(cache.snapshot().max_remaining_ms, seconds * 1000);
            advance(Duration::from_secs(seconds)).await;
            assert_eq!(cache.snapshot().active_cooldowns, 0);
        }
        assert_eq!(cache.snapshot().quic_stalls, 5);
        assert_eq!(cache.snapshot().unanswered_initials, 4);
        advance(FORGET_AFTER).await;
        // Expire on write even if nobody polled diagnostics during the quiet period.
        open().report(Failure::Stall);
        open().report(Failure::Stall);
        assert_eq!(cache.snapshot().max_remaining_ms, 60_000);
    }

    #[tokio::test(start_paused = true)]
    async fn only_fresh_matching_initials_are_suppressed_and_cannot_extend_a_cooldown() {
        let cache = Fallback::default();
        let attempt = |packet: &[u8]| session(&cache, "Video.Test.", 1).admit(packet);
        let concurrent = attempt(V2).unwrap().unwrap();
        for packet in [V1, V2] {
            session(&cache, "video.test", 1)
                .admit(packet)
                .unwrap()
                .unwrap()
                .report(Failure::Stall);
        }
        advance(Duration::from_secs(12)).await;
        concurrent.report(Failure::UnansweredInitials);
        assert!(
            session(&cache, "other.test", 1)
                .admit(V1)
                .unwrap()
                .is_some()
        );
        assert!(
            session(&cache, "video.test", 2)
                .admit(V1)
                .unwrap()
                .is_some()
        );
        for packet in [V1, V2] {
            assert!(matches!(attempt(packet), Err(ProxyError::Rejected)));
        }
        for packet in [b"ordinary UDP".as_slice(), &V1[..1199], &[0x40; 1200]] {
            assert!(attempt(packet).unwrap().is_none());
        }
        let mut handshake = V1.to_vec();
        handshake[0] = 0xe0;
        assert!(attempt(&handshake).unwrap().is_none());
        assert_eq!(
            cache.snapshot(),
            QuicFallbackSnapshot {
                enabled: true,
                active_cooldowns: 1,
                max_remaining_ms: 48_000,
                quic_stalls: 2,
                unanswered_initials: 1,
                xudp_peer_errors: 0,
                suppressed_initials: 2,
            }
        );
        let last_tick = Duration::from_micros(500);
        advance(Duration::from_secs(48) - last_tick).await;
        assert_eq!(cache.snapshot().max_remaining_ms, 1);
        advance(last_tick).await;
        attempt(V2)
            .unwrap()
            .unwrap()
            .report(Failure::UnansweredInitials);
        assert_eq!(cache.snapshot().active_cooldowns, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn bound_paths_across_leaves_and_preserve_active_deadlines_under_pressure() {
        let cache = Fallback::default();
        let fail = |leaf| session(&cache, "video.test", leaf).report(Failure::Stall);
        for leaf in 0..MAX_PATHS {
            fail(leaf);
            fail(leaf);
        }
        fail(MAX_PATHS);
        assert_eq!(cache.cache().paths.len(), MAX_PATHS);
        assert_eq!(cache.snapshot().active_cooldowns, MAX_PATHS as u64);
        advance(Duration::from_secs(60)).await;
        fail(MAX_PATHS);
        fail(MAX_PATHS);
        assert_eq!(cache.cache().paths.len(), MAX_PATHS);
        assert_eq!(cache.snapshot().active_cooldowns, 1);
        advance(Duration::from_secs(60) + FORGET_AFTER).await;
        assert_eq!(cache.snapshot().max_remaining_ms, 0);
        assert!(cache.cache().paths.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn xudp_peer_errors_count_once_and_pair_with_other_reasons() {
        let cache = Fallback::default();
        let attempt = || session(&cache, "video.test", 7);
        let first = attempt().admit(V1).unwrap().unwrap();
        first.report(Failure::XudpPeerError);
        // First reported reason wins, so a repeated or late symptom is neutral.
        first.report(Failure::XudpPeerError);
        first.report(Failure::Stall);
        assert_eq!(cache.snapshot().xudp_peer_errors, 1);
        assert_eq!(cache.snapshot().active_cooldowns, 0);
        // A distinct session for the same host and leaf completes the pair.
        attempt().report(Failure::UnansweredInitials);
        let snapshot = cache.snapshot();
        assert_eq!(snapshot.active_cooldowns, 1);
        assert_eq!(snapshot.max_remaining_ms, 60_000);
        assert_eq!(
            (snapshot.xudp_peer_errors, snapshot.unanswered_initials),
            (1, 1)
        );
    }
}
