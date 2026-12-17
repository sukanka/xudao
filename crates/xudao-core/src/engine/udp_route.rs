use std::sync::atomic::AtomicI64;

use super::*;
use crate::tracker::UdpQuality;

const COOLDOWN_MS: i64 = 30_000;
const REPLY_MS: i64 = 60_000;
const FAILURE_WINDOW_MS: i64 = 60_000;

/// Monotonic milliseconds since the shared epoch.
pub(super) struct UdpHealth {
    // DNS and DIRECT eligibility retain the v0.2.1 signed, last-writer deadline.
    baseline_until: AtomicI64,
    // Application replies cannot erase a failure from another session.
    last_reply: AtomicI64,
    last_failure: AtomicI64,
    previous_failure: AtomicI64,
}

impl Default for UdpHealth {
    fn default() -> Self {
        Self {
            baseline_until: AtomicI64::new(0),
            last_reply: AtomicI64::new(i64::MIN),
            last_failure: AtomicI64::new(i64::MIN),
            previous_failure: AtomicI64::new(i64::MIN),
        }
    }
}

impl UdpHealth {
    pub(super) fn inherit(&self, previous: &Self) {
        self.baseline_until.store(
            previous.baseline_until.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.last_reply.store(
            previous.last_reply.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.previous_failure.store(
            previous.previous_failure.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.last_failure.store(
            previous.last_failure.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }

    fn record_failure(&self, now: i64, failure: Failure) {
        if matches!(failure, Failure::Setup | Failure::UnansweredInitials) {
            self.baseline_until
                .store(-(now + COOLDOWN_MS), Ordering::Relaxed);
        }
        // Keep the two newest samples even when reports arrive out of order
        // or two different sessions fail in the same millisecond.
        let last = self.last_failure.fetch_max(now, Ordering::Relaxed);
        self.previous_failure
            .fetch_max(last.min(now), Ordering::Relaxed);
    }

    fn repeatedly_failing(&self, now: i64) -> bool {
        self.previous_failure.load(Ordering::Relaxed) > now - FAILURE_WINDOW_MS
            && self.last_failure.load(Ordering::Relaxed) > now - COOLDOWN_MS
    }

    fn baseline(&self, now: i64) -> (Availability, bool) {
        match self.baseline_until.load(Ordering::Relaxed) {
            until if until < -now => (Availability::Cooling, false),
            until => (Availability::Ready, until > now),
        }
    }

    fn status(&self, now: i64) -> (Availability, bool) {
        let failed = self.last_failure.load(Ordering::Relaxed);
        if failed > now - COOLDOWN_MS {
            return (Availability::Cooling, false);
        }
        let replied = self.last_reply.load(Ordering::Relaxed);
        (
            Availability::Ready,
            replied > failed && replied > now - REPLY_MS,
        )
    }
}

enum Failure {
    Setup,
    UnansweredInitials,
    QuicStall,
    Relay,
}

pub(super) struct Feedback<'a> {
    state: &'a EngineState,
    revision: u64,
    pub(super) stalled_selection: OnceLock<Arc<Selections>>,
    health: &'a UdpHealth,
    outbound: &'a str,
    failed: AtomicBool,
    group: &'a str,
    member_depth: usize,
}

impl Feedback<'_> {
    fn quality(&self) -> &UdpQuality {
        &self.state.shared.tracker.udp_quality
    }

    pub(super) fn on_setup_error(&self, error: &ProxyError) {
        // Preserve the original UDP negotiation classifier. EOF on an established
        // control stream is a relay failure, but EOF during setup stays neutral.
        let unavailable = match error {
            ProxyError::Io(error) => xudao_common::net::is_transient_connection_error(error.kind()),
            ProxyError::Tls(_, error) => {
                xudao_common::net::is_transient_connection_error(error.kind())
            }
            ProxyError::Timeout(_) | ProxyError::Unsupported(_) => true,
            _ => false,
        };
        if unavailable {
            self.fail(Failure::Setup);
        }
    }

    fn fail(&self, failure: Failure) {
        let quality = self.quality();
        let counter = match failure {
            Failure::Setup => &quality.setup_failures,
            Failure::UnansweredInitials => &quality.unanswered_initials,
            Failure::QuicStall => &quality.quic_stalls,
            Failure::Relay => &quality.relay_failures,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        // A stall followed by a transport error is still one failed session.
        if !self.failed.swap(true, Ordering::Relaxed) {
            self.health.record_failure(self.state.udp_now(), failure);
        }
    }
}

impl udp::UdpObserver for Feedback<'_> {
    fn on_reply(&self) {
        self.quality().first_replies.fetch_add(1, Ordering::Relaxed);
        let now = self.state.udp_now();
        self.health
            .baseline_until
            .store(now + REPLY_MS, Ordering::Relaxed);
        self.health.last_reply.fetch_max(now, Ordering::Relaxed);
    }

    fn on_quic_stall(&self) {
        self.fail(Failure::QuicStall);
        tracing::debug!(outbound = %self.outbound, "[udp-quic-stall] suspected QUIC stall after a reply, keeping the established UDP session");
    }

    fn on_relay_error(&self, error: &ProxyError) {
        if transient_transport_error(error) {
            self.fail(Failure::Relay);
        }
    }

    fn on_unanswered_initials(&self) -> bool {
        self.fail(Failure::UnansweredInitials);
        // A concurrent flow may have cooled a backup since admission. Re-rank
        // from the first automatic group without consuming a turn or waking probes.
        let selected = self.state.group_selection.load();
        if selected.revision != self.revision {
            return false;
        }
        let Some(group) = self.state.groups.get(self.group) else {
            return false;
        };
        let mut plan = Planner::new(self.state, &selected, 443, RoutePurpose::Application);
        let Some(choice) = plan.choose(self.group, group, self.member_depth, false) else {
            return false;
        };
        let next = choice.candidate;
        next.availability == Availability::Ready
            && next
                .leaf
                .udp
                .as_ref()
                .is_some_and(|other| !std::ptr::eq(other, self.health))
            && self.state.generation_active.try_read().is_ok_and(|active| {
                if !*active || self.state.group_selection.load().revision != self.revision {
                    return false;
                }
                // Pin the validated revision only when handing off a stalled session.
                self.stalled_selection.get_or_init(|| Arc::clone(&selected));
                true
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Availability {
    Unsupported,
    Cooling,
    Ready,
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    via: Option<&'a str>,
    name: &'a str,
    leaf: &'a RuntimeOutbound,
    availability: Availability,
    verified: bool,
}

#[derive(Clone, Copy)]
struct Ranked<'a> {
    candidate: Candidate<'a>,
    alive: bool,
    delay: Option<u32>,
}

impl Ranked<'_> {
    // HTTP-dead but available beats a cooled leaf. Keep unsupported choices
    // last so an all-unsupported group still reports its real protocol error.
    fn priority(self) -> (Availability, bool) {
        (self.candidate.availability, self.alive)
    }

    fn http_delay(self) -> u32 {
        self.delay.unwrap_or(u32::MAX)
    }

    fn prefer_for_url_test(self, other: Self) -> bool {
        if self.candidate.verified != other.candidate.verified {
            return self.candidate.verified;
        }
        if !self.alive {
            return false;
        }
        match (self.delay, other.delay) {
            (Some(delay), Some(current)) => delay < current,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => {
                matches!(
                    self.candidate.leaf.proxy,
                    ProxyOutbound::Hysteria2(_) | ProxyOutbound::Tuic(_)
                ) && !matches!(
                    other.candidate.leaf.proxy,
                    ProxyOutbound::Direct | ProxyOutbound::Hysteria2(_) | ProxyOutbound::Tuic(_)
                )
            }
        }
    }
}

struct Choice<'a> {
    candidate: Candidate<'a>,
    rotation: Option<Rotation>,
}

impl<'a> Choice<'a> {
    fn fixed(candidate: Candidate<'a>) -> Self {
        Self {
            candidate,
            rotation: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferView {
    Ignore,
    Apply,
    /// An application-only failure may have changed the result.
    Affected,
    ProxiesOnly,
}

/// Resolve each nested group once per remaining depth. Only the winning path
/// consumes round-robin slots and contributes names to the connection chain.
struct Planner<'a, 's> {
    state: &'a EngineState,
    selected: &'s Selections,
    now: Option<i64>,
    prefer_backup: bool,
    transfer: TransferView,
    choices: HashMap<(&'a str, usize), Option<Choice<'a>>>,
}

impl EngineState {
    fn udp_now(&self) -> i64 {
        self.shared.udp_epoch.elapsed().as_millis() as i64
    }

    /// Check the actual application UDP winner without activating probes, taking
    /// a rotation, or publishing a preference that could outlive the cooldown.
    pub(super) fn udp_alternative<'a>(
        &self,
        name: &str,
        group: &'a ProxyGroup,
        selected: &Selections,
        member_depth: usize,
        winner: &str,
    ) -> Option<&'a String> {
        #[cfg(target_os = "linux")]
        if self.shared.isolated_exec {
            return None;
        }
        if group.kind != GroupKind::UrlTest
            || group.members.len() < 2
            || selected.fixed(name).is_some()
        {
            return None;
        }
        let (_, leaf) = self.find_runtime(winner)?;
        if matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
            || !leaf.udp.as_ref()?.repeatedly_failing(self.udp_now())
            || !group
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(winner))
        {
            return None;
        }
        let mut plan = Planner::new(self, selected, 443, RoutePurpose::Application);
        let next = plan.choose(name, group, member_depth, false)?.candidate;
        // Native transports open their own sockets even for TCP streams.
        // Actual socket creation still requires per-descriptor approval.
        let path = match next.leaf.proxy {
            ProxyOutbound::Direct | ProxyOutbound::Reject => return None,
            ProxyOutbound::Tuic(_) => SocketPath::Tuic,
            ProxyOutbound::Hysteria2(_) => SocketPath::Hysteria2,
            _ => SocketPath::DialerTcp,
        };
        let health = self.group_health_view(name, group);
        if next.via.is_some()
            || next.availability != Availability::Ready
            || !self.sockets.permits(path)
            || self.outbound_health(next.name, health).0 >= health.max_failed_times
        {
            return None;
        }
        group
            .members
            .iter()
            .find(|member| member.eq_ignore_ascii_case(next.name))
    }

    pub(super) fn resolve_udp_route(
        &self,
        name: &str,
        rule: Option<&Rule>,
        port: u16,
    ) -> Option<Route<'_>> {
        let mut groups = Vec::new();
        let (outbound_name, outbound, udp) =
            self.walk_udp(name, port, RoutePurpose::Application, |group| {
                groups.push(group.to_owned())
            })?;
        Some(Route {
            outbound_name,
            outbound,
            groups,
            rule: rule.map(describe_rule),
            tcp: None,
            udp,
        })
    }

    pub(super) fn walk_udp(
        &self,
        name: &str,
        port: u16,
        purpose: RoutePurpose,
        mut on_group: impl FnMut(&str),
    ) -> Option<(&str, &ProxyOutbound, Option<Feedback<'_>>)> {
        let selected = self.group_selection.load();
        let global = self.implicit_global_member(name, &selected);
        if global.is_some() {
            on_group(GLOBAL);
        }
        // Explicit routes need neither a candidate cache nor passive health.
        let mut target = global.as_deref().unwrap_or(name);
        let mut depth = 0;
        let (name, group) = loop {
            if depth > 16 {
                return None;
            }
            if let Some((name, outbound)) = self.find_outbound(target) {
                self.activate_provider_node(name);
                return Some((name, outbound, None));
            }
            let (name, group) = self.find_group(target)?;
            on_group(name);
            depth += 1;
            if group.kind != GroupKind::Select {
                break (name, group);
            }
            target = selected.member(name, group)?;
        };
        self.activate_group(name);
        let member_depth = depth;
        let mut plan = Planner::new(self, &selected, port, purpose);
        let mut next = plan.choose(name, group, depth, true)?.candidate;
        while let Some(group) = next.via {
            let choice = plan.choices.get(&(group, depth))?.as_ref()?;
            self.activate_group(group);
            if let Some(rotation) = choice.rotation {
                // Charge the winning path once. A concurrent advance must not
                // substitute a leaf that the parent never ranked.
                self.balance_index(group, rotation, true);
            }
            next = choice.candidate;
            on_group(group);
            depth += 1;
        }
        self.activate_provider_node(next.name);
        let udp = next
            .leaf
            .udp
            .as_ref()
            .filter(|_| port == 443)
            .map(|health| Feedback {
                state: self,
                revision: selected.revision,
                stalled_selection: OnceLock::new(),
                health,
                outbound: next.name,
                failed: AtomicBool::new(false),
                group: name,
                member_depth,
            });
        Some((next.name, &next.leaf.proxy, udp))
    }
}

impl<'a, 's> Planner<'a, 's> {
    fn new(
        state: &'a EngineState,
        selected: &'s Selections,
        port: u16,
        purpose: RoutePurpose,
    ) -> Self {
        let application = port == 443 && purpose == RoutePurpose::Application;
        Self {
            state,
            selected,
            now: (port == 443).then(|| state.udp_now()),
            prefer_backup: application,
            transfer: if application {
                TransferView::Apply
            } else {
                TransferView::Ignore
            },
            choices: HashMap::new(),
        }
    }

    fn candidate(&mut self, name: &str, depth: usize) -> Option<Candidate<'a>> {
        if depth > 16 {
            return None;
        }
        if let Some((name, leaf)) = self.state.find_runtime(name) {
            if self.transfer == TransferView::ProxiesOnly
                && matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
            {
                return None;
            }
            let (availability, verified) = match (&leaf.udp, self.now) {
                (None, _) => (Availability::Unsupported, false),
                (Some(health), Some(now)) if self.transfer == TransferView::Ignore => {
                    health.baseline(now)
                }
                (Some(health), Some(now)) => {
                    let status = health.status(now);
                    if self.transfer == TransferView::Apply && status != health.baseline(now) {
                        self.transfer = TransferView::Affected;
                    }
                    status
                }
                _ => (Availability::Ready, false),
            };
            return Some(Candidate {
                via: None,
                name,
                leaf,
                availability,
                verified,
            });
        }
        let (name, group) = self.state.find_group(name)?;
        let key = (name, depth);
        if !self.choices.contains_key(&key) {
            let choice = match group.kind {
                GroupKind::Select => self
                    .selected
                    .member(name, group)
                    .and_then(|member| self.candidate(member, depth + 1))
                    .map(Choice::fixed),
                _ => self.automatic(name, group, depth + 1, false),
            };
            self.choices.insert(key, choice);
        }
        let choice = self.choices.get(&key)?.as_ref()?;
        Some(Candidate {
            via: Some(name),
            ..choice.candidate
        })
    }

    fn choose(
        &mut self,
        name: &str,
        group: &ProxyGroup,
        depth: usize,
        advance: bool,
    ) -> Option<Choice<'a>> {
        let mut choice = self.automatic(name, group, depth, advance)?;
        if self.transfer != TransferView::Affected {
            return Some(choice);
        }
        if matches!(choice.candidate.leaf.proxy, ProxyOutbound::Direct) {
            // Compare the same application route, including its TCP preference.
            // Only exclude DIRECT if transfer evidence displaced a usable proxy.
            let mut baseline = Self {
                transfer: TransferView::Ignore,
                choices: HashMap::new(),
                ..*self
            };
            let original = baseline.automatic(name, group, depth, false)?.candidate;
            if original.availability == Availability::Ready
                && !matches!(
                    original.leaf.proxy,
                    ProxyOutbound::Direct | ProxyOutbound::Reject
                )
            {
                self.transfer = TransferView::ProxiesOnly;
                self.choices.clear();
                choice = self.automatic(name, group, depth, false)?;
            }
        }
        if advance && let Some(rotation) = choice.rotation {
            self.state.balance_index(name, rotation, true);
        }
        Some(choice)
    }

    fn automatic(
        &mut self,
        name: &str,
        group: &ProxyGroup,
        depth: usize,
        advance: bool,
    ) -> Option<Choice<'a>> {
        let health = self.state.group_health_view(name, group);
        let url_test = group.kind == GroupKind::UrlTest;
        let manual = self.selected.preference(name, group);
        let preferred = if self.prefer_backup && (url_test || group.kind == GroupKind::Fallback) {
            manual.or_else(|| tcp::preferred(group, health, self.selected))
        } else {
            manual
        };
        let mut use_http_choice = url_test;
        if let Some(member) = preferred
            && let Some(candidate) = self.candidate(member, depth)
            && self.state.outbound_health(candidate.name, health).0 < health.max_failed_times
        {
            if candidate.availability == Availability::Ready {
                return Some(Choice::fixed(candidate));
            }
            // A live TCP backup replaces the HTTP winner even when UDP needs an alternative.
            if manual.is_none() {
                use_http_choice = false;
            }
        }
        let selected = if use_http_choice {
            self.state.shared.health.selected(name)
        } else {
            None
        };
        let tcp_affinity = use_http_choice && self.now.is_some();
        let mut current = None;
        let mut fastest_http: Option<Ranked<'a>> = None;
        let mut best: Option<Ranked<'a>> = None;
        let mut pool = Vec::new();
        for member in &group.members {
            let Some(candidate) = self.candidate(member, depth) else {
                continue;
            };
            // Even a cooling or TCP-only leaf can win the implicit HTTP choice.
            // In that case the UDP alternatives still use their usual ranking.
            if !tcp_affinity
                && best.is_some_and(|b| candidate.availability < b.candidate.availability)
            {
                continue;
            }
            let (failures, delay) = self.state.outbound_health(candidate.name, health);
            let rank = Ranked {
                candidate,
                alive: failures < health.max_failed_times,
                delay,
            };
            let saved = selected
                .as_ref()
                .is_some_and(|s| s.eq_ignore_ascii_case(member));
            // Only HTTP refreshes reconsider the saved TCP choice against tolerance.
            if (group.kind == GroupKind::Fallback || (tcp_affinity && saved))
                && rank.priority() == (Availability::Ready, true)
            {
                return Some(Choice::fixed(candidate));
            }
            if saved {
                current = Some(rank);
            }
            if tcp_affinity
                && rank.alive
                && fastest_http.is_none_or(|previous| rank.http_delay() < previous.http_delay())
            {
                fastest_http = Some(rank);
            }
            match best {
                Some(previous) if rank.priority() < previous.priority() => continue,
                Some(previous) if rank.priority() == previous.priority() => {
                    if url_test && rank.prefer_for_url_test(previous) {
                        best = Some(rank);
                    }
                }
                _ => {
                    best = Some(rank);
                    pool.clear();
                }
            }
            if group.kind == GroupKind::LoadBalance {
                pool.push(candidate);
            }
        }
        let best = best?;
        // TCP recomputes its choice when the saved member is missing or HTTP-dead.
        if tcp_affinity && current.is_none_or(|saved| !saved.alive) {
            let ready =
                fastest_http.filter(|rank| rank.candidate.availability == Availability::Ready);
            return Some(Choice::fixed(ready.unwrap_or(best).candidate));
        }
        if !pool.is_empty() {
            // Sharing a cursor across different pool sizes can starve members
            // when TCP and UDP alternate. Preserve the usual diagnostic turn
            // when every leaf is unsupported.
            let rotation = if pool.len() < group.members.len()
                && best.candidate.availability != Availability::Unsupported
            {
                Rotation::FilteredUdp
            } else {
                Rotation::Shared
            };
            // Defer only a possible DIRECT comparison. Ordinary top-level
            // pools still reserve their turn with a single atomic increment.
            let compare = self.transfer == TransferView::Affected
                && pool
                    .iter()
                    .any(|candidate| matches!(candidate.leaf.proxy, ProxyOutbound::Direct));
            let reserve = advance && !compare;
            let index = self.state.balance_index(name, rotation, reserve);
            return Some(Choice {
                candidate: pool[index % pool.len()],
                rotation: (!reserve).then_some(rotation),
            });
        }
        if let Some(current) = current
            && current.priority() == best.priority()
            && current.candidate.verified == best.candidate.verified
            && let (Some(delay), Some(fastest)) = (current.delay, best.delay)
            && u64::from(delay.saturating_sub(fastest))
                <= group.tolerance_ms.unwrap_or(DEFAULT_HEALTH_TOLERANCE_MS)
        {
            return Some(Choice::fixed(current.candidate));
        }
        Some(Choice::fixed(best.candidate))
    }
}
