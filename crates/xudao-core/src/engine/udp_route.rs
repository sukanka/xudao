use std::sync::atomic::AtomicI64;

use super::*;
use crate::tracker::UdpQuality;
use xudao_config::LoadBalanceStrategy;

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

    /// A still-recent signed reply that a later failure superseded, with a
    /// consistent signed deadline. Missing, tied or updated evidence keeps the
    /// original ordering.
    fn superseded_reply(&self, now: i64) -> bool {
        let replied = self.last_reply.load(Ordering::Relaxed);
        let failed = self.last_failure.load(Ordering::Relaxed);
        replied > now - REPLY_MS
            && replied < failed
            && failed <= now - COOLDOWN_MS
            && self.baseline_until.load(Ordering::Relaxed) == replied + REPLY_MS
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
    pub(super) keys: Option<balance::Keys>,
    revision: u64,
    pub(super) stalled_selection: OnceLock<Arc<Selections>>,
    health: &'a UdpHealth,
    failed: AtomicBool,
    group: &'a str,
    member_depth: usize,
}

impl Feedback<'_> {
    fn quality(&self) -> &UdpQuality {
        &self.state.shared.tracker.udp_quality
    }

    pub(super) fn on_setup_error(&self, error: &ProxyError) {
        #[cfg(target_os = "linux")]
        {
            // Local egress policy rejection, not a remote failure with the same kind.
            if let ProxyError::Io(error) = error
                && xudao_common::net::is_local_egress_error(error)
            {
                return;
            }
        }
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
    }

    fn on_relay_error(&self, error: &ProxyError) {
        // A known XUDP peer error counts as an application UDP/443 relay failure.
        if matches!(error, ProxyError::XudpPeerError) || transient_transport_error(error) {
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
        // Eligibility only: keep the unmodified application order so the next
        // client datagram, not this check, may use the stale-reply correction.
        let mut plan = Planner::new(
            self.state,
            &selected,
            443,
            RoutePurpose::Application,
            false,
            true,
            self.keys,
        );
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
    /// The HTTP reference for aligning application TCP with this group.
    http: Option<u32>,
}

impl Ranked<'_> {
    // HTTP-dead but available beats a cooled leaf. Keep unsupported choices
    // last so an all-unsupported group still reports its real protocol error.
    fn priority(self) -> (Availability, bool) {
        (self.candidate.availability, self.alive)
    }

    fn http_delay(self) -> u32 {
        self.http.unwrap_or(u32::MAX)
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
    /// Sticky decision held until the walked route is final.
    sticky: Option<StickyPick>,
}

/// One fresh sticky election that the committed path may publish.
#[derive(Clone, Copy)]
struct StickyPick {
    key: u64,
    member: usize,
}

impl<'a> Choice<'a> {
    fn fixed(candidate: Candidate<'a>) -> Self {
        Self {
            candidate,
            rotation: None,
            sticky: None,
        }
    }
}

/// Resolve each nested group once per remaining depth and pass. The baseline
/// owns rotation slots. Only the routed path contributes names to the chain.
struct Planner<'a, 's> {
    state: &'a EngineState,
    selected: &'s Selections,
    now: Option<i64>,
    application_443: bool,
    enforce_udp_disabled: bool,
    proxies_only: bool,
    /// Whether a superseded application reply may lose its ordering bonus in
    /// the scoped first application UDP/443 baseline.
    stale_reply_assist: bool,
    choices: HashMap<(&'a str, usize), Option<Choice<'a>>>,
    /// Balance keys of the admitted application flow, including its retries.
    keys: Option<balance::Keys>,
}

impl EngineState {
    fn udp_now(&self) -> i64 {
        self.shared.udp_epoch.elapsed().as_millis() as i64
    }

    /// Read-only check for the condition that lets application UDP alignment
    /// prefer another leaf. The planner is not run and no UDP state is modified.
    pub(super) fn udp_alignment_conflict(&self, name: &str) -> bool {
        self.find_runtime(name).is_some_and(|(_, leaf)| {
            !matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
                && leaf
                    .udp
                    .as_ref()
                    .is_some_and(|health| health.repeatedly_failing(self.udp_now()))
        })
    }

    /// Whether a live TCP confirmation recorded after the winner's latest UDP
    /// failure keeps that winner for a new first hop instead of aligning it to
    /// the exact leaf it failed over from. The planner has already proposed a
    /// qualified direct candidate; this only vetoes the alignment for the first
    /// ordinary unpinned direct-proxy application decision.
    fn confirmed_peer_supersedes_alignment(
        &self,
        name: &str,
        group: &ProxyGroup,
        selected: &Selections,
        winner: &str,
        planned: &Candidate<'_>,
        health: HealthView<'_>,
    ) -> bool {
        let Some(plan) = health.group else {
            return false;
        };
        if !self.ordinary_daemon()
            || !plan.scoped_backup
            || selected.fixed(name).is_some()
            || planned.verified
        {
            return false;
        }
        let Some(preference) = plan.tcp_preference.load_full() else {
            return false;
        };
        if !preference
            .active_member(self, group, health, selected)
            .is_some_and(|active| active.eq_ignore_ascii_case(winner))
        {
            return false;
        }
        let Some((winner_name, winner_leaf)) = self.find_runtime(winner) else {
            return false;
        };
        if winner_name.eq_ignore_ascii_case(planned.name) {
            return false;
        }
        let (failures, delay) = self
            .outbound_observations(winner_name, health)
            .status(winner_name);
        if failures != 0 || !delay.is_some_and(|delay| delay > 0) {
            return false;
        }
        let Some(udp) = winner_leaf.udp.as_ref() else {
            return false;
        };
        let now = self.udp_now();
        if !udp.repeatedly_failing(now) {
            return false;
        }
        let last_failure = udp.last_failure.load(Ordering::Relaxed);
        let Some(failed) =
            preference.confirmed_recent_failure(group, winner, self.shared.udp_epoch, last_failure)
        else {
            return false;
        };
        let Some((failed_name, _)) = self.find_outbound(failed) else {
            return false;
        };
        if !failed_name.eq_ignore_ascii_case(planned.name) {
            return false;
        }
        let Some(peer) = planned.leaf.udp.as_ref() else {
            return false;
        };
        if peer.baseline(now).1 || peer.status(now) != (Availability::Ready, false) {
            return false;
        }
        // Final concurrency boundary: the compared confirmation must still occupy
        // the slot and no newer UDP failure may have superseded its timestamp.
        if udp.last_failure.load(Ordering::Relaxed) != last_failure {
            return false;
        }
        let Some(current) = plan.tcp_preference.load_full() else {
            return false;
        };
        if !Arc::ptr_eq(&preference, &current) {
            return false;
        }
        self.secondary_generation_current(selected)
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
        if group.kind != GroupKind::UrlTest || group.disable_udp || group.members.len() < 2 {
            return None;
        }
        let (_, leaf) = self.find_runtime(winner)?;
        if matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
            || !leaf.udp.as_ref()?.repeatedly_failing(self.udp_now())
            || self.live_preference(name, group, selected).is_some()
            || !group
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(winner))
        {
            return None;
        }
        let mut plan = Planner::new(
            self,
            selected,
            443,
            RoutePurpose::Application,
            true,
            self.has_udp_disabled,
            None,
        );
        let next = plan.choose(name, group, member_depth, false)?.candidate;
        let health = self.group_health_view(name, group);
        if next.via.is_some()
            || next.availability != Availability::Ready
            || !self.permits_tcp_alternative(&next.leaf.proxy)
            || self.outbound_health(next.name, health).0 >= health.max_failed_times
        {
            return None;
        }
        // Keep the just-confirmed winner for a new first hop when its UDP faults
        // predate the confirmation and the peer has no positive UDP evidence.
        // Actual UDP selection is unchanged.
        if self.confirmed_peer_supersedes_alignment(name, group, selected, winner, &next, health) {
            return None;
        }
        group
            .members
            .iter()
            .find(|member| member.eq_ignore_ascii_case(next.name))
    }

    #[cfg(test)]
    pub(super) fn resolve_udp_route(
        &self,
        name: &str,
        rule: Option<&Rule>,
        port: u16,
    ) -> Option<Route<'_>> {
        self.resolve_udp_route_keyed(name, rule, port, None)
    }

    pub(super) fn resolve_udp_route_keyed(
        &self,
        name: &str,
        rule: Option<&Rule>,
        port: u16,
        keys: Option<balance::Keys>,
    ) -> Option<Route<'_>> {
        self.resolve_udp_route_if(name, rule, port, keys, |_| Some(()))
    }

    pub(super) fn resolve_udp_route_if(
        &self,
        name: &str,
        rule: Option<&Rule>,
        port: u16,
        keys: Option<balance::Keys>,
        validate: impl FnMut(&str) -> Option<()>,
    ) -> Option<Route<'_>> {
        let mut groups = Vec::new();
        let (outbound_name, outbound, udp) = self.walk_udp_keyed(
            name,
            port,
            RoutePurpose::Application,
            keys,
            validate,
            |group| groups.push(group.to_owned()),
        )?;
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
        on_group: impl FnMut(&str),
    ) -> Option<(&str, &ProxyOutbound, Option<Feedback<'_>>)> {
        self.walk_udp_keyed(name, port, purpose, None, |_| Some(()), on_group)
    }

    pub(super) fn walk_udp_keyed<'a>(
        &'a self,
        name: &str,
        port: u16,
        purpose: RoutePurpose,
        keys: Option<balance::Keys>,
        validate: impl FnMut(&str) -> Option<()>,
        on_group: impl FnMut(&'a str),
    ) -> Option<(&'a str, &'a ProxyOutbound, Option<Feedback<'a>>)> {
        self.admit_route(keys, on_group, |observe| {
            self.walk_udp_inner(name, port, purpose, keys, validate, observe)
        })
    }

    fn walk_udp_inner<'a>(
        &'a self,
        name: &str,
        port: u16,
        purpose: RoutePurpose,
        keys: Option<balance::Keys>,
        mut validate: impl FnMut(&str) -> Option<()>,
        on_group: &mut dyn FnMut(&'a str),
    ) -> Option<(&'a str, &'a ProxyOutbound, Option<Feedback<'a>>)> {
        let selected = self.group_selection.load();
        let enforce_udp_disabled = self.has_udp_disabled && purpose == RoutePurpose::Application;
        let global = self.implicit_global_member(name, &selected);
        if global.is_some() {
            validate(GLOBAL)?;
            on_group(GLOBAL);
        }
        // Explicit routes need neither a candidate cache nor passive health.
        let mut target = global.as_deref().unwrap_or(name);
        if enforce_udp_disabled && !self.udp_subtree_eligible(target, &selected) {
            return None;
        }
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
            validate(name)?;
            on_group(name);
            depth += 1;
            if group.kind != GroupKind::Select {
                break (name, group);
            }
            target = selected.member(name, group)?;
        };
        self.activate_group(name);
        let member_depth = depth;
        let mut plan = Planner::new(
            self,
            &selected,
            port,
            purpose,
            true,
            enforce_udp_disabled,
            keys,
        );
        let chosen = plan.choose(name, group, depth, true)?;
        let next = chosen.candidate;
        let mut commits = Vec::new();
        if let Some(sticky) = chosen.sticky {
            commits.push(balance::StickyCommit {
                group: name.to_owned(),
                key: sticky.key,
                member: sticky.member,
            });
        }
        plan.follow(next, depth, &mut commits, |group| {
            validate(group)?;
            self.activate_group(group);
            on_group(group);
            Some(())
        })?;
        // Only the final admitted path owns pins.
        for commit in commits {
            self.commit_sticky(commit);
        }
        self.activate_provider_node(next.name);
        let udp = next
            .leaf
            .udp
            .as_ref()
            .filter(|_| plan.application_443)
            .map(|health| Feedback {
                state: self,
                keys,
                revision: selected.revision,
                stalled_selection: OnceLock::new(),
                health,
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
        stale_reply_assist: bool,
        enforce_udp_disabled: bool,
        keys: Option<balance::Keys>,
    ) -> Self {
        Self {
            state,
            selected,
            now: (port == 443).then(|| state.udp_now()),
            application_443: port == 443 && purpose == RoutePurpose::Application,
            enforce_udp_disabled,
            proxies_only: false,
            stale_reply_assist,
            choices: HashMap::new(),
            keys,
        }
    }

    fn candidate(&mut self, name: &str, depth: usize) -> Option<Candidate<'a>> {
        if depth > 16 {
            return None;
        }
        if let Some((name, leaf)) = self.state.find_runtime(name) {
            if self.enforce_udp_disabled && self.state.config.isolated_udp_disabled.contains(name) {
                return None;
            }
            if self.proxies_only
                && matches!(leaf.proxy, ProxyOutbound::Direct | ProxyOutbound::Reject)
            {
                return None;
            }
            let (availability, verified) = match (&leaf.udp, self.now) {
                (None, _) => (Availability::Unsupported, false),
                (Some(health), Some(now)) if self.proxies_only => health.status(now),
                (Some(health), Some(now)) => health.baseline(now),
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
        if self.enforce_udp_disabled && group.disable_udp {
            return None;
        }
        let key = (name, depth);
        if !self.choices.contains_key(&key) {
            let choice = match group.kind {
                GroupKind::Select => self
                    .selected
                    .member(name, group)
                    .and_then(|member| self.candidate(member, depth + 1))
                    .map(Choice::fixed),
                _ => self.automatic(name, group, depth + 1, false, false, None),
            };
            self.choices.insert(key, choice);
        }
        let choice = self.choices.get(&key)?.as_ref()?;
        Some(Candidate {
            via: Some(name),
            ..choice.candidate
        })
    }

    /// Charge nested baseline pools once, retaining the leaf the parent ranked
    /// even if another flow has advanced a cursor since the preview.
    fn follow(
        &self,
        mut candidate: Candidate<'a>,
        mut depth: usize,
        commits: &mut Vec<balance::StickyCommit>,
        mut on_group: impl FnMut(&'a str) -> Option<()>,
    ) -> Option<()> {
        while let Some(group) = candidate.via {
            let choice = self.choices.get(&(group, depth))?.as_ref()?;
            on_group(group)?;
            if let Some(rotation) = choice.rotation {
                self.state.balance_index(group, rotation, true);
            }
            if let Some(sticky) = choice.sticky {
                commits.push(balance::StickyCommit {
                    group: group.to_owned(),
                    key: sticky.key,
                    member: sticky.member,
                });
            }
            candidate = choice.candidate;
            depth += 1;
        }
        Some(())
    }

    /// Read-only sticky choice over the eligible pool. A live pin that still
    /// names a configured member wins; otherwise the deterministic seeded
    /// member is reported as fresh so the committed walk can publish it. A pin
    /// that is merely ineligible for this flow is retained, never rewritten.
    fn sticky_candidate(
        &self,
        name: &str,
        key: u64,
        group: &ProxyGroup,
        pool_members: &[usize],
        pool: &[Candidate<'a>],
    ) -> Option<(Candidate<'a>, Option<StickyPick>)> {
        if pool.is_empty() {
            return None;
        }
        let seeded = balance::jump_hash(key, pool.len());
        let pinned = balance::with_pins(&self.state.shared, name, |pins| {
            let member = pins.live(key, self.state.balance_generation)?;
            Some(
                pool_members
                    .iter()
                    .position(|index| group.members[*index].eq_ignore_ascii_case(member)),
            )
        })
        .flatten();
        match pinned {
            Some(Some(position)) => Some((pool.get(position).copied()?, None)),
            // A configured pin that is ineligible for this flow stays pinned;
            // this flow uses the seeded member without rewriting it.
            Some(None) => Some((pool.get(seeded).copied()?, None)),
            None => Some((
                pool.get(seeded).copied()?,
                Some(StickyPick {
                    key,
                    member: pool_members[seeded],
                }),
            )),
        }
    }

    fn choose(
        &mut self,
        name: &str,
        group: &ProxyGroup,
        depth: usize,
        advance: bool,
    ) -> Option<Choice<'a>> {
        // Reserve the original turn before applying application feedback. A
        // smaller pool must never determine whether this is a DIRECT turn.
        let mut assisted = None;
        let mut baseline =
            self.automatic(name, group, depth, advance, true, Some(&mut assisted))?;
        let winner = &mut baseline.candidate;
        if !self.application_443
            || winner.availability != Availability::Ready
            || matches!(
                winner.leaf.proxy,
                ProxyOutbound::Direct | ProxyOutbound::Reject
            )
        {
            return Some(baseline);
        }
        // The original winner alone decides the replacement pass; the assisted
        // alternative is applied only after that decision.
        let now = self.now?;
        let winner_status = winner.leaf.udp.as_ref()?.status(now);
        if winner_status.0 != Availability::Cooling {
            if let Some(candidate) = assisted
                && winner_status == (Availability::Ready, false)
                && winner
                    .leaf
                    .udp
                    .as_ref()
                    .is_some_and(|health| health.superseded_reply(now))
                && candidate
                    .leaf
                    .udp
                    .as_ref()
                    .is_some_and(|health| health.status(now).0 == Availability::Ready)
                && self.state.permits_tcp_alternative(&candidate.leaf.proxy)
            {
                return Some(Choice::fixed(candidate));
            }
            return Some(baseline);
        }
        // Without a usable proxy sibling keep this leaf, but do not advertise
        // it as a viable target for Initial retirement or TCP alignment.
        winner.availability = Availability::Cooling;
        winner.verified = false;
        let mut proxies = Self {
            proxies_only: true,
            choices: HashMap::new(),
            ..*self
        };
        let Some(alternative) = proxies
            .automatic(name, group, depth, false, true, None)
            .filter(|choice| choice.candidate.availability == Availability::Ready)
        else {
            return Some(baseline);
        };
        if advance {
            // Nested turns belong to the baseline path even when the replacement
            // takes a different branch. The proxy-only pass never consumes turns.
            self.follow(*winner, depth, &mut Vec::new(), |_| Some(()))?;
        }
        *self = proxies;
        Some(alternative)
    }

    fn automatic(
        &mut self,
        name: &str,
        group: &ProxyGroup,
        depth: usize,
        advance: bool,
        first: bool,
        assisted: Option<&mut Option<Candidate<'a>>>,
    ) -> Option<Choice<'a>> {
        let health = self.state.group_health_view(name, group);
        let url_test = group.kind == GroupKind::UrlTest;
        let backup = if self.application_443 && (url_test || group.kind == GroupKind::Fallback) {
            tcp::preferred(self.state, group, health, self.selected).filter(|_| {
                self.state
                    .live_preference(name, group, self.selected)
                    .is_none()
            })
        } else {
            None
        };
        let preferred = backup.or_else(|| self.selected.preference(name, group));
        // The provisional TCP reference for a fresh application flow reuses the
        // HTTP ranking median when no pin, confirmed backup or live saved winner
        // decides this first automatic group.
        let short_median = first
            && self.application_443
            && !self.proxies_only
            && preferred.is_none()
            && self.state.ordinary_daemon()
            && health.group.is_some_and(|plan| plan.scoped_backup);
        let mut use_http_choice = url_test;
        if let Some(member) = preferred
            && let Some(candidate) = self.candidate(member, depth)
            && self.state.outbound_health(candidate.name, health).0 < health.max_failed_times
        {
            if candidate.availability == Availability::Ready {
                return Some(Choice::fixed(candidate));
            }
            // A live TCP backup replaces the HTTP winner even when UDP needs an alternative.
            if backup.is_some() {
                use_http_choice = false;
            }
        }
        let selected = if use_http_choice {
            self.state.shared.health.selected(name)
        } else {
            None
        };
        let tcp_affinity = use_http_choice && self.now.is_some();
        // The stale-reply correction only applies to a saved winner in the
        // scoped first application pass; it never changes eligibility.
        let assist = self.stale_reply_assist && short_median && selected.is_some();
        let mut best_raw: Option<Ranked<'a>> = None;
        let mut signed_verified = 0u8;
        let mut current = None;
        let mut fastest_http: Option<Ranked<'a>> = None;
        let mut best: Option<Ranked<'a>> = None;
        let mut pool = Vec::new();
        let mut pool_members = Vec::new();
        let mut saved_blocked = false;
        for (member_index, member) in group.members.iter().enumerate() {
            let Some(candidate) = self.candidate(member, depth) else {
                if self.enforce_udp_disabled
                    && selected
                        .as_ref()
                        .is_some_and(|saved| saved.eq_ignore_ascii_case(member))
                    && !self.state.udp_subtree_eligible(member, self.selected)
                {
                    saved_blocked = true;
                }
                continue;
            };
            // Even a cooling or TCP-only leaf can win the implicit HTTP choice.
            // In that case the UDP alternatives still use their usual ranking.
            if !tcp_affinity
                && best.is_some_and(|b| candidate.availability < b.candidate.availability)
            {
                continue;
            }
            let (failures, delay, http) = if short_median {
                self.state
                    .outbound_observations(candidate.name, health)
                    .routing_status(candidate.name)
            } else {
                let (failures, delay) = self.state.outbound_health(candidate.name, health);
                (failures, delay, delay)
            };
            let rank = Ranked {
                candidate,
                alive: failures < health.max_failed_times,
                delay,
                http,
            };
            if assist
                && rank.candidate.availability == Availability::Ready
                && rank.alive
                && rank.delay.is_some_and(|delay| delay > 0)
                && best_raw.is_none_or(|previous| rank.delay < previous.delay)
            {
                best_raw = Some(rank);
            }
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
                    if assist && rank.candidate.verified {
                        signed_verified = (signed_verified + 1).min(2);
                    }
                    if url_test && rank.prefer_for_url_test(previous) {
                        best = Some(rank);
                    }
                }
                _ => {
                    best = Some(rank);
                    if assist {
                        signed_verified = u8::from(rank.candidate.verified);
                    }
                    pool.clear();
                    pool_members.clear();
                }
            }
            if group.kind == GroupKind::LoadBalance {
                pool.push(candidate);
                pool_members.push(member_index);
            }
        }
        let best = best?;
        // TCP recomputes its choice when the saved member is missing or HTTP-dead.
        if tcp_affinity && !saved_blocked && current.is_none_or(|saved| !saved.alive) {
            let ready =
                fastest_http.filter(|rank| rank.candidate.availability == Availability::Ready);
            return Some(Choice::fixed(ready.unwrap_or(best).candidate));
        }
        if !pool.is_empty() {
            if let Some(key) = self
                .keys
                .and_then(|keys| keys.hash(group.strategy, group.hash_key))
            {
                let chosen = match group.strategy {
                    LoadBalanceStrategy::ConsistentHashing => {
                        // Buckets follow the configured membership, so a member
                        // missing from the eligible pool moves to its neighbour.
                        let first = balance::jump_hash(key, group.members.len());
                        let mut chosen = None;
                        for attempt in 0..balance::HASH_ATTEMPTS {
                            let member = (first + attempt) % group.members.len();
                            if let Some(position) =
                                pool_members.iter().position(|index| *index == member)
                            {
                                chosen = Some(pool[position]);
                                break;
                            }
                        }
                        chosen
                            .or_else(|| pool.first().copied())
                            .map(|candidate| (candidate, None))
                    }
                    LoadBalanceStrategy::StickySessions => {
                        self.sticky_candidate(name, key, group, &pool_members, &pool)
                    }
                    LoadBalanceStrategy::RoundRobin => None,
                };
                if let Some((candidate, sticky)) = chosen {
                    return Some(Choice {
                        candidate,
                        rotation: None,
                        sticky,
                    });
                }
            }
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
            let index = self.state.balance_index(name, rotation, advance);
            return Some(Choice {
                candidate: pool[index % pool.len()],
                rotation: (!self.proxies_only).then_some(rotation),
                sticky: None,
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
        // The original winner is always returned here. A superseded application
        // reply may offer an alternative only through the caller's stack-local
        // option, so the winner's application cooldown still decides the
        // replacement pass.
        if let Some(out) = assisted
            && assist
            && signed_verified == 1
            && best.candidate.verified
            && best.candidate.availability == Availability::Ready
            && best.alive
            && best.delay.is_some_and(|delay| delay > 0)
            && let Some(current) = current
            && current.alive
            && current.candidate.availability == Availability::Cooling
            && let Some(raw) = best_raw
            && raw.candidate.name != best.candidate.name
        {
            *out = Some(raw.candidate);
        }
        Some(Choice::fixed(best.candidate))
    }
}
