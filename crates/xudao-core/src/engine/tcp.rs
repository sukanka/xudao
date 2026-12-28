use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xudao_proxy::AsyncStream;

use super::*;
use crate::tracker::TrackedConnection;

const STALL: Duration = Duration::from_secs(5);
const FAILED_PRIMARY_WINDOW: Duration = Duration::from_secs(30);
const PREFERENCE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(super) struct Preference {
    member: usize,
    failed_member: usize,
    revision: u64,
    confirmed_at: Instant,
}

impl Preference {
    pub(super) fn active_member<'g>(
        &self,
        state: &EngineState,
        group: &'g ProxyGroup,
        health: HealthView<'_>,
        selected: &Selections,
    ) -> Option<&'g String> {
        let plan = health.group?;
        if self.confirmed_at.elapsed() >= PREFERENCE_TTL
            || self.revision != plan.backup_revision(&group.name, selected)
        {
            return None;
        }
        let member = group.members.get(self.member)?;
        if plan.scoped_backup {
            let (name, outbound) = state.find_outbound(member)?;
            if !state.permits_tcp_alternative(outbound)
                || state.outbound_health(name, health).0 >= health.max_failed_times
            {
                return None;
            }
        }
        Some(member)
    }

    fn recent_failure<'a>(&self, group: &'a ProxyGroup, primary: &str) -> Option<&'a str> {
        let preferred = group.members.get(self.member)?;
        if self.confirmed_at.elapsed() >= FAILED_PRIMARY_WINDOW
            || !preferred.eq_ignore_ascii_case(primary)
        {
            return None;
        }
        Some(group.members.get(self.failed_member)?.as_str())
    }

    /// The exact recent failed peer this confirmation still avoids, but only
    /// when the confirmation was recorded strictly after the leaf's latest UDP
    /// failure on the shared monotonic UDP epoch in whole milliseconds. Equal,
    /// missing or newer-failure evidence keeps the original behavior.
    pub(super) fn confirmed_recent_failure<'a>(
        &self,
        group: &'a ProxyGroup,
        primary: &str,
        udp_epoch: Instant,
        last_failure_ms: i64,
    ) -> Option<&'a str> {
        let confirmed_ms = i64::try_from(
            self.confirmed_at
                .saturating_duration_since(udp_epoch)
                .as_millis(),
        )
        .ok()?;
        if last_failure_ms < 0 || confirmed_ms <= last_failure_ms {
            return None;
        }
        self.recent_failure(group, primary)
    }
}

/// Use the configured spelling for the dashboard. Both routing paths still
/// check HTTP health, and UDP checks capability and cooldown as well.
pub(super) fn preferred<'a>(
    state: &EngineState,
    group: &'a ProxyGroup,
    health: HealthView<'_>,
    selected: &Selections,
) -> Option<&'a String> {
    let preference = health.group?.tcp_preference.load();
    preference
        .as_ref()?
        .active_member(state, group, health, selected)
}

impl EngineState {
    /// The ordinary daemon owns configured inbounds; embedded servers reject
    /// them, and isolated execution keeps its own setup path.
    pub(super) fn ordinary_daemon(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            !self.config.inbounds.is_empty() && !self.shared.isolated_exec
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(super) fn permits_tcp_alternative(&self, outbound: &ProxyOutbound) -> bool {
        // Native transports open their own sockets even for TCP streams.
        // Actual socket creation still requires per-descriptor approval.
        let path = match outbound {
            ProxyOutbound::Direct | ProxyOutbound::Reject => return false,
            ProxyOutbound::Tuic(_) => SocketPath::Tuic,
            ProxyOutbound::Hysteria2(_) => SocketPath::Hysteria2,
            _ => SocketPath::DialerTcp,
        };
        self.sockets.permits(path)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Retry<'a> {
    state: &'a EngineState,
    name: &'a str,
    group: &'a ProxyGroup,
    revision: u64,
}

pub(super) struct Backup<'a> {
    pub(super) name: &'a str,
    pub(super) outbound: &'a ProxyOutbound,
    member: usize,
    failed_member: usize,
    previous: Option<Arc<Preference>>,
    reused: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum RetryRank {
    Measured(u32),
    RecentFailure,
    Unmeasured,
}

impl<'a> Retry<'a> {
    pub(super) fn capture(
        state: &'a EngineState,
        groups: &[String],
        outbound: &ProxyOutbound,
        selected: &Selections,
    ) -> Option<Self> {
        #[cfg(target_os = "linux")]
        if state.shared.isolated_exec {
            return None;
        }
        let (last, outer) = groups.split_last()?;
        let (name, group) = state.groups.get_key_value(last)?;
        if !matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback)
            || group.members.len() < 2
            || matches!(outbound, ProxyOutbound::Direct | ProxyOutbound::Reject)
            || !outer.iter().all(|name| {
                state
                    .groups
                    .get(name)
                    .is_some_and(|g| g.kind == GroupKind::Select)
            })
            || state.live_preference(name, group, selected).is_some()
        {
            return None;
        }
        Some(Self {
            state,
            name,
            group,
            revision: selected.revision,
        })
    }

    fn current(&self) -> Option<std::sync::RwLockReadGuard<'a, bool>> {
        let active = self.state.generation_active.try_read().ok()?;
        let selected = self.state.group_selection.load();
        if !*active || selected.revision != self.revision {
            return None;
        }
        // The pin can recover during setup without a selector edit.
        self.state
            .live_preference(self.name, self.group, &selected)
            .is_none()
            .then_some(active)
    }

    /// The single allowed retry after a real first-hop failure. Only here may a
    /// measured runner-up replace an original retry whose canonical definition
    /// duplicates the failed first hop.
    fn backup(&self, primary: &str) -> Option<Backup<'a>> {
        self.ranked_backup(primary, true)
    }

    /// One ranking pass. `distinct` is false only for the silent Hysteria2
    /// guard, which must keep the original order.
    fn ranked_backup(&self, primary: &str, distinct: bool) -> Option<Backup<'a>> {
        // A saved HTTP winner can outlive changes to the group in another snapshot.
        let failed_member = self
            .group
            .members
            .iter()
            .position(|member| member.eq_ignore_ascii_case(primary))?;
        let health = self.state.group_health_view(self.name, self.group);
        let previous = health.group?.tcp_preference.load_full();
        // Do not descend into child groups, wake their probes or advance a cursor.
        let candidate = |member: usize| {
            let (name, outbound) = self.state.find_outbound(self.group.members.get(member)?)?;
            if name.eq_ignore_ascii_case(primary) || !self.state.permits_tcp_alternative(outbound) {
                return None;
            }
            let observations = self.state.outbound_observations(name, health);
            let delay = match self.group.kind {
                GroupKind::UrlTest => observations.url_test_delay(name),
                _ => None,
            };
            // A ranked leaf has a successful latest probe and zero consecutive failures.
            if delay.is_none() && observations.status(name).0 >= health.max_failed_times {
                return None;
            }
            Some((member, name, outbound, delay))
        };
        // A concurrent flow may have confirmed an exit during our first attempt.
        let selected = self.state.group_selection.load();
        let active = previous.as_deref().filter(|p| {
            p.active_member(self.state, self.group, health, &selected)
                .is_some()
        });
        let preferred = active.and_then(|p| candidate(p.member));
        // The distinct runner-up is limited to the real retry of an ordinary
        // daemon's pinned-free direct-proxy URLTest with at least three members
        // and no active confirmation. An inactive pin still counts as a pin.
        let distinct = distinct
            && active.is_none()
            && self.group.kind == GroupKind::UrlTest
            && self.group.members.len() >= 3
            && self.state.ordinary_daemon()
            && health.group.is_some_and(|plan| plan.scoped_backup)
            && selected.fixed(self.name).is_none();
        let reused = preferred.is_some();
        let ranked = match preferred {
            Some(preferred) => preferred,
            None => match self.group.kind {
                GroupKind::Fallback => {
                    (0..self.group.members.len()).filter_map(candidate).next()?
                }
                GroupKind::UrlTest => {
                    let recent = active.and_then(|p| p.recent_failure(self.group, primary));
                    // One pass keeps the first and second candidates in the
                    // existing order, so no second member scan is needed.
                    let mut best = None;
                    let mut runner_up = None;
                    for member in 0..self.group.members.len() {
                        let Some(candidate) = candidate(member) else {
                            continue;
                        };
                        let key = match candidate.3 {
                            None => RetryRank::Unmeasured,
                            Some(_)
                                if recent
                                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case(candidate.1)) =>
                            {
                                RetryRank::RecentFailure
                            }
                            Some(ms) => RetryRank::Measured(ms),
                        };
                        if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                            if distinct {
                                runner_up = best.take();
                            }
                            best = Some((key, candidate));
                        } else if distinct
                            && runner_up
                                .as_ref()
                                .is_none_or(|(runner_key, _)| key < *runner_key)
                        {
                            runner_up = Some((key, candidate));
                        }
                    }
                    let (_, best) = best?;
                    // Only two positively measured candidates may substitute,
                    // and only when the runner-up's canonical definition
                    // differs from an original retry that duplicates the hop.
                    match runner_up {
                        Some((_, runner))
                            if distinct
                                && best.3.is_some_and(|ms| ms > 0)
                                && runner.3.is_some_and(|ms| ms > 0)
                                && self.distinct_runner_up(primary, best.1, runner.1) =>
                        {
                            runner
                        }
                        _ => best,
                    }
                }
                _ => return None,
            },
        };
        let (member, name, outbound, _) = ranked;
        let _active = self.current()?;
        Some(Backup {
            name,
            outbound,
            member,
            failed_member,
            previous,
            reused,
        })
    }

    /// Whether the runner-up's canonical definition differs from an original
    /// retry that duplicates the actual failed first hop. Three keyed lookups
    /// and two structural comparisons on the immutable snapshot.
    fn distinct_runner_up(&self, primary: &str, best: &str, runner_up: &str) -> bool {
        let outbounds = &self.state.config.outbounds;
        let (Some(first), Some(chosen), Some(runner)) = (
            outbounds.get(primary),
            outbounds.get(best),
            outbounds.get(runner_up),
        ) else {
            return false;
        };
        first == chosen && chosen != runner
    }

    /// The ordinary ordered backup, only when it also has a current successful
    /// measurement. Deferring a live primary needs a measured healthy exit.
    fn measured_backup(&self, primary: &str) -> Option<Backup<'a>> {
        let backup = self.ranked_backup(primary, false)?;
        let health = self.state.group_health_view(self.name, self.group);
        let measured = self
            .state
            .outbound_observations(backup.name, health)
            .url_test_delay(backup.name)
            .is_some();
        measured.then_some(backup)
    }

    /// A silence origin or a silent-session guard is limited to an ordinary
    /// Linux daemon's unpinned direct-proxy URLTest first hop under the
    /// captured snapshot. Retry capture also admits fallback groups and groups
    /// whose stored fixed member is no longer live, so check the whole scope
    /// here before sampling, before recording and last at the decision. The
    /// returned guard keeps the active generation pinned for the synchronous
    /// caller; it must never be held across an await.
    fn silence_guard(&self) -> Option<std::sync::RwLockReadGuard<'a, bool>> {
        if !self.state.ordinary_daemon() {
            return None;
        }
        let active = self.state.generation_active.try_read().ok()?;
        let selected = self.state.group_selection.load();
        (*active
            && selected.revision == self.revision
            && selected.fixed(self.name).is_none()
            && self
                .state
                .group_health
                .get(self.name)
                .is_some_and(|plan| plan.scoped_backup))
        .then_some(active)
    }

    pub(super) fn observe(
        self,
        backup: Backup<'a>,
        stream: Box<dyn AsyncStream + 'a>,
        deadline: Instant,
    ) -> Box<dyn AsyncStream + 'a> {
        if backup.reused {
            return stream;
        }
        Box::new(ConfirmOnRead {
            stream,
            pending: Some((self, backup)),
            deadline,
        })
    }

    fn confirm(&self, backup: &Backup<'_>) {
        let health = self.state.group_health_view(self.name, self.group);
        if let Some(plan) = health.group
            && (!plan.scoped_backup || self.state.permits_tcp_alternative(backup.outbound))
            && self.state.outbound_health(backup.name, health).0 < health.max_failed_times
            && let Some(_active) = self.current()
        {
            // Another retry may have already confirmed a different exit.
            let preference = Preference {
                member: backup.member,
                failed_member: backup.failed_member,
                revision: plan.backup_revision(self.name, &self.state.group_selection.load()),
                confirmed_at: Instant::now(),
            };
            plan.tcp_preference
                .compare_and_swap(&backup.previous, Some(Arc::new(preference)));
        }
    }
}

// Some protocols finish negotiation during relay. Observe the first real
// upstream read without delaying client writes or retrying any relayed bytes.
struct ConfirmOnRead<'a> {
    stream: Box<dyn AsyncStream + 'a>,
    pending: Option<(Retry<'a>, Backup<'a>)>,
    deadline: Instant,
}

impl AsyncRead for ConfirmOnRead<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.remaining();
        let result = ready!(Pin::new(&mut this.stream).poll_read(cx, buf));
        if before > 0
            && let Some((retry, backup)) = this.pending.take()
            && result.is_ok()
            && buf.remaining() < before
            && Instant::now() < this.deadline
        {
            retry.confirm(&backup);
        }
        Poll::Ready(result)
    }
}

impl AsyncWrite for ConfirmOnRead<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Untracked flows keep one close-all subscription across both attempts.
pub(super) async fn while_open<T>(
    tracked: Option<&TrackedConnection>,
    untracked_close: impl Future<Output = ()>,
    setup: impl Future<Output = T>,
) -> Option<T> {
    let closed = async {
        match tracked {
            Some(connection) => connection.closed().await,
            None => untracked_close.await,
        }
    };
    tokio::select! {
        biased;
        _ = closed => None,
        result = setup => Some(result),
    }
}

pub(super) enum Attempt<'a, T> {
    Connected(T),
    Retry(Backup<'a>),
}

/// Ordinary setup attempt. Focused tests use this shape for paths that have no
/// cached Hysteria2 session.
#[cfg(test)]
pub(super) async fn attempt<'a, T>(
    retry: Option<Retry<'a>>,
    primary: &str,
    connect: impl Future<Output = xudao_proxy::Result<T>>,
) -> xudao_proxy::Result<Attempt<'a, T>> {
    attempt_with_session(
        retry,
        primary,
        Instant::now() + OUTBOUND_SETUP_TIMEOUT,
        None,
        connect,
    )
    .await
}

/// Setup attempt that may defer one eligible first hop off a cached session.
pub(super) async fn attempt_with_session<'a, T>(
    retry: Option<Retry<'a>>,
    primary: &str,
    deadline: Instant,
    session: Option<(&Hysteria2Outbound, &Dialer)>,
    connect: impl Future<Output = xudao_proxy::Result<T>>,
) -> xudao_proxy::Result<Attempt<'a, T>> {
    let Some(retry) = retry else {
        return connect.await.map(Attempt::Connected);
    };
    tokio::pin!(connect);
    // One lazy pre-open sample. Only a configured Hysteria2 first hop is
    // sampled, and the local generation guard stays held until the synchronous
    // session read finishes. No await happens while it is held.
    let sample = |settings: &Hysteria2Outbound, dialer: &Dialer| {
        let _active = retry.silence_guard()?;
        settings.session(dialer)
    };
    // Only an ordinary daemon's unpinned direct-proxy URLTest first hop may
    // become or use a silence origin; other flows keep the ordinary path and
    // leave no record for later automatic flows.
    let mut record = session.and_then(|(settings, dialer)| {
        sample(settings, dialer).map(|session| (settings, dialer, session))
    });
    let t1 = Instant::now();
    // A later flow may wait out the existing stall window instead of handing
    // bytes to a cached session that stayed silent since its last submission.
    // Everything else keeps the ordinary path below unchanged.
    let guarded = match record.take() {
        Some((settings, dialer, session))
            if deadline.saturating_duration_since(t1) >= STALL
                && settings.silent_since(&session, t1, STALL) =>
        {
            match retry.measured_backup(primary) {
                Some(entry) => Some((settings, dialer, session, entry.member)),
                None => {
                    // No ordered measured backup: keep the ordinary record base.
                    record = Some((settings, dialer, session));
                    None
                }
            }
        }
        other => {
            record = other;
            None
        }
    };
    let result = match guarded {
        Some((settings, dialer, session, entry_member)) => {
            let stall_at = t1 + STALL;
            // `true` only when the cached session moved before the window ended;
            // the untouched setup then keeps just the time that window has left.
            let released = match settings.hold_silent(&session, stall_at).await {
                None => true,
                Some(framed) => {
                    let backup = framed
                        .then(|| retry.measured_backup(primary))
                        .flatten()
                        .filter(|backup| backup.member == entry_member);
                    if let Some(backup) = backup
                        && let Some(_active) = retry.silence_guard()
                    {
                        return Ok(Attempt::Retry(backup));
                    }
                    false
                }
            };
            // This protected flow returns to the untouched setup: replace its
            // record with a fresh pre-open sample, including when none remains.
            record = sample(settings, dialer).map(|session| (settings, dialer, session));
            if released && Instant::now() < stall_at {
                match tokio::time::timeout_at(stall_at, &mut connect).await {
                    Ok(result) => result,
                    Err(_) => match retry.backup(primary) {
                        Some(backup) => return Ok(Attempt::Retry(backup)),
                        None => connect.await,
                    },
                }
            } else {
                connect.await
            }
        }
        None => match tokio::time::timeout(STALL, &mut connect).await {
            Ok(result) => result,
            // Timing out a borrow leaves the original setup intact if there is no backup.
            Err(_) => match retry.backup(primary) {
                Some(backup) => return Ok(Attempt::Retry(backup)),
                None => connect.await,
            },
        },
    };
    if let Err(error) = &result
        && transient_transport_error(error)
        && let Some(backup) = retry.backup(primary)
    {
        return Ok(Attempt::Retry(backup));
    }
    match result {
        Ok(remote) => {
            // Record the pre-open counters only after the stream opened, while
            // the scoped flow is still eligible. The local generation guard
            // never crosses an await.
            if let Some((settings, _, session)) = record.as_ref()
                && let Some(_active) = retry.silence_guard()
            {
                settings.note_submission(session);
            }
            Ok(Attempt::Connected(remote))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::advance;

    use super::*;

    fn config(groups: &str) -> Config {
        let mut config = xudao_config::parse_mihomo(&format!(
            r#"
mixed-port: 7890
proxies:
  - {{name: a, type: socks5, server: 127.0.0.1, port: 1}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: 2}}
  - {{name: c, type: socks5, server: 127.0.0.1, port: 3}}
  - {{name: web, type: http, server: 127.0.0.1, port: 4}}
proxy-groups:
{groups}
rules: ['MATCH,auto']
"#
        ))
        .unwrap()
        .config;
        config
            .outbounds
            .insert("local".into(), ConfigOutbound::Direct);
        config
            .outbounds
            .insert("deny".into(), ConfigOutbound::Reject);
        config
    }

    #[test]
    fn only_direct_proxy_siblings_are_ranked_by_http_health_and_group_order() {
        let mut config = config(
            "  - {name: auto, type: url-test, proxies: [a, child, DIRECT, REJECT, B, c]}
  - {name: child, type: select, proxies: [web]}
  - {name: ordered, type: fallback, proxies: [a, child, DIRECT, REJECT, B, c]}
  - {name: pick, type: select, proxies: [auto]}",
        );
        for group in ["auto", "ordered"] {
            let members = &mut config.groups.get_mut(group).unwrap().members;
            members.splice(1..1, ["local".into(), "deny".into(), "A".into()]);
        }
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        engine.select_group(GLOBAL, "pick").unwrap();
        engine.health().set_selected("auto", "a");
        engine.health().record("web", Some(1));
        engine.health().record("b", Some(30));
        engine.health().record("c", Some(10));
        let route = state.resolve_flow_route(GLOBAL, None).unwrap();
        assert_eq!(route.groups, [GLOBAL, "pick", "auto"]);
        let retry = route.tcp.unwrap();
        let ordered = state
            .resolve_flow_route("ordered", None)
            .unwrap()
            .tcp
            .unwrap();
        assert_eq!(retry.backup("a").unwrap().name, "c");
        assert_eq!(ordered.backup("a").unwrap().name, "b");
        assert!(retry.backup("web").is_none());
        engine.health().record("c", None);
        assert_eq!(retry.backup("a").unwrap().name, "b");
        engine.health().record("b", None);
        assert!(retry.backup("a").is_none());
        assert!(ordered.backup("a").is_none());
    }

    #[test]
    fn url_test_retries_rank_measured_medians_then_keep_group_order() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, web, b, c], max-failed-times: 2}",
        ))
        .unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        engine.health().record("c", Some(u32::MAX));
        assert_eq!(retry.backup("a").unwrap().name, "c");

        engine.health().record("c", Some(100));
        for delay in [320, 320, 1] {
            engine.health().record("b", Some(delay));
        }
        assert_eq!(retry.backup("a").unwrap().name, "c");
        assert_eq!(engine.delay("b"), Some(1));
        engine.health().record("b", Some(100));
        assert_eq!(retry.backup("a").unwrap().name, "b"); // Median tie.
        engine.health().record("b", None);
        assert_eq!(retry.backup("a").unwrap().name, "c");
        engine.health().record("c", None);
        assert_eq!(retry.backup("a").unwrap().name, "web");
    }

    #[test]
    fn url_test_retries_rank_group_overrides_without_activating_the_provider() {
        let mut config = config(
            "  - {name: auto, type: url-test, proxies: [a, B, c], url: 'http://group.test/'}",
        );
        config.proxy_providers.insert(
            "sub".into(),
            xudao_config::ProxyProvider {
                kind: ProxyProviderKind::File,
                path: "provider.yaml".into(),
                url: None,
                interval_secs: None,
                headers: BTreeMap::new(),
                filter: None,
                exclude_filter: None,
                additional_prefix: None,
                additional_suffix: None,
                health_check: xudao_config::HealthCheckConfig {
                    enabled: true,
                    lazy: Some(true),
                    ..Default::default()
                },
                proxy: None,
                nodes: vec!["b".into()],
            },
        );
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        engine.health().record("b", Some(1));
        engine.health().record("c", Some(100));
        let local = &state.group_health["auto"].observations;
        assert_eq!(retry.backup("a").unwrap().name, "c");
        for delay in [320, 320, 1] {
            local.record("b", Some(delay));
        }
        assert_eq!(retry.backup("a").unwrap().name, "c");
        local.record("b", Some(2));
        assert_eq!(retry.backup("a").unwrap().name, "b");
        let provider = state.provider_health["sub"].activation.as_ref().unwrap();
        assert!(!provider.is_active());
    }

    #[tokio::test(start_paused = true)]
    async fn url_test_avoids_the_failed_leaf_for_30_seconds_from_the_first_reply() {
        let mut config = config("  - {name: auto, type: url-test, proxies: [A, B, c, web]}");
        let members = &mut config.groups.get_mut("auto").unwrap().members;
        members.extend(["a".into(), "b".into()]);
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        for (name, delay) in [("a", 1), ("b", 5), ("c", 50), ("web", 20)] {
            engine.health().record(name, Some(delay));
        }
        let route = || state.resolve_flow_route("auto", None).unwrap();
        let retry = route().tcp.unwrap();
        let backup = retry.backup("a").unwrap();
        assert_eq!(backup.name, "b");
        let (stream, mut peer) = duplex(2);
        let mut remote = retry.observe(
            backup,
            Box::new(stream),
            Instant::now() + OUTBOUND_SETUP_TIMEOUT,
        );
        advance(Duration::from_secs(10)).await;
        assert_eq!(route().outbound_name, "a");
        peer.write_all(b"ok").await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), b'o');
        let next = route();
        assert_eq!(next.outbound_name, "b");
        let retry = next.tcp.unwrap();
        assert_eq!(retry.backup(next.outbound_name).unwrap().name, "web");
        advance(Duration::from_secs(10)).await;
        assert_eq!(remote.read_u8().await.unwrap(), b'k');
        advance(Duration::from_millis(19_999)).await;
        assert_eq!(retry.backup("B").unwrap().name, "web");
        advance(Duration::from_millis(1)).await;
        assert_eq!(retry.backup("b").unwrap().name, "a");
        advance(Duration::from_millis(29_999)).await;
        assert_eq!(route().outbound_name, "b");
        advance(Duration::from_millis(1)).await;
        assert_eq!(route().outbound_name, "a");
    }

    #[test]
    fn only_measured_url_test_siblings_can_defer_a_return_to_the_primary() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c], max-failed-times: 2}
  - {name: pair, type: url-test, proxies: [a, b]}
  - {name: ordered, type: fallback, proxies: [a, b, c]}",
        ))
        .unwrap();
        let state = engine.current();
        engine.health().record("a", Some(1));
        engine.health().record("b", Some(5));
        engine.health().record("web", Some(1)); // Outside all three groups.
        let retry = |group| state.resolve_flow_route(group, None).unwrap().tcp.unwrap();
        for group in ["auto", "pair", "ordered"] {
            let first = retry(group);
            first.confirm(&first.backup("a").unwrap());
            assert_eq!(retry(group).backup("b").unwrap().name, "a");
        }
        engine.health().record("c", Some(u32::MAX));
        assert_eq!(retry("auto").backup("b").unwrap().name, "c");
        assert_eq!(retry("pair").backup("b").unwrap().name, "a");
        assert_eq!(retry("ordered").backup("b").unwrap().name, "a");
        engine.health().record("c", None); // Still live but no longer measured.
        assert_eq!(retry("auto").backup("b").unwrap().name, "a");
    }

    #[test]
    fn only_the_current_confirmation_can_defer_its_own_failed_primary() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c, web]}",
        ))
        .unwrap();
        let state = engine.current();
        for (name, delay) in [("a", 5), ("b", 1), ("c", 10), ("web", 50)] {
            engine.health().record(name, Some(delay));
        }
        let capture = || state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        engine.health().set_selected("auto", "a");
        let retry = capture();
        let first = retry.backup("a").unwrap();
        engine.health().set_selected("auto", "c");
        let concurrent = capture().backup("c").unwrap();
        assert_eq!((first.name, concurrent.name), ("b", "b"));
        retry.confirm(&first);
        retry.confirm(&concurrent);
        assert_eq!(capture().backup("b").unwrap().name, "c");

        engine.health().record("b", None);
        assert_eq!(retry.backup("c").unwrap().name, "a");
        engine.health().record("b", Some(1));
        engine.select_group("auto", "c").unwrap();
        assert!(retry.backup("b").is_none());
        engine.health().set_selected("auto", "b");
        engine.clear_group_selection("auto").unwrap();
        assert_eq!(capture().backup("b").unwrap().name, "a");
    }

    #[test]
    fn live_pins_nested_balanced_and_non_proxy_routes_never_retry() {
        let mut config = config(
            "  - {name: auto, type: url-test, proxies: [a, b]}
  - {name: pick, type: select, proxies: [a, b]}
  - {name: parent, type: fallback, proxies: [auto, c]}
  - {name: nested, type: fallback, proxies: [pick, c]}
  - {name: pool, type: load-balance, proxies: [a, auto]}
  - {name: bypass, type: fallback, proxies: [DIRECT, a]}
  - {name: block, type: fallback, proxies: [REJECT, b]}",
        );
        config.groups.get_mut("bypass").unwrap().members[0] = "local".into();
        config.groups.get_mut("block").unwrap().members[0] = "deny".into();
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        for name in [
            "a", "pick", "parent", "nested", "pool", "pool", "bypass", "block",
        ] {
            assert!(
                state.resolve_flow_route(name, None).unwrap().tcp.is_none(),
                "{name}"
            );
        }
        engine.select_group("auto", "b").unwrap();
        let route = state.resolve_flow_route("auto", None).unwrap();
        assert_eq!(route.outbound_name, "b");
        assert!(route.tcp.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn isolated_execution_disables_setup_retry_even_for_automatic_routes() {
        let shared = SharedState {
            isolated_exec: true,
            ..SharedState::new()
        };
        let config = config("  - {name: auto, type: fallback, proxies: [a, b]}");
        let engine = Engine::with_shared(config, Arc::new(shared)).unwrap();
        let state = engine.current();
        assert!(
            state
                .resolve_flow_route("auto", None)
                .unwrap()
                .tcp
                .is_none()
        );
    }

    #[test]
    fn selector_edits_and_retirement_fence_retries_and_late_success() {
        let engine =
            Engine::new(config("  - {name: auto, type: fallback, proxies: [a, b]}")).unwrap();
        let state = engine.current();
        let capture = || state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        let retry = capture();
        let backup = retry.backup("a").unwrap();
        engine.select_group("auto", "a").unwrap();
        engine.clear_group_selection("auto").unwrap();
        assert!(retry.backup("a").is_none());
        retry.confirm(&backup);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        let retry = capture();
        state.retire();
        assert!(retry.backup("a").is_none());
        retry.confirm(&backup);
        assert!(state.group_health["auto"].tcp_preference.load().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn unrelated_edits_preserve_confirmations_only_in_direct_proxy_url_tests() {
        let mut config = config(
            "  - {name: auto, type: url-test, proxies: [A, B, c]}
  - {name: ordered, type: fallback, proxies: [a, b, c]}
  - {name: nested, type: url-test, proxies: [a, b, other]}
  - {name: bypass, type: url-test, proxies: [a, b, DIRECT]}
  - {name: block, type: url-test, proxies: [a, b, REJECT]}
  - {name: other, type: select, proxies: [a, c]}",
        );
        config.groups.get_mut("bypass").unwrap().members[2] = "local".into();
        config.groups.get_mut("block").unwrap().members[2] = "deny".into();
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        for (name, delay) in [("a", 1), ("b", 2), ("c", 3)] {
            engine.health().record(name, Some(delay));
        }
        let capture = |name| state.resolve_flow_route(name, None).unwrap().tcp.unwrap();
        for name in ["auto", "ordered", "nested", "bypass", "block"] {
            let retry = capture(name);
            retry.confirm(&retry.backup("a").unwrap());
            assert_eq!(
                state.resolve_flow_route(name, None).unwrap().outbound_name,
                "b"
            );
        }
        let pending = capture("auto");
        let late = pending.backup("b").unwrap();
        advance(Duration::from_secs(29)).await;
        engine.select_group("other", "c").unwrap();
        assert!(pending.backup("b").is_none());
        pending.confirm(&late);
        for name in ["ordered", "nested", "bypass", "block"] {
            assert_eq!(engine.group_now(name).as_deref(), Some("a"));
        }
        assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
        assert!(capture("auto").backup("a").unwrap().reused);
        assert_eq!(capture("auto").backup("b").unwrap().name, "c");
        advance(Duration::from_secs(1)).await;
        assert_eq!(capture("auto").backup("b").unwrap().name, "a");
        engine.select_group("other", "a").unwrap();
        advance(Duration::from_secs(29)).await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
        advance(Duration::from_secs(1)).await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("A"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn provider_commit_checks_the_probe_source_and_policy_of_every_member() {
        use super::super::tests::{proxy_provider, server_without_listeners};

        let mut base = config("  - {name: auto, type: url-test, proxies: [a, B, c], lazy: true}");
        base.proxy_providers.insert(
            "source".into(),
            proxy_provider(
                vec!["c".into()],
                xudao_config::HealthCheckConfig {
                    enabled: true,
                    interval_secs: Some(30),
                    lazy: Some(true),
                    ..Default::default()
                },
            ),
        );
        let mut moved = base.clone();
        let provider = moved.proxy_providers.remove("source").unwrap();
        moved.proxy_providers.insert("other".into(), provider);
        let mut extended = base.clone();
        extended
            .proxy_providers
            .get_mut("source")
            .unwrap()
            .nodes
            .push("web".into());
        let mut policy = base.clone();
        policy
            .proxy_providers
            .get_mut("source")
            .unwrap()
            .health_check
            .interval_secs = Some(40);
        let mut recased = base.clone();
        let node = recased.outbounds.remove("c").unwrap();
        recased.outbounds.insert("C".into(), node);
        let with_peer = |member: &str| {
            let mut config = base.clone();
            let mut peer = ProxyGroup::new("peer", GroupKind::Fallback, vec![member.into()]);
            peer.url = Some("http://peer.test/".into());
            peer.lazy = Some(true);
            config.groups.insert("peer".into(), peer);
            config
        };

        for (case, config, keep) in [
            ("unchanged", base.clone(), true),
            ("unrelated provider member", extended, true),
            ("unrelated group probe", with_peer("web"), true),
            ("new shared probe source", with_peer("a"), false),
            ("changed provider", moved, false),
            ("changed effective interval", policy, false),
            ("changed canonical identity", recased, false),
        ] {
            let engine = Arc::new(Engine::new(base.clone()).unwrap());
            let server = server_without_listeners(&engine);
            let old = engine.current();
            let staged =
                EngineState::build(config, Arc::clone(&engine.shared), Some(&old)).unwrap();
            // Confirmation arrived after staging. Only publication can see it.
            let retry = old.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
            retry.confirm(&retry.backup("a").unwrap());
            assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
            assert!(staged.group_health["auto"].tcp_preference.load().is_none());
            server.generation.lock().unwrap().install_data_state(
                &old,
                &staged,
                KernelStage::default(),
            );
            assert_eq!(
                staged.group_health["auto"].tcp_preference.load().is_some(),
                keep,
                "{case}"
            );
            assert_eq!(
                engine.group_now("auto").as_deref(),
                Some(if keep { "B" } else { "a" }),
                "{case}"
            );
            assert!(retry.backup("a").is_none());
            if let Some(peer) = staged.group_health.get("peer") {
                assert!(!peer.activation.as_ref().unwrap().is_active());
            }
            if keep {
                // A new confirmation must not mutate the retired snapshot's slot.
                let next = staged
                    .resolve_flow_route("auto", None)
                    .unwrap()
                    .tcp
                    .unwrap();
                next.confirm(&next.backup("b").unwrap());
                assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
            }
            engine.select_group("auto", "c").unwrap();
            engine.clear_group_selection("auto").unwrap();
            assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
            assert_eq!(old.group_now("auto").as_deref(), Some("B"));
        }
    }

    #[test]
    fn restoring_the_same_dead_pin_cannot_resurrect_a_confirmation() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c]}
  - {name: other, type: select, proxies: [a, b]}",
        ))
        .unwrap();
        let state = engine.current();
        engine.select_group("auto", "c").unwrap();
        engine.health().record("c", None);
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        retry.confirm(&retry.backup("a").unwrap());
        engine.select_group("other", "b").unwrap();
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
        engine.clear_group_selection("auto").unwrap();
        engine.select_group("AUTO", "C").unwrap();
        assert_eq!(engine.group_fixed("auto").as_deref(), Some("c"));
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn full_and_profile_reloads_discard_confirmed_backups() {
        for profile in [None, Some(true), Some(false)] {
            let mut config =
                config("  - {name: auto, type: url-test, proxies: [a, b], lazy: true}");
            if profile.is_some() {
                config.inbounds.clear();
            }
            let engine = Arc::new(Engine::new(config.clone()).unwrap());
            let mut server = super::super::tests::server_without_listeners(&engine);
            let old = engine.current();
            let retry = old.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
            retry.confirm(&retry.backup("a").unwrap());
            assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
            if let Some(same) = profile {
                server.generation.lock().unwrap().embedded = true;
                server.reload_embedded_profile(config, same).unwrap();
            } else {
                server.reload(config).unwrap();
            }
            assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
            assert_eq!(old.group_now("auto").as_deref(), Some("b"));
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn revoked_socket_access_disables_backup_reuse_and_confirmation() {
        let mut config = config("  - {name: auto, type: url-test, proxies: [a, b, c]}");
        config.inbounds.clear();
        let slot = Arc::new(xudao_common::net::ProtectorSlot::default());
        slot.install(|_: std::os::fd::BorrowedFd<'_>| Ok(()))
            .unwrap();
        let engine =
            Engine::new_protected(config, OutboundSockets::protected(Arc::clone(&slot))).unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        retry.confirm(&retry.backup("a").unwrap());
        let pending = retry.backup("b").unwrap();
        let preference = &state.group_health["auto"].tcp_preference;
        let original = preference.load_full().unwrap();
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
        slot.revoke();
        retry.confirm(&pending);
        assert!(Arc::ptr_eq(&original, &preference.load_full().unwrap()));
        assert!(retry.backup("a").is_none());
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        assert_eq!(
            state
                .resolve_udp_route("auto", None, 443)
                .unwrap()
                .outbound_name,
            "a"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pin_recovery_blocks_pending_retries_and_late_confirmation() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c]}",
        ))
        .unwrap();
        let state = engine.current();
        engine.select_group("auto", "c").unwrap();
        engine.health().record("c", None);
        let primary = state.resolve_flow_route("auto", None).unwrap();
        assert_eq!(primary.outbound_name, "a");
        let retry = primary.tcp.unwrap();
        let backup = retry.backup("a").unwrap();
        assert_eq!(backup.name, "b");
        let (stream, mut peer) = duplex(1);
        let mut remote = retry.observe(
            backup,
            Box::new(stream),
            Instant::now() + OUTBOUND_SETUP_TIMEOUT,
        );

        engine.health().record("c", Some(100));
        assert!(retry.backup("a").is_none());
        peer.write_u8(7).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 7);
        assert!(state.group_health["auto"].tcp_preference.load().is_none());
        assert_eq!(engine.group_now("auto").as_deref(), Some("c"));
        engine.health().record("c", None);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[test]
    fn overlapping_retries_do_not_displace_a_newly_confirmed_exit() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c]}",
        ))
        .unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        let slow = retry.backup("a").unwrap();
        assert_eq!(slow.name, "b");
        engine.health().record("c", Some(3));
        let fast = retry.backup("a").unwrap();
        assert_eq!(fast.name, "c");
        retry.confirm(&fast);
        retry.confirm(&slow);
        assert_eq!(engine.group_now("auto").as_deref(), Some("c"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_stall_reuses_a_healthy_exit_without_extending_its_expiry() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, b, c]}
  - {name: ordered, type: fallback, proxies: [a, b, c]}",
        ))
        .unwrap();
        let state = engine.current();
        engine.health().record("a", Some(1));
        engine.health().record("c", Some(50));
        for group in ["auto", "ordered"] {
            engine.health().record("b", None);
            let retry = state.resolve_flow_route(group, None).unwrap().tcp.unwrap();
            retry.confirm(&retry.backup("a").unwrap());
            engine.health().record("b", Some(5));
            advance(Duration::from_secs(59)).await;
            let overlap = retry.backup("a").unwrap();
            assert_eq!(overlap.name, "c");
            assert_eq!(retry.backup("c").unwrap().name, "a");
            let (stream, mut peer) = duplex(16);
            let mut remote = retry.observe(
                overlap,
                Box::new(stream),
                Instant::now() + OUTBOUND_SETUP_TIMEOUT,
            );
            peer.write_u8(1).await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), 1);
            advance(Duration::from_secs(1)).await;
            assert_eq!(retry.backup("a").unwrap().name, "b");
            assert_eq!(engine.group_now(group).as_deref(), Some("a"));
            retry.confirm(&retry.backup("a").unwrap());
            engine.health().record("b", None);
            assert_eq!(retry.backup("a").unwrap().name, "c");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_first_positive_upstream_read_confirms_a_backup() {
        let engine =
            Engine::new(config("  - {name: auto, type: fallback, proxies: [a, b]}")).unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        let (stream, mut peer) = duplex(16);
        let mut remote = retry.observe(
            retry.backup("a").unwrap(),
            Box::new(stream),
            Instant::now() + OUTBOUND_SETUP_TIMEOUT,
        );
        remote.write_all(b"ping").await.unwrap();
        let mut request = [0; 4];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        peer.write_all(b"ok").await.unwrap();
        assert_eq!(remote.read(&mut []).await.unwrap(), 0);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        advance(Duration::from_secs(10)).await;
        assert_eq!(remote.read_u8().await.unwrap(), b'o');
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
        advance(Duration::from_secs(59)).await;
        assert_eq!(remote.read_u8().await.unwrap(), b'k');
        assert_eq!(engine.group_now("auto").as_deref(), Some("b"));
        advance(Duration::from_secs(1)).await;
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn eof_and_data_after_the_shared_setup_deadline_do_not_confirm_a_backup() {
        let engine =
            Engine::new(config("  - {name: auto, type: fallback, proxies: [a, b]}")).unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp.unwrap();
        let deadline = Instant::now() + OUTBOUND_SETUP_TIMEOUT;
        let observe =
            |stream| retry.observe(retry.backup("a").unwrap(), Box::new(stream), deadline);
        let (stream, peer) = duplex(16);
        let mut remote = observe(stream);
        drop(peer);
        assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        advance(STALL).await;
        let (stream, mut peer) = duplex(16);
        let mut remote = observe(stream);
        advance(OUTBOUND_SETUP_TIMEOUT - STALL).await;
        peer.write_u8(7).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), 7);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[test]
    fn retry_only_typed_transient_setup_failures() {
        for error in [
            ProxyError::Io(ErrorKind::ConnectionRefused.into()),
            ProxyError::Io(ErrorKind::UnexpectedEof.into()),
            ProxyError::Tls(
                "handshake".into(),
                Arc::new(ErrorKind::ConnectionReset.into()),
            ),
            ProxyError::Timeout("connect".into()),
        ] {
            assert!(transient_transport_error(&error));
        }
        for error in [
            ProxyError::Dns {
                context: String::new(),
                source: Arc::new(std::io::Error::from(ErrorKind::TimedOut)),
                temporary: true,
            },
            ProxyError::SocketMark(Arc::new(ErrorKind::TimedOut.into())),
            ProxyError::Protect(ProtectError),
            ProxyError::Protocol("authentication failed".into()),
            ProxyError::Rejected,
            ProxyError::Connect("connection refused".into()),
            ProxyError::Unsupported("proxy protocol".into()),
            ProxyError::Tls(
                "certificate".into(),
                Arc::new(ErrorKind::InvalidData.into()),
            ),
            ProxyError::Io(ErrorKind::PermissionDenied.into()),
            ProxyError::Io(ErrorKind::NetworkDown.into()),
            ProxyError::Io(std::io::Error::new(
                ErrorKind::NetworkUnreachable,
                "E_TUN_EGRESS: no usable default uplink",
            )),
        ] {
            assert!(!transient_transport_error(&error));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn untracked_setup_observes_close_all_between_attempts() {
        let tracker = Tracker::new(1);
        let mut closed = std::pin::pin!(tracker.all_closed());
        let first = while_open(None, closed.as_mut(), std::future::ready(1)).await;
        assert_eq!(first, Some(1));
        tracker.close_all();
        let second = while_open(None, closed.as_mut(), std::future::ready(2)).await;
        assert_eq!(second, None);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_first_transient_setup_error_can_trigger_a_retry() {
        let engine = Engine::new(config(
            "  - {name: auto, type: fallback, proxies: [a, b, c]}",
        ))
        .unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp;
        let refused =
            || async { Err::<(), _>(ProxyError::Io(ErrorKind::ConnectionRefused.into())) };
        let started = Instant::now();
        assert!(matches!(
            attempt(retry, "a", refused()).await,
            Ok(Attempt::Retry(Backup { name: "b", .. }))
        ));
        assert!(matches!(
            attempt(None, "b", refused()).await,
            Err(ProxyError::Io(_))
        ));
        assert!(matches!(
            attempt(retry, "a", async { Err::<(), _>(ProxyError::Rejected) }).await,
            Err(ProxyError::Rejected)
        ));
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stall_only_replaces_setup_with_a_viable_backup_within_the_original_deadline() {
        let engine =
            Engine::new(config("  - {name: auto, type: fallback, proxies: [a, b]}")).unwrap();
        let state = engine.current();
        let retry = state.resolve_flow_route("auto", None).unwrap().tcp;
        let started = Instant::now();
        let deadline = started + OUTBOUND_SETUP_TIMEOUT;
        let pending = std::future::pending::<xudao_proxy::Result<()>>;
        let first = setup_until(deadline, attempt(retry, "a", pending()))
            .await
            .unwrap();
        assert!(matches!(first, Attempt::Retry(Backup { name: "b", .. })));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        let second = setup_until(deadline, attempt(None, "b", pending())).await;
        assert!(matches!(second, Err(ProxyError::Timeout(_))));
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        assert_eq!(engine.group_now("auto").as_deref(), Some("a"));
        engine.health().record("b", None);
        let slow = attempt(retry, "a", async {
            tokio::time::sleep(Duration::from_secs(8)).await;
            Ok(42)
        })
        .await;
        assert!(matches!(slow, Ok(Attempt::Connected(42))));
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_preference_expires_and_respects_udp_readiness_and_manual_pins() {
        let engine = Engine::new(config(
            "  - {name: auto, type: url-test, proxies: [a, B]}
  - {name: ordered, type: fallback, proxies: [a, b]}
  - {name: http, type: fallback, proxies: [a, web]}",
        ))
        .unwrap();
        let state = engine.current();
        let udp = |name, port| state.resolve_udp_route(name, None, port).unwrap();
        let tcp = |name| state.resolve_flow_route(name, None).unwrap();
        engine.health().set_selected("auto", "a");
        for group in ["auto", "ordered", "http"] {
            assert_eq!(tcp(group).outbound_name, "a");
            let retry = tcp(group).tcp.unwrap();
            let backup = retry.backup("a").unwrap();
            retry.confirm(&backup);
            assert_eq!(tcp(group).outbound_name, backup.name);
            assert_eq!(
                udp(group, 443).outbound_name,
                if group == "http" { "a" } else { "b" }
            );
            assert_eq!(udp(group, 8443).outbound_name, "a");
        }
        assert_eq!(engine.group_now("auto").as_deref(), Some("B"));
        assert_eq!(engine.health().selected("auto").as_deref(), Some("a"));
        udp("auto", 443)
            .udp
            .unwrap()
            .on_setup_error(&ProxyError::Timeout("UDP".into()));
        assert_eq!(udp("auto", 443).outbound_name, "a");
        assert_eq!(tcp("auto").outbound_name, "b");
        advance(Duration::from_secs(59)).await;
        assert_eq!(udp("ordered", 443).outbound_name, "b");
        engine.health().record("web", None);
        assert_eq!(tcp("http").outbound_name, "a");
        advance(Duration::from_secs(1)).await;
        assert_eq!(tcp("auto").outbound_name, "a");
        assert_eq!(udp("ordered", 443).outbound_name, "a");
        let retry = tcp("auto").tcp.unwrap();
        retry.confirm(&retry.backup("a").unwrap());
        engine.select_group("auto", "a").unwrap();
        assert_eq!(tcp("auto").outbound_name, "a");
        assert_eq!(udp("auto", 443).outbound_name, "a");
    }
}
