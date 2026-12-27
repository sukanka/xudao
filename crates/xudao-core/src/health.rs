use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use xudao_config::{HealthCheckConfig, ProxyGroup};
use xudao_proxy::probe;

pub const DEFAULT_HEALTH_URL: &str = probe::DEFAULT_HEALTH_URL;
pub const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(300);
pub const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 5_000;
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_HEALTH_TOLERANCE_MS: u64 = 50;
pub const DEFAULT_MAX_FAILED_TIMES: u32 = 1;
pub const MAX_HEALTH_HISTORY: usize = 10;
/// Maximum concurrent HTTP probes shared by scheduled and dashboard checks.
pub const MAX_CONCURRENT_HEALTH_PROBES: usize = 16;
pub(crate) const MAX_HEALTH_PROVIDERS: usize = 512;
pub(crate) const MAX_PROVIDER_HEALTH_NODES: usize = 8192;
const MAX_HEALTH_INTERVAL_SECS: u64 = 365 * 24 * 60 * 60;

#[derive(PartialEq, Eq)]
pub(crate) struct ProbeSettings {
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub expected_status: Option<u16>,
    pub lazy: bool,
}

impl ProbeSettings {
    pub fn new(config: &HealthCheckConfig) -> Self {
        let interval = config
            .interval_secs
            .filter(|secs| *secs > 0)
            .unwrap_or(DEFAULT_HEALTH_INTERVAL.as_secs())
            .min(MAX_HEALTH_INTERVAL_SECS);
        let timeout = config
            .timeout_ms
            .filter(|millis| *millis > 0)
            .unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS)
            .min(MAX_HEALTH_TIMEOUT_MS);
        Self {
            url: config
                .url
                .as_deref()
                .unwrap_or(DEFAULT_HEALTH_URL)
                .trim()
                .to_string(),
            interval: Duration::from_secs(interval),
            timeout: Duration::from_millis(timeout),
            expected_status: config.expected_status,
            lazy: config.lazy == Some(true),
        }
    }

    /// Whether this schedule can supply another check's observations.
    pub fn covers(&self, other: &Self) -> bool {
        self.url == other.url
            && self.timeout == other.timeout
            && self.expected_status == other.expected_status
            && self.interval <= other.interval
            && (!self.lazy || other.lazy)
    }
}

#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub time: SystemTime,
    /// Latency in milliseconds; `None` records a failed check.
    pub delay: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct MemberHealth {
    pub alive: bool,
    pub delay: Option<u32>,
    /// Consecutive failed checks since the last success.
    pub consecutive_failures: u32,
    pub history: VecDeque<HistoryEntry>,
}

impl Default for MemberHealth {
    fn default() -> Self {
        Self {
            alive: true,
            delay: None,
            consecutive_failures: 0,
            history: VecDeque::new(),
        }
    }
}

/// A url-test choice plus its position in the group that recorded it.
struct SelectedMember {
    name: String,
    index: Option<usize>,
}

fn resolve_selected(selection: &SelectedMember, members: &[String]) -> Option<usize> {
    if let Some(index) = selection.index
        && members
            .get(index)
            .is_some_and(|member| member == &selection.name)
    {
        return Some(index);
    }
    // The same membership may be reordered or use different casing across
    // snapshots. Prefer an exact name before the case-insensitive fallback.
    members
        .iter()
        .position(|member| member.as_str() == selection.name.as_str())
        .or_else(|| {
            members
                .iter()
                .position(|member| member.eq_ignore_ascii_case(&selection.name))
        })
}

/// Median of the latest three consecutive successes, the latest delay for a
/// shorter run, and no rank after a failed probe.
fn short_rank(entry: &MemberHealth) -> Option<u32> {
    let mut delays = entry.history.iter().rev().map_while(|probe| probe.delay);
    let latest = delays.next()?;
    let previous = delays.next();
    if let Some(previous) = previous
        && let Some(older) = delays.next()
    {
        let mut window = [latest, previous, older];
        window.sort_unstable();
        Some(window[1])
    } else {
        Some(latest)
    }
}

/// Health-check results and the selected member of url-test groups.
#[derive(Default)]
pub struct HealthState {
    entries: RwLock<BTreeMap<String, MemberHealth>>,
    selected: RwLock<BTreeMap<String, SelectedMember>>,
}

impl HealthState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, name: &str, delay: Option<u32>) {
        let now = SystemTime::now();
        let mut entries = write_lock(&self.entries);
        let entry = entries.entry(name.to_string()).or_default();
        entry.alive = delay.is_some();
        entry.delay = delay;
        entry.consecutive_failures = match delay {
            Some(_) => 0,
            None => entry.consecutive_failures.saturating_add(1),
        };
        entry.history.push_back(HistoryEntry { time: now, delay });
        while entry.history.len() > MAX_HEALTH_HISTORY {
            entry.history.pop_front();
        }
    }

    pub fn get(&self, name: &str) -> Option<MemberHealth> {
        read_lock(&self.entries).get(name).cloned()
    }

    /// Routing only needs the current result. Leave the history in the store.
    pub(crate) fn status(&self, name: &str) -> (u32, Option<u32>) {
        read_lock(&self.entries)
            .get(name)
            .map(|entry| (entry.consecutive_failures, entry.delay))
            .unwrap_or_default()
    }

    /// Rank only the current run of successes. A failed latest probe has no rank.
    pub(crate) fn url_test_delay(&self, name: &str) -> Option<u32> {
        self.url_test_candidate_delay(name, None)
    }

    /// Check promotion and rank under one read lock on the same leaf's history.
    pub(crate) fn url_test_candidate_delay(&self, name: &str, current: Option<u32>) -> Option<u32> {
        let entries = read_lock(&self.entries);
        let entry = entries.get(name)?;
        if let Some(limit) = current {
            let mut delays = entry.history.iter().rev().map_while(|probe| probe.delay);
            let latest = delays.next()?;
            if latest >= limit || delays.next().is_none_or(|delay| delay >= limit) {
                return None;
            }
        }
        short_rank(entry)
    }

    /// Routing needs the failure count, the latest result and the short ranking
    /// of one leaf together, so a provisional decision cannot mix two records.
    pub(crate) fn routing_status(&self, name: &str) -> (u32, Option<u32>, Option<u32>) {
        let entries = read_lock(&self.entries);
        match entries.get(name) {
            Some(entry) => (entry.consecutive_failures, entry.delay, short_rank(entry)),
            None => (0, None, None),
        }
    }

    pub fn snapshot(&self) -> BTreeMap<String, MemberHealth> {
        read_lock(&self.entries).clone()
    }

    pub fn selected(&self, group: &str) -> Option<String> {
        read_lock(&self.selected)
            .get(group)
            .map(|selected| selected.name.clone())
    }

    pub fn set_selected(&self, group: &str, member: &str) {
        write_lock(&self.selected).insert(
            group.to_string(),
            SelectedMember {
                name: member.to_string(),
                index: None,
            },
        );
    }

    pub(crate) fn set_selected_index(&self, group: &str, member: &str, index: usize) {
        write_lock(&self.selected).insert(
            group.to_string(),
            SelectedMember {
                name: member.to_string(),
                index: Some(index),
            },
        );
    }

    /// Resolve the saved choice against a pinned membership slice. A retired
    /// snapshot may see a choice recorded by a newer group, so the saved index
    /// and name must agree with this slice before it is trusted.
    pub(crate) fn selected_for<'a>(
        &self,
        group: &str,
        members: &'a [String],
    ) -> Option<&'a String> {
        let selected = read_lock(&self.selected);
        let selection = selected.get(group)?;
        resolve_selected(selection, members).and_then(|index| members.get(index))
    }

    /// Remove only the saved record that still matches the inspected one.
    pub(crate) fn remove_selected_if(&self, group: &str, name: &str, index: Option<usize>) {
        let mut selected = write_lock(&self.selected);
        if selected
            .get(group)
            .is_some_and(|saved| saved.name.as_str() == name && saved.index == index)
        {
            selected.remove(group);
        }
    }

    /// The saved automatic winner through its recorded index and original
    /// name. Contention, a missing index and a name mismatch are rejected;
    /// this never falls back to a linear search.
    pub(crate) fn selected_indexed<'a>(
        &self,
        group: &str,
        members: &'a [String],
    ) -> Option<(usize, &'a String)> {
        let selected = self.selected.try_read().ok()?;
        let selection = selected.get(group)?;
        let index = selection.index?;
        let member = members.get(index)?;
        (member.as_str() == selection.name.as_str()).then_some((index, member))
    }

    /// Publication-only saved identity that also permits a retained spelling
    /// case difference. Returns the original spelling, corrected index and the
    /// current member spelling at that index.
    pub(crate) fn selected_alias_indexed<'a>(
        &self,
        group: &str,
        members: &'a [String],
    ) -> Option<(usize, String, &'a String)> {
        let selected = self.selected.try_read().ok()?;
        let selection = selected.get(group)?;
        let index = selection.index?;
        let member = members.get(index)?;
        member
            .eq_ignore_ascii_case(selection.name.as_str())
            .then(|| (index, selection.name.clone(), member))
    }

    /// Carry forward group-specific observations for surviving probe targets.
    pub(crate) fn inherit_entries(&self, previous: &Self, keep: impl Fn(&str) -> bool) {
        let entries = read_lock(&previous.entries);
        write_lock(&self.entries).extend(
            entries
                .iter()
                .filter(|(name, _)| keep(name))
                .map(|(name, health)| (name.clone(), health.clone())),
        );
    }

    /// Drop health history for removed outbounds and stale url-test selections.
    pub(crate) fn retain(
        &self,
        outbounds: &BTreeSet<String>,
        groups: &BTreeMap<String, ProxyGroup>,
    ) {
        write_lock(&self.entries).retain(|name, _| outbounds.contains(name));
        write_lock(&self.selected).retain(|group, selected| {
            let Some(members) = groups.get(group).map(|group| group.members.as_slice()) else {
                return false;
            };
            let Some(index) = resolve_selected(selected, members) else {
                return false;
            };
            selected.index = Some(index);
            true
        });
    }
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_probe_intervals_and_timeouts() {
        let mut config = HealthCheckConfig {
            interval_secs: Some(0),
            timeout_ms: Some(0),
            ..HealthCheckConfig::default()
        };
        let settings = ProbeSettings::new(&config);
        assert_eq!(settings.interval, DEFAULT_HEALTH_INTERVAL);
        assert_eq!(
            settings.timeout,
            Duration::from_millis(DEFAULT_HEALTH_TIMEOUT_MS)
        );

        config.interval_secs = Some(u64::MAX);
        config.timeout_ms = Some(u64::MAX);
        let settings = ProbeSettings::new(&config);
        assert_eq!(
            settings.interval,
            Duration::from_secs(MAX_HEALTH_INTERVAL_SECS)
        );
        assert_eq!(
            settings.timeout,
            Duration::from_millis(MAX_HEALTH_TIMEOUT_MS)
        );
    }

    #[test]
    fn records_history_and_failures() {
        let state = HealthState::new();
        assert_eq!(state.status("proxy"), (0, None));
        state.record("proxy", Some(42));
        assert_eq!(state.status("proxy"), (0, Some(42)));
        let entry = state.get("proxy").expect("entry");
        assert!(entry.alive);
        assert_eq!(entry.delay, Some(42));

        state.record("proxy", None);
        let entry = state.get("proxy").expect("entry");
        assert!(!entry.alive);
        assert_eq!(entry.delay, None);
        assert_eq!(entry.consecutive_failures, 1);
        assert_eq!(entry.history.len(), 2);

        state.record("proxy", None);
        assert_eq!(state.get("proxy").expect("entry").consecutive_failures, 2);
        assert_eq!(state.status("proxy"), (2, None));
        state.record("proxy", Some(10));
        assert_eq!(state.get("proxy").expect("entry").consecutive_failures, 0);

        for delay in 0..20 {
            state.record("proxy", Some(delay));
        }
        assert_eq!(
            state.get("proxy").expect("entry").history.len(),
            MAX_HEALTH_HISTORY
        );
    }

    #[test]
    fn url_test_delay_uses_only_the_latest_three_consecutive_successes() {
        let state = HealthState::new();
        assert_eq!(state.url_test_delay("proxy"), None);
        for (probe, rank) in [
            (Some(10), Some(10)),
            (Some(20), Some(20)),
            (Some(5), Some(10)),
            (Some(30), Some(20)),
            (None, None),
            (Some(500), Some(500)),
            (Some(1), Some(1)),
            (Some(u32::MAX), Some(500)),
        ] {
            state.record("proxy", probe);
            assert_eq!(state.url_test_delay("proxy"), rank);
            assert_eq!(state.status("proxy").1, probe);
        }
    }

    #[test]
    fn url_test_promotion_requires_both_latest_raw_delays_below_the_winner() {
        let state = HealthState::new();
        for (probe, rank) in [
            (Some(10), None),
            (Some(20), Some(20)),
            (Some(100), None), // The median is 20, but the latest sample ties.
            (Some(5), None),   // The previous sample still ties.
            (Some(10), Some(10)),
            (None, None),
            (Some(5), None),
            (Some(20), Some(20)),
        ] {
            state.record("proxy", probe);
            assert_eq!(state.url_test_candidate_delay("proxy", Some(100)), rank);
        }
    }

    #[test]
    fn stores_group_selection() {
        let state = HealthState::new();
        assert_eq!(state.selected("auto"), None);
        state.set_selected("auto", "proxy-a");
        assert_eq!(state.selected("auto").as_deref(), Some("proxy-a"));
    }

    #[test]
    fn resolves_saved_choices_against_pinned_members() {
        let state = HealthState::new();
        let members = vec!["A".to_string(), "B".to_string()];
        state.set_selected_index("auto", "B", 0);
        assert_eq!(
            state.selected_for("auto", &members).map(String::as_str),
            Some("B")
        );

        state.set_selected("auto", "b");
        assert_eq!(
            state.selected_for("auto", &members).map(String::as_str),
            Some("B")
        );
        assert_eq!(state.selected_for("auto", &["A".to_string()]), None);
    }

    #[test]
    fn retain_refreshes_the_saved_choice_index() {
        use xudao_config::GroupKind;

        let state = HealthState::new();
        state.set_selected_index("auto", "B", 0);
        let groups = BTreeMap::from([(
            "auto".to_string(),
            ProxyGroup::new(
                "auto",
                GroupKind::Select,
                vec!["A".to_string(), "B".to_string()],
            ),
        )]);
        state.retain(&BTreeSet::new(), &groups);
        assert_eq!(
            read_lock(&state.selected)
                .get("auto")
                .and_then(|selected| selected.index),
            Some(1)
        );
    }
}
