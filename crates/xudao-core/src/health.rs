use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use xudao_proxy::probe;

pub const DEFAULT_HEALTH_URL: &str = probe::DEFAULT_HEALTH_URL;
pub const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(300);
pub const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 5_000;
pub const MAX_HEALTH_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_HEALTH_TOLERANCE_MS: u64 = 50;
pub const DEFAULT_MAX_FAILED_TIMES: u32 = 1;
pub const MAX_HEALTH_HISTORY: usize = 10;
/// Maximum concurrent HTTP health probes across every proxy group.
///
/// Each probe can allocate TLS/HTTP buffers, so a per-group limit multiplied
/// by dozens of groups lets startup retain far more memory than one group's
/// worth of in-flight checks. Sixteen matches the previous per-group bound and
/// keeps worst-case probe memory close to that bound.
pub const MAX_CONCURRENT_HEALTH_PROBES: usize = 16;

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

/// Health-check results and the selected member of url-test groups.
#[derive(Default)]
pub struct HealthState {
    entries: RwLock<BTreeMap<String, MemberHealth>>,
    selected: RwLock<BTreeMap<String, String>>,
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

    pub fn snapshot(&self) -> BTreeMap<String, MemberHealth> {
        read_lock(&self.entries).clone()
    }

    pub fn selected(&self, group: &str) -> Option<String> {
        read_lock(&self.selected).get(group).cloned()
    }

    pub fn set_selected(&self, group: &str, member: &str) {
        write_lock(&self.selected).insert(group.to_string(), member.to_string());
    }

    /// Drop health history for removed outbounds and stale url-test selections.
    pub(crate) fn retain(
        &self,
        outbounds: &BTreeSet<String>,
        groups: &BTreeMap<String, Vec<String>>,
    ) {
        write_lock(&self.entries).retain(|name, _| outbounds.contains(name));
        write_lock(&self.selected).retain(|group, member| {
            groups.get(group).is_some_and(|members| {
                members
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(member))
            })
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
    fn records_history_and_failures() {
        let state = HealthState::new();
        state.record("proxy", Some(42));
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
    fn stores_group_selection() {
        let state = HealthState::new();
        assert_eq!(state.selected("auto"), None);
        state.set_selected("auto", "proxy-a");
        assert_eq!(state.selected("auto").as_deref(), Some("proxy-a"));
    }
}
