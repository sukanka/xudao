use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use hickory_proto::rr::Name as DnsName;

// At most 16,580,608 bytes of name data, plus bounded per-address metadata.
const MAX_ADDRESSES: usize = 8192;
const MAX_NAMES: usize = 8;
const MAX_NAME_BYTES: usize = 253;
const MAX_TTL: Duration = Duration::from_secs(3600);
const GC_BATCH: usize = 8;

/// Live routing evidence for a real address. An overflowing set is incomplete
/// even when only one or no retained names remain live.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainCandidates {
    Unknown,
    Unique(String),
    Ambiguous { names: Vec<String>, overflow: bool },
}

struct Name {
    domain: Box<str>,
    expires: Instant,
}

struct Entry {
    names: Vec<Name>,
    overflow_until: Instant,
}

impl Entry {
    fn expires(&self) -> Instant {
        self.names
            .iter()
            .fold(self.overflow_until, |until, name| until.max(name.expires))
    }

    fn record(&mut self, domain: &str, expires: Instant, now: Instant) {
        self.names.retain(|name| name.expires > now);
        if let Some(name) = self
            .names
            .iter_mut()
            .find(|name| name.domain.eq_ignore_ascii_case(domain))
        {
            // A shorter answer cannot invalidate an earlier client's cached answer.
            name.expires = name.expires.max(expires);
        } else if self.names.len() == MAX_NAMES
            || domain.len() > MAX_NAME_BYTES
            || !domain.is_ascii()
        {
            self.overflow_until = self.overflow_until.max(expires);
        } else {
            self.names.push(Name {
                domain: domain.to_ascii_lowercase().into_boxed_str(),
                expires,
            });
        }
    }
}

#[derive(Default)]
struct History {
    entries: HashMap<IpAddr, Entry>,
    // One deadline per address, replaced on refresh. Reads filter individual TTLs.
    deadlines: BTreeSet<(Instant, IpAddr)>,
    // Allocate only at saturation. A hash collision can conservatively report
    // overflow, but cannot let a later admission hide a still-live skipped name.
    skipped: Vec<Instant>,
}

impl History {
    fn slot(&self, address: &IpAddr) -> usize {
        self.entries.hasher().hash_one(address) as usize % MAX_ADDRESSES
    }

    fn skipped_until(&self, address: &IpAddr, now: Instant) -> Instant {
        if self.skipped.is_empty() {
            now
        } else {
            self.skipped[self.slot(address)]
        }
    }

    fn gc(&mut self, now: Instant, limit: usize) {
        for _ in 0..limit {
            let Some(&(expires, address)) = self.deadlines.first() else {
                break;
            };
            if expires > now {
                break;
            }
            self.deadlines.pop_first();
            self.entries.remove(&address);
        }
    }

    fn insert(&mut self, address: IpAddr, domain: &str, expires: Instant, now: Instant) {
        let domain = domain.trim().trim_end_matches('.');
        if domain.is_empty() || expires <= now {
            return;
        }
        let expires = expires.min(now + MAX_TTL);
        self.gc(now, GC_BATCH);
        let entry = if let Some(entry) = self.entries.get_mut(&address) {
            let previous = entry.expires();
            if expires <= previous {
                // A replay can add a name without moving the address deadline.
                entry.record(domain, expires, now);
                return;
            }
            self.deadlines.remove(&(previous, address));
            entry
        } else {
            if self.entries.len() >= MAX_ADDRESSES {
                let slot = self.slot(&address);
                self.skipped.resize(MAX_ADDRESSES, now);
                self.skipped[slot] = self.skipped[slot].max(expires);
                return;
            }
            let overflow_until = self.skipped_until(&address, now);
            self.entries.entry(address).or_insert_with(|| Entry {
                names: Vec::with_capacity(1),
                overflow_until,
            })
        };
        entry.record(domain, expires, now);
        self.deadlines.insert((entry.expires(), address));
    }

    fn candidates(&self, address: &IpAddr, now: Instant) -> DomainCandidates {
        let entry = self.entries.get(address);
        let overflow = entry.map_or_else(
            || self.skipped_until(address, now) > now,
            |entry| entry.overflow_until > now,
        );
        let mut names = entry
            .into_iter()
            .flat_map(|entry| &entry.names)
            .filter(|name| name.expires > now)
            .map(|name| name.domain.to_string())
            .peekable();
        let first = names.next();
        if !overflow && names.peek().is_none() {
            return first.map_or(DomainCandidates::Unknown, DomainCandidates::Unique);
        }
        DomainCandidates::Ambiguous {
            names: first.into_iter().chain(names).collect(),
            overflow,
        }
    }
}

#[derive(Default)]
pub struct DomainMap {
    history: RwLock<History>,
}

impl DomainMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, address: IpAddr, domain: impl Into<String>, ttl: u32) {
        if ttl != 0 {
            let ttl = Duration::from_secs(u64::from(ttl)).min(MAX_TTL);
            let mut domain = domain.into();
            // Direct hosts lookups can supply Unicode without a DNS wire name.
            // Unrepresentable names count as omitted evidence, never a singleton.
            if !domain.is_ascii()
                && domain.len() <= MAX_NAME_BYTES * 4 + 1
                && let Ok(name) = DnsName::from_utf8(domain.trim())
            {
                domain = name.to_ascii();
            }
            self.insert_until(address, &domain, Instant::now() + ttl);
        }
    }

    pub(crate) fn insert_until(&self, address: IpAddr, domain: &str, expires: Instant) {
        if let Ok(mut history) = self.history.write() {
            history.insert(address, domain, expires, Instant::now());
        }
    }

    /// Take a single snapshot for a new flow without resolving any names.
    pub fn candidates(&self, address: &IpAddr) -> DomainCandidates {
        let Ok(history) = self.history.read() else {
            return DomainCandidates::Unknown;
        };
        history.candidates(address, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn candidates_at(&self, address: &IpAddr, now: Instant) -> DomainCandidates {
        self.history
            .read()
            .expect("history")
            .candidates(address, now)
    }

    pub fn lookup(&self, address: &IpAddr) -> Option<String> {
        match self.candidates(address) {
            DomainCandidates::Unique(name) => Some(name),
            _ => None,
        }
    }

    pub fn gc(&self) {
        if let Ok(mut history) = self.history.write() {
            history.gc(Instant::now(), MAX_ADDRESSES);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use DomainCandidates::{Ambiguous, Unique, Unknown};

    const IP: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    #[test]
    fn lookup_requires_one_normalized_live_name() {
        let map = DomainMap::new();
        map.insert(IP, ".", 60);
        map.insert(IP, "zero.test", 0);
        assert_eq!(map.candidates(&IP), Unknown);
        map.insert(IP, " A.Test. ", 60);
        map.insert(IP, "a.test", 60);
        assert_eq!(map.lookup(&IP).as_deref(), Some("a.test"));
        map.insert(IP, "b.test.", 60);
        map.gc();
        assert_eq!(map.lookup(&IP), None);
        assert_eq!(
            map.candidates(&IP),
            Ambiguous {
                names: vec!["a.test".into(), "b.test".into()],
                overflow: false,
            }
        );
    }

    #[test]
    fn names_expire_independently_and_refresh_does_not_grow_the_index() {
        let mut history = History::default();
        let now = Instant::now();
        let short = now + Duration::from_secs(1);
        let long = now + Duration::from_secs(10);
        history.insert(IP, "one.test", short, now);
        history.insert(IP, "two.test", short, now);
        for until in [long, short, long, short] {
            history.insert(IP, "ONE.test.", until, now);
        }
        assert_eq!(history.deadlines.len(), 1);
        assert_eq!(history.candidates(&IP, short), Unique("one.test".into()));
        assert_eq!(history.candidates(&IP, long), Unknown);
        history.gc(long, MAX_ADDRESSES);
        assert!(history.entries.is_empty());
        assert!(history.deadlines.is_empty());
    }

    #[test]
    fn overflow_survives_expiry_and_reuse_until_all_omissions_expire() {
        let mut history = History::default();
        let now = Instant::now();
        let short = now + Duration::from_secs(1);
        let long = now + Duration::from_secs(10);
        for i in 0..MAX_NAMES {
            history.insert(IP, &format!("{i}.test"), short, now);
        }
        history.insert(IP, "0.TEST.", short, now);
        assert!(
            matches!(history.candidates(&IP, now), Ambiguous { names, overflow: false } if names.len() == 8)
        );
        history.insert(IP, "missed.test", long, now);
        history.insert(IP, "also-missed.test", short, now);
        assert!(
            matches!(history.candidates(&IP, now), Ambiguous { names, overflow: true } if names.len() == 8)
        );
        history.gc(short, MAX_ADDRESSES);
        assert_eq!(
            history.candidates(&IP, short),
            Ambiguous {
                names: vec![],
                overflow: true
            }
        );
        history.insert(IP, "new.test", now + MAX_TTL, short);
        assert_eq!(
            history.candidates(&IP, short),
            Ambiguous {
                names: vec!["new.test".into()],
                overflow: true
            }
        );
        assert_eq!(history.candidates(&IP, long), Unique("new.test".into()));
    }

    #[test]
    fn name_bytes_and_ttl_are_bounded_without_truncating_names() {
        let mut history = History::default();
        let now = Instant::now();
        let until = now + Duration::from_secs(1);
        let name = "a".repeat(MAX_NAME_BYTES);
        history.insert(IP, &format!("{name}."), now + 2 * MAX_TTL, now);
        history.insert(IP, &format!("{name}b"), until, now);
        assert_eq!(
            history.candidates(&IP, now),
            Ambiguous {
                names: vec![name.clone()],
                overflow: true
            }
        );
        assert_eq!(history.candidates(&IP, until), Unique(name));
        assert_eq!(history.candidates(&IP, now + MAX_TTL), Unknown);
    }

    #[test]
    fn address_pressure_cannot_turn_partial_history_into_a_singleton() {
        let mut history = History::default();
        let now = Instant::now();
        let short = now + Duration::from_secs(1);
        let long = now + Duration::from_secs(10);
        for i in 0..MAX_ADDRESSES {
            let address = IpAddr::V4(Ipv4Addr::from(i as u32));
            history.insert(address, "full.test", short, now);
        }
        history.insert(IP, "lost.test", long, now);
        history.insert(IP, "short.test", short, now);
        assert_eq!(history.entries.len(), MAX_ADDRESSES);
        assert_eq!(history.deadlines.len(), MAX_ADDRESSES);
        assert_eq!(history.skipped.len(), MAX_ADDRESSES);
        assert_eq!(
            history.candidates(&IP, now),
            Ambiguous {
                names: vec![],
                overflow: true
            }
        );
        history.insert(IP, "fresh.test", now + MAX_TTL, short);
        assert_eq!(history.entries.len(), MAX_ADDRESSES - GC_BATCH + 1);
        assert_eq!(
            history.candidates(&IP, short),
            Ambiguous {
                names: vec!["fresh.test".into()],
                overflow: true
            }
        );
        assert_eq!(history.candidates(&IP, long), Unique("fresh.test".into()));
    }
}
