//! Member selection for `load-balance` groups.
//!
//! The destination key follows the reference behavior: a hostname pins on its
//! registrable domain so sibling subdomains share a member, and an IP literal
//! pins on its canonical text. Sticky sessions also hash the source address; a
//! flow with no usable destination key keeps the round-robin cursor instead of
//! herding every such flow onto one member. The hash is FNV-1a because it must
//! be stable across reloads and restarts; the reference implementation seeds a
//! per-process map hash and cannot be reproduced across runs anyway.

use std::collections::VecDeque;
use std::collections::hash_map::HashMap;
use std::fmt::{self, Write as _};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use xudao_common::net::IpFamily;
use xudao_config::{LoadBalanceHashKey, LoadBalanceStrategy, ProxyGroup};

use super::{EngineState, SharedState};

/// Buckets tried before a consistent-hash selection falls back to a scan.
pub(super) const HASH_ATTEMPTS: usize = 5;
/// Lifetime of one sticky pin.
const STICKY_TTL: Duration = Duration::from_secs(600);
/// Hard bound on pinned keys per group; retained state survives a reload.
const STICKY_CAPACITY: usize = 1000;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Per-flow material for the hashing strategies.
#[derive(Clone, Copy, Default)]
pub(super) struct Keys {
    destination: Option<u64>,
    source_destination: Option<u64>,
    user: Option<u64>,
    /// Read through [`Keys::family`]; staged for the XUD-914 probe hook.
    #[allow(dead_code)]
    family: Option<IpFamily>,
}

impl Keys {
    /// Build the keys for one admitted flow.
    pub(super) fn new(
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        src_ip: Option<IpAddr>,
        in_user: Option<&str>,
        hashing: bool,
    ) -> Self {
        let family = dst_ip.map(|ip| match ip.to_canonical() {
            IpAddr::V4(_) => IpFamily::V4,
            IpAddr::V6(_) => IpFamily::V6,
        });
        if !hashing {
            // No group hashes flows; carry only the cheap probe context.
            return Self {
                family,
                ..Self::default()
            };
        }
        let destination = destination(host, dst_ip);
        let destination_hash = destination.as_ref().map(|key| {
            let mut hasher = Fnv::new();
            hasher.destination(key);
            hasher.finish()
        });
        // The reference concatenates the source address and the site without a
        // separator. Hash both parts into one stream for the same result.
        let source_destination = (src_ip.is_some() || destination.is_some()).then(|| {
            let mut hasher = Fnv::new();
            if let Some(src) = src_ip {
                let _ = write!(hasher, "{}", src.to_canonical());
            }
            if let Some(key) = destination.as_ref() {
                hasher.destination(key);
            }
            hasher.finish()
        });
        Self {
            destination: destination_hash,
            source_destination,
            user: in_user.map(|user| stable_hash(user.as_bytes())),
            family,
        }
    }

    /// The bucket key for a strategy, or `None` when the flow has to keep the
    /// round-robin behavior. A missing inbound identity keeps the strategy's
    /// destination key instead of herding every anonymous flow onto one member.
    pub(super) fn hash(
        self,
        strategy: LoadBalanceStrategy,
        hash_key: LoadBalanceHashKey,
    ) -> Option<u64> {
        if hash_key == LoadBalanceHashKey::InUser
            && let Some(user) = self.user
        {
            return Some(user);
        }
        match strategy {
            LoadBalanceStrategy::ConsistentHashing => self.destination,
            LoadBalanceStrategy::StickySessions => self.source_destination,
            LoadBalanceStrategy::RoundRobin => None,
        }
    }

    /// Address family of a literal destination, or `None` when the flow target
    /// is a domain. Staged for the XUD-914 probe-ranking hook, which consumes it
    /// per flow through the same selection context.
    #[allow(dead_code)]
    pub(super) fn family(self) -> Option<IpFamily> {
        self.family
    }
}

/// Stable 64-bit FNV-1a.
pub(super) fn stable_hash(bytes: &[u8]) -> u64 {
    let mut hash = Fnv::new();
    hash.write(bytes);
    hash.finish()
}

/// Jump consistent hash: `buckets` maps to a member and only its neighbours
/// move when the bucket count changes.
pub(super) fn jump_hash(mut key: u64, buckets: usize) -> usize {
    if buckets <= 1 {
        return 0;
    }
    let buckets = buckets as i64;
    let mut bucket = -1i64;
    let mut next = 0i64;
    while next < buckets {
        bucket = next;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        let unit = f64::from(1u32 << 31);
        let divisor = f64::from((key >> 33) as u32 + 1);
        next = (((bucket + 1) as f64) * (unit / divisor)) as i64;
    }
    bucket as usize
}

/// Serialize elections for the same flow key across TCP and UDP. A fixed
/// number of shards permits concurrent admissions without retaining flow IDs.
#[derive(Default)]
pub(super) struct Admissions {
    shards: [Mutex<()>; 32],
}

impl EngineState {
    /// The chosen path can contain nested groups using either sticky key.
    /// Take the corresponding locks in order before the first pin lookup and
    /// hold them through publication. No retries can consume extra rotations
    /// or activate a branch that lost the election.
    pub(super) fn admit_route<'a, T>(
        &'a self,
        keys: Option<Keys>,
        mut on_group: impl FnMut(&'a str),
        choose: impl FnOnce(&mut dyn FnMut(&'a str)) -> Option<T>,
    ) -> Option<T> {
        let (Some(locks), Some(keys)) = (&self.sticky_admissions, keys) else {
            return choose(&mut on_group);
        };
        let mut slots = [keys.source_destination, keys.user]
            .map(|key| key.map(|hash| hash as usize % locks.shards.len()));
        slots.sort_unstable();
        let lock = |slot: usize| {
            locks.shards[slot]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let mut path = Vec::new();
        let route = {
            let _first = slots[0].map(lock);
            let _second = slots[1].filter(|slot| Some(*slot) != slots[0]).map(lock);
            choose(&mut |group| path.push(group))?
        };
        // Observers can start another route. Only expose a committed path,
        // after releasing the admission locks.
        for group in path {
            on_group(group);
        }
        Some(route)
    }
}

/// One committed sticky decision. Walks collect these and publish them only
/// after the route they describe is final.
#[derive(Clone)]
pub(super) struct StickyCommit {
    /// Canonical group name the pin belongs to.
    pub(super) group: String,
    pub(super) key: u64,
    /// Index into the group's configured members.
    pub(super) member: usize,
}

/// The members, strategy and hash key the retained pins were chosen for.
#[derive(Clone, PartialEq, Eq)]
struct Definition {
    members: Vec<String>,
    strategy: LoadBalanceStrategy,
    hash_key: LoadBalanceHashKey,
}

impl Definition {
    fn of(group: &ProxyGroup) -> Self {
        Self {
            members: group.members.clone(),
            strategy: group.strategy,
            hash_key: group.hash_key,
        }
    }
}

/// Bounded sticky pins for one group. Keys expire and the oldest entry is
/// evicted, so a reload cannot grow this state without limit.
#[derive(Default)]
pub(super) struct StickySessions {
    entries: HashMap<u64, StickyEntry>,
    order: VecDeque<(u64, u64)>,
    sequence: u64,
    definition: Option<Definition>,
    /// Build generation that owns the retained pins.
    generation: u64,
}

struct StickyEntry {
    member: Box<str>,
    generation: u64,
    at: Instant,
}

impl StickySessions {
    /// Read one pin without mutating the cache. Only the owning build
    /// generation may read, and an expired pin is not authoritative even
    /// before the next publish replaces it.
    pub(super) fn live(&self, key: u64, generation: u64) -> Option<&str> {
        if generation != self.generation {
            return None;
        }
        let entry = self.entries.get(&key)?;
        (entry.at.elapsed() <= STICKY_TTL).then_some(entry.member.as_ref())
    }

    /// Transfer cache ownership to a new build. A changed definition discards
    /// pins, while an unchanged reload keeps them. Runs once per group per
    /// build, so a retired snapshot can never write into newer state.
    pub(super) fn adopt(&mut self, group: &ProxyGroup, generation: u64) {
        if generation <= self.generation {
            return;
        }
        let definition = Definition::of(group);
        if self.definition.as_ref() != Some(&definition) {
            self.clear();
        }
        self.definition = Some(definition);
        self.generation = generation;
    }

    /// Whether this build may publish into the cache.
    fn claim(&mut self, group: &ProxyGroup, generation: u64) -> bool {
        if generation < self.generation {
            return false;
        }
        if generation == self.generation {
            return true;
        }
        self.adopt(group, generation);
        true
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn insert(&mut self, key: u64, member: &str) {
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        self.entries.insert(
            key,
            StickyEntry {
                member: member.into(),
                generation: sequence,
                at: Instant::now(),
            },
        );
        self.order.push_back((key, sequence));
        while self.entries.len() > STICKY_CAPACITY {
            let Some((evicted, sequence)) = self.order.pop_front() else {
                break;
            };
            let stale = self
                .entries
                .get(&evicted)
                .is_some_and(|entry| entry.generation == sequence && evicted != key);
            if stale {
                self.entries.remove(&evicted);
            }
        }
        if self.order.len() > STICKY_CAPACITY * 2 {
            self.order.retain(|(key, sequence)| {
                self.entries
                    .get(key)
                    .is_some_and(|entry| entry.generation == *sequence)
            });
        }
    }
}

/// Run one read-only or fenced operation over the pins of a group.
pub(super) fn with_pins<R>(
    shared: &SharedState,
    canonical: &str,
    work: impl FnOnce(&mut StickySessions) -> R,
) -> Option<R> {
    let counters = shared.group_counters.read().ok()?;
    let group = counters.get(canonical)?;
    let mut sticky = group
        .sticky
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Some(work(&mut sticky))
}

/// Publish one decision chosen by a committed route walk.
pub(super) fn publish(
    shared: &SharedState,
    generation: u64,
    groups: &std::collections::BTreeMap<String, ProxyGroup>,
    commit: StickyCommit,
) {
    let Some(group) = groups.get(&commit.group) else {
        return;
    };
    let Some(member) = group.members.get(commit.member) else {
        return;
    };
    let _ = with_pins(shared, &commit.group, |pins| {
        if pins.claim(group, generation) {
            pins.insert(commit.key, member);
        }
    });
}

/// FNV-1a state that also accepts formatted text, so IP literals hash without
/// allocating a canonical string.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Self(FNV_OFFSET)
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(FNV_PRIME);
        }
    }

    fn destination(&mut self, destination: &Destination<'_>) {
        match destination {
            Destination::Domain(host) => self.write(host.as_bytes()),
            Destination::Ip(ip) => {
                let _ = write!(self, "{}", ip.to_canonical());
            }
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl fmt::Write for Fnv {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.write(text.as_bytes());
        Ok(())
    }
}

enum Destination<'a> {
    Domain(std::borrow::Cow<'a, str>),
    Ip(IpAddr),
}

fn destination<'a>(host: Option<&'a str>, dst_ip: Option<IpAddr>) -> Option<Destination<'a>> {
    if let Some(raw) = host {
        match canonical_host(raw) {
            std::borrow::Cow::Borrowed(host) => {
                if !host.is_empty()
                    && let Ok(ip) = host.parse::<IpAddr>()
                {
                    return Some(Destination::Ip(ip));
                }
                if let Some(site) = psl::domain_str(host) {
                    return Some(Destination::Domain(std::borrow::Cow::Borrowed(site)));
                }
            }
            std::borrow::Cow::Owned(host) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Some(Destination::Ip(ip));
                }
                if let Some(site) = psl::domain_str(&host) {
                    return Some(Destination::Domain(std::borrow::Cow::Owned(
                        site.to_owned(),
                    )));
                }
            }
        }
    }
    dst_ip.map(Destination::Ip)
}

/// Hostnames from sniffing and DNS are already canonical, so only pay for a
/// lowercase copy when the flow actually carries uppercase text.
fn canonical_host(host: &str) -> std::borrow::Cow<'_, str> {
    let host = host.trim().trim_end_matches('.');
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(host.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}
