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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xudao_common::net::IpFamily;
use xudao_config::{LoadBalanceHashKey, LoadBalanceStrategy};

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

/// Spread a fresh sticky pin. Like the reference, the value only has to vary
/// between selections of a new key, so wall-clock nanoseconds are enough.
pub(super) fn entropy() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64)
}

/// Bounded sticky pins for one group. Keys expire and the oldest entry is
/// evicted, so a reload cannot grow this state without limit.
#[derive(Default)]
pub(super) struct StickySessions {
    entries: HashMap<u64, StickyEntry>,
    order: VecDeque<(u64, u64)>,
    generation: u64,
}

struct StickyEntry {
    member: Box<str>,
    generation: u64,
    at: Instant,
}

impl StickySessions {
    /// The pinned member of `key`, when the pin is still inside its lifetime.
    pub(super) fn get(&mut self, key: u64) -> Option<&str> {
        let entry = self.entries.get(&key)?;
        if entry.at.elapsed() <= STICKY_TTL {
            return Some(&entry.member);
        }
        self.entries.remove(&key);
        None
    }

    /// Drop every pin. A replaced member list is the only caller today.
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub(super) fn insert(&mut self, key: u64, member: &str) {
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.entries.insert(
            key,
            StickyEntry {
                member: member.into(),
                generation,
                at: Instant::now(),
            },
        );
        self.order.push_back((key, generation));
        while self.entries.len() > STICKY_CAPACITY {
            let Some((evicted, generation)) = self.order.pop_front() else {
                break;
            };
            let stale = self
                .entries
                .get(&evicted)
                .is_some_and(|entry| entry.generation == generation && evicted != key);
            if stale {
                self.entries.remove(&evicted);
            }
        }
        if self.order.len() > STICKY_CAPACITY * 2 {
            self.order.retain(|(key, generation)| {
                self.entries
                    .get(key)
                    .is_some_and(|entry| entry.generation == *generation)
            });
        }
    }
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
