use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use crate::error::DnsError;

mod pools;
mod snapshot;
pub(crate) use pools::{FakeIpPools, check_range_limit};
pub use snapshot::FakeIpSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    /// Domains matching the filter are resolved normally; everything else is
    /// assigned a fake IP.
    Blacklist,
    /// Only domains matching the filter are assigned a fake IP.
    Whitelist,
}

pub(crate) const DEFAULT_FAKE_IP_RANGE: &str = "198.18.0.0/15";
const MAX_ENTRIES_LIMIT: usize = 65_536;
const MAX_MAPPING_TTL_SECS: u64 = 86_400;

pub(crate) trait PoolAddress: Copy + Hash + Eq {
    fn bits(self) -> u128;
    fn address(bits: u128) -> Self;
    fn bounds(range: IpNet) -> Result<(u128, u128, u128), DnsError>;
}

impl PoolAddress for Ipv4Addr {
    fn bits(self) -> u128 {
        u128::from(u32::from(self))
    }

    fn address(bits: u128) -> Self {
        Self::from(bits as u32)
    }

    fn bounds(range: IpNet) -> Result<(u128, u128, u128), DnsError> {
        let IpNet::V4(network) = range else {
            return Err(DnsError::Unsupported(
                "fake-IP range must be an IPv4 network".to_string(),
            ));
        };
        // Keep the existing IPv4 cursor and the /31 and /32 pool semantics.
        let prefix = network.prefix_len();
        let size = 1u128 << (32 - prefix);
        let (first, last) = if prefix <= 30 {
            (1, size - 2)
        } else {
            (0, size - 1)
        };
        Ok((network.network().bits(), first, last))
    }
}

impl PoolAddress for Ipv6Addr {
    fn bits(self) -> u128 {
        u128::from(self)
    }

    fn address(bits: u128) -> Self {
        Self::from(bits)
    }

    fn bounds(range: IpNet) -> Result<(u128, u128, u128), DnsError> {
        let IpNet::V6(network) = range else {
            return Err(DnsError::Config(
                "fake-IP range6 must be an IPv6 network".into(),
            ));
        };
        let base = network.network();
        if network.prefix_len() > 125
            || base.is_unspecified()
            || base.is_loopback()
            || base.is_multicast()
            || base.is_unicast_link_local()
            || base.to_ipv4_mapped().is_some()
            || network.contains(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())
            || network.contains(&Ipv6Addr::from(0xfe80u128 << 112))
            || network.contains(&Ipv6Addr::from(0xff00u128 << 112))
        {
            return Err(DnsError::Config("fake-IP range6 must be an unmapped unicast IPv6 pool with a prefix length at most 125".into()));
        }
        // Mihomo reserves the first four addresses and the final address.
        Ok((base.bits(), 4, (u128::MAX >> network.prefix_len()) - 1))
    }
}

#[derive(Clone)]
struct ReverseEntry {
    domain: Arc<str>,
    expires: Instant,
    // A client can still hold an older answer after a reload shortens the TTL.
    answer_until: Instant,
    last_used: Instant,
    sequence: u64,
}

type ReversePage<A> = HashMap<A, ReverseEntry>;

/// Retired resolvers need the exact bindings and deadlines they saw at handoff.
/// Share the directory and split only the affected 64-address page on a write.
#[derive(Clone)]
struct ReverseIndex<A> {
    pages: Arc<HashMap<u128, Arc<ReversePage<A>>>>,
}

impl<A> Default for ReverseIndex<A> {
    fn default() -> Self {
        Self {
            pages: Arc::default(),
        }
    }
}

impl<A: PoolAddress> ReverseIndex<A> {
    fn page(address: A) -> u128 {
        address.bits() >> 6
    }

    fn get(&self, address: A) -> Option<&ReverseEntry> {
        self.pages.get(&Self::page(address))?.get(&address)
    }

    fn get_mut(&mut self, address: A) -> Option<&mut ReverseEntry> {
        let page = Arc::make_mut(&mut self.pages).get_mut(&Self::page(address))?;
        Arc::make_mut(page).get_mut(&address)
    }

    fn insert(&mut self, address: A, entry: ReverseEntry) {
        let page = Arc::make_mut(&mut self.pages)
            .entry(Self::page(address))
            .or_default();
        Arc::make_mut(page).insert(address, entry);
    }

    fn remove(&mut self, address: A) -> Option<ReverseEntry> {
        let pages = Arc::make_mut(&mut self.pages);
        let key = Self::page(address);
        let page = Arc::make_mut(pages.get_mut(&key)?);
        let removed = page.remove(&address);
        if page.is_empty() {
            pages.remove(&key);
        }
        removed
    }

    fn iter(&self) -> impl Iterator<Item = (&A, &ReverseEntry)> {
        self.pages.values().flat_map(|page| page.iter())
    }
}

#[derive(Clone)]
struct FlushedAddresses<A> {
    reuse_after: Instant,
    // None reserves the whole pool if overlapping flushes exceed max_entries.
    addresses: Option<Arc<HashSet<A>>>,
}

impl<A: PoolAddress> FlushedAddresses<A> {
    fn reserve(
        reservations: &mut Option<Self>,
        max_entries: usize,
        address: A,
        now: Instant,
        until: Instant,
    ) {
        if until <= now {
            return;
        }
        if reservations
            .as_ref()
            .is_some_and(|set| set.reuse_after <= now)
        {
            *reservations = None;
        }
        let set = reservations.get_or_insert_with(|| Self {
            reuse_after: until,
            addresses: Some(Arc::default()),
        });
        set.reuse_after = set.reuse_after.max(until);
        if let Some(addresses) = &mut set.addresses {
            Arc::make_mut(addresses).insert(address);
            if addresses.len() > max_entries {
                set.addresses = None;
            }
        }
    }
}

#[cfg(test)]
type FakeIpAllocator = Pool<Ipv4Addr>;

/// Bounded fake-IP allocator with a stable domain -> address mapping and a
/// TTL-bounded reverse mapping.
pub(crate) struct Pool<A> {
    range: IpNet,
    network: u128,
    first_offset: u128,
    last_offset: u128,
    next_offset: u128,
    max_entries: usize,
    mapping_ttl: Duration,
    answer_ttl: Duration,
    next_sequence: u64,
    pub(crate) revision: u64,
    retired: bool,
    forward: HashMap<Arc<str>, A>,
    reverse: ReverseIndex<A>,
    flushed: Option<FlushedAddresses<A>>,
}

impl<A: PoolAddress> Pool<A> {
    pub fn new(range: IpNet, max_entries: usize, mapping_ttl_secs: u64) -> Result<Self, DnsError> {
        let (network, first_offset, last_offset) = A::bounds(range)?;
        let capacity = last_offset - first_offset + 1;
        let max_entries = max_entries.clamp(1, MAX_ENTRIES_LIMIT) as u128;
        let max_entries = max_entries.min(capacity) as usize;

        Ok(Self {
            range,
            network,
            first_offset,
            last_offset,
            next_offset: first_offset,
            max_entries,
            mapping_ttl: Duration::from_secs(mapping_ttl_secs.clamp(1, MAX_MAPPING_TTL_SECS)),
            answer_ttl: Duration::from_secs(1),
            next_sequence: 0,
            revision: 0,
            retired: false,
            forward: HashMap::new(),
            reverse: ReverseIndex::default(),
            flushed: None,
        })
    }

    pub(crate) fn with_answer_ttl(mut self, ttl: Duration) -> Self {
        self.answer_ttl = ttl;
        self
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.range == other.range
            && self.max_entries == other.max_entries
            && self.mapping_ttl == other.mapping_ttl
            && self.answer_ttl == other.answer_ttl
    }

    pub(crate) fn network(&self) -> IpNet {
        self.range.trunc()
    }

    #[cfg(test)]
    pub fn contains(&self, address: IpAddr) -> bool {
        self.range.contains(&address)
    }

    pub(crate) fn flush(&mut self, now: Instant) {
        if self.reverse.pages.is_empty() {
            return;
        }
        self.revision = self.revision.wrapping_add(1);
        let deadline = now + self.answer_ttl;
        for (&address, entry) in self.reverse.iter() {
            FlushedAddresses::reserve(
                &mut self.flushed,
                self.max_entries,
                address,
                now,
                deadline.max(entry.answer_until),
            );
        }
        self.forward.clear();
        self.reverse = ReverseIndex::default();
    }

    /// Return the stable fake address for `domain`, allocating one if needed.
    pub fn allocate(&mut self, domain: &str) -> Result<A, DnsError> {
        self.allocate_at(domain, Instant::now())
    }

    pub fn domain_for_ip(&self, address: A) -> Option<String> {
        self.domain_for_ip_at(address, Instant::now())
    }

    pub(crate) fn allocate_at(&mut self, domain: &str, now: Instant) -> Result<A, DnsError> {
        if self.retired {
            return Err(DnsError::Resolve(
                "fake-IP resolver has been replaced".into(),
            ));
        }
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Err(DnsError::Config(
                "cannot allocate a fake IP for an empty domain".to_string(),
            ));
        }

        // A repeated answer extends the lifetime of an existing assignment.
        self.revision = self.revision.wrapping_add(1);
        if let Some(address) = self.refresh(&domain, now) {
            return Ok(address);
        }

        if self.forward.len() >= self.max_entries {
            self.evict(now);
        }
        let exhausted = || DnsError::Resolve("fake-IP address range is exhausted".into());
        let capacity = self.last_offset - self.first_offset + 1;
        let reserved = self
            .flushed
            .as_ref()
            .filter(|set| now < set.reuse_after)
            .map(|set| set.addresses.as_deref().ok_or_else(exhausted))
            .transpose()?;
        let reserved_count = reserved.map_or(0, HashSet::len);
        // Leave live mappings intact if eviction would still leave no safe address.
        let mut victim = None;
        let mut reusable = None;
        if self.forward.len() >= self.max_entries
            && let Some((&address, entry)) = self
                .reverse
                .iter()
                .min_by_key(|(_, entry)| (entry.last_used, entry.sequence))
        {
            victim = Some(address);
            if entry.answer_until <= now {
                reusable = Some(address);
            } else if reserved_count >= self.max_entries {
                return Err(exhausted());
            }
        }
        let occupied = reserved_count + self.forward.len();
        if reusable.is_none() && occupied as u128 >= capacity {
            return Err(exhausted());
        }
        // At most `occupied` distinct addresses can block the cursor, even
        // when the network is a sparse IPv6 /64 or larger.
        for _ in 0..=occupied {
            let offset = self.next_offset;
            self.next_offset = if offset >= self.last_offset {
                self.first_offset
            } else {
                offset + 1
            };
            let address = A::address(self.network + offset);
            if (reusable == Some(address) || self.reverse.get(address).is_none())
                && reserved.is_none_or(|ips| !ips.contains(&address))
            {
                if let Some(oldest) = victim {
                    self.remove(oldest, now);
                }
                self.insert(
                    domain,
                    address,
                    now,
                    now + self.mapping_ttl,
                    now + self.answer_ttl,
                );
                return Ok(address);
            }
        }

        Err(exhausted())
    }

    #[cfg(test)]
    pub(crate) fn lookup_at(&mut self, domain: &str, now: Instant) -> Option<A> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.refresh(&domain, now)
    }

    fn refresh(&mut self, domain: &str, now: Instant) -> Option<A> {
        let address = *self.forward.get(domain)?;
        let entry = self.reverse.get_mut(address)?;
        if entry.expires <= now {
            self.remove(address, now);
            return None;
        }
        entry.last_used = now;
        entry.expires = now + self.mapping_ttl;
        entry.answer_until = entry.answer_until.max(now + self.answer_ttl);
        Some(address)
    }

    pub(crate) fn domain_for_ip_at(&self, address: A, now: Instant) -> Option<String> {
        let entry = self.reverse.get(address)?;
        if entry.expires <= now {
            return None;
        }
        Some(entry.domain.to_string())
    }

    fn evict(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .reverse
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(address, _)| *address)
            .collect();
        for address in expired {
            self.remove(address, now);
        }
    }

    fn insert(
        &mut self,
        domain: String,
        address: A,
        last_used: Instant,
        expires: Instant,
        answer_until: Instant,
    ) {
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let domain: Arc<str> = domain.into();
        self.forward.insert(Arc::clone(&domain), address);
        self.reverse.insert(
            address,
            ReverseEntry {
                domain,
                expires,
                answer_until,
                last_used,
                sequence: self.next_sequence,
            },
        );
    }

    fn remove(&mut self, address: A, now: Instant) {
        if let Some(entry) = self.reverse.remove(address) {
            self.forward.remove(&entry.domain);
            FlushedAddresses::reserve(
                &mut self.flushed,
                self.max_entries,
                address,
                now,
                entry.answer_until,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    fn allocator() -> FakeIpAllocator {
        FakeIpAllocator::new(
            IpNet::from_str("198.18.0.0/16").expect("range"),
            65_536,
            3600,
        )
        .expect("allocator")
    }

    #[test]
    fn allocation_is_stable_and_reversible() {
        let mut allocator = allocator();
        let now = Instant::now();
        let first = allocator.allocate_at("example.com", now).expect("allocate");
        let second = allocator
            .allocate_at("example.com", now + Duration::from_secs(2))
            .expect("allocate again");
        assert_eq!(first, second);
        assert!(allocator.contains(IpAddr::V4(first)));
        assert_eq!(
            allocator
                .domain_for_ip_at(first, now + Duration::from_secs(2))
                .as_deref(),
            Some("example.com")
        );
        assert_eq!(allocator.len(), 1);
    }

    #[test]
    fn distinct_domains_get_distinct_addresses() {
        let mut allocator = allocator();
        let now = Instant::now();
        let first = allocator.allocate_at("one.example", now).expect("one");
        let second = allocator.allocate_at("two.example", now).expect("two");
        assert_ne!(first, second);
        assert_eq!(
            allocator.domain_for_ip_at(first, now).as_deref(),
            Some("one.example")
        );
        assert_eq!(
            allocator.domain_for_ip_at(second, now).as_deref(),
            Some("two.example")
        );
    }

    #[test]
    fn flush_clears_both_maps_and_reserves_addresses_across_wraparound() {
        let range = "198.18.0.0/30".parse().expect("two hosts");
        let now = Instant::now();
        let ttl = Duration::from_secs(5);
        let mut allocator = FakeIpAllocator::new(range, 2, 60)
            .expect("allocator")
            .with_answer_ttl(ttl);
        let first = allocator.allocate_at("one.test", now).expect("first");
        allocator.flush(now);
        assert!(allocator.lookup_at("one.test", now).is_none());
        assert!(allocator.domain_for_ip_at(first, now).is_none());

        let second = allocator.allocate_at("two.test", now).expect("second");
        assert_ne!(first, second);
        allocator.flush(now);
        assert!(allocator.domain_for_ip_at(second, now).is_none());
        assert!(allocator.allocate_at("three.test", now).is_err());
        allocator.flush(now + Duration::from_secs(4));
        assert_eq!(
            allocator.allocate_at("three.test", now + ttl).ok(),
            Some(first)
        );
    }

    #[test]
    fn overlapping_flushes_bound_address_reservations() {
        let range = "198.18.0.0/24".parse().expect("range");
        let now = Instant::now();
        let ttl = Duration::from_secs(5);
        let mut allocator = FakeIpAllocator::new(range, 1, 60)
            .expect("allocator")
            .with_answer_ttl(ttl);
        allocator.allocate_at("one.test", now).expect("first");
        allocator.flush(now);
        allocator.allocate_at("two.test", now).expect("second");
        let later = now + Duration::from_secs(1);
        allocator.flush(later);
        assert!(allocator.allocate_at("three.test", now + ttl).is_err());
        assert!(allocator.allocate_at("three.test", later + ttl).is_ok());
    }

    #[test]
    fn reverse_mapping_expires() {
        let mut allocator = allocator();
        let now = Instant::now();
        let address = allocator
            .allocate_at("expire.example", now)
            .expect("allocate");
        assert!(
            allocator
                .domain_for_ip_at(address, now + Duration::from_secs(3599))
                .is_some()
        );
        assert!(
            allocator
                .domain_for_ip_at(address, now + Duration::from_secs(3601))
                .is_none()
        );
        assert!(
            allocator
                .lookup_at("expire.example", now + Duration::from_secs(3601))
                .is_none()
        );
    }

    #[test]
    fn allocation_starts_at_the_first_host_address() {
        let mut allocator = allocator();
        let address = allocator
            .allocate_at("first.example", Instant::now())
            .expect("allocate");
        assert_eq!(address, Ipv4Addr::new(198, 18, 0, 1));
    }

    #[test]
    fn table_eviction_is_bounded() {
        let range = IpNet::from_str("198.18.0.0/24").expect("range");
        let mut allocator = FakeIpAllocator::new(range, 2, 60).expect("allocator");
        let now = Instant::now();
        allocator.allocate_at("one.example", now).expect("one");
        allocator.allocate_at("two.example", now).expect("two");
        allocator.allocate_at("three.example", now).expect("three");
        assert_eq!(allocator.len(), 2);
        assert!(allocator.lookup_at("one.example", now).is_none());
    }
}
