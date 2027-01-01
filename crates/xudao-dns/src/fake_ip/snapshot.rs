use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

#[cfg(test)]
use super::FakeIpAllocator;
use super::{FakeIpPools, FlushedAddresses, MAX_ENTRIES_LIMIT, Pool, PoolAddress};
use crate::DnsError;

/// Keep the original IPv4 fields at the top level for legacy profiles. Decode
/// the optional IPv6 cursor directly as u128 without a serde value intermediate.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpSnapshot {
    range: String,
    saved_ms: u64,
    next_offset: u128,
    #[serde(deserialize_with = "bounded_list")]
    mappings: Vec<Mapping<Ipv4Addr>>,
    flushed: Option<Reservation<Ipv4Addr>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<PoolSnapshot<Ipv6Addr>>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded_list"
    )]
    retired_ranges: Vec<(String, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "A: Deserialize<'de>"))]
pub(super) struct PoolSnapshot<A> {
    range: String,
    saved_ms: u64,
    next_offset: u128,
    #[serde(deserialize_with = "bounded_list")]
    mappings: Vec<Mapping<A>>,
    flushed: Option<Reservation<A>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Mapping<A> {
    domain: String,
    address: A,
    expires_ms: u64,
    answer_until_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "A: Deserialize<'de>"))]
struct Reservation<A> {
    until_ms: u64,
    whole_pool: bool,
    #[serde(deserialize_with = "bounded_list")]
    addresses: Vec<A>,
}

fn bounded_list<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct List<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for List<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded fake-IP table")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element()? {
                if values.len() == MAX_ENTRIES_LIMIT {
                    return Err(A::Error::custom("fake-IP table exceeds its capacity"));
                }
                values.push(value);
            }
            Ok(values)
        }
    }
    de.deserialize_seq(List(std::marker::PhantomData))
}

fn invalid() -> DnsError {
    DnsError::Config("invalid fake-IP snapshot [profile-fake-ip-invalid]".into())
}

// Round client deadlines up so checkpoint precision cannot shorten a reservation.
fn reserved_until(until: Instant, now: Instant, wall: u64) -> u64 {
    let remaining = until.saturating_duration_since(now);
    wall.saturating_add(remaining.as_nanos().div_ceil(1_000_000) as u64)
}

impl FakeIpSnapshot {
    pub(crate) fn wall_clock_ms() -> Result<u64, DnsError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .ok_or_else(invalid)
    }
}

impl FakeIpPools {
    pub(crate) fn snapshot(&self, now: Instant, wall: u64) -> FakeIpSnapshot {
        let ipv4 = self
            .v4
            .as_ref()
            .map(|pool| pool.snapshot(now, wall))
            .unwrap_or_else(|| PoolSnapshot {
                range: String::new(),
                saved_ms: wall,
                next_offset: 0,
                mappings: Vec::new(),
                flushed: None,
            });
        FakeIpSnapshot {
            range: ipv4.range,
            saved_ms: wall,
            next_offset: ipv4.next_offset,
            mappings: ipv4.mappings,
            flushed: ipv4.flushed,
            ipv6: self.v6.as_ref().map(|pool| pool.snapshot(now, wall)),
            retired_ranges: self
                .held
                .iter()
                .filter(|(_, until)| *until > now)
                .map(|(net, until)| (net.to_string(), reserved_until(*until, now, wall)))
                .collect(),
        }
    }

    pub(crate) fn restore(
        &mut self,
        snapshot: FakeIpSnapshot,
        now: Instant,
        wall: u64,
        eligible: impl Fn(&str) -> bool,
    ) -> Result<(), DnsError> {
        if self.retired || self.revision() != 0 || !self.held.is_empty() || snapshot.saved_ms > wall
        {
            return Err(invalid());
        }
        let saved = snapshot.saved_ms;
        super::check_range_limit(snapshot.retired_ranges.len())?;
        let mut stored = Self::default();
        for (network, deadline) in snapshot.retired_ranges {
            let range = network.parse::<ipnet::IpNet>().map_err(|_| invalid())?;
            if deadline.saturating_sub(saved) > 60_000
                || range != range.trunc()
                || matches!(range, ipnet::IpNet::V6(_)) && Ipv6Addr::bounds(range).is_err()
                || stored.held.iter().any(|(old, _)| *old == range)
            {
                return Err(invalid());
            }
            if deadline > wall {
                stored
                    .held
                    .push((range, now + Duration::from_millis(deadline - wall)));
            }
        }
        let dual = !snapshot.range.is_empty() && snapshot.ipv6.is_some();
        let limit = if dual {
            MAX_ENTRIES_LIMIT / 2
        } else {
            MAX_ENTRIES_LIMIT
        };
        // Validate both indexes and their original ranges before touching the
        // destination. Handoff then applies current capacity, policy and TTLs.
        if snapshot.range.is_empty() {
            if snapshot.next_offset != 0
                || !snapshot.mappings.is_empty()
                || snapshot.flushed.is_some()
            {
                return Err(invalid());
            }
        } else {
            let ipv4 = PoolSnapshot {
                range: snapshot.range,
                saved_ms: saved,
                next_offset: snapshot.next_offset,
                mappings: snapshot.mappings,
                flushed: snapshot.flushed,
            };
            stored.v4 = Some(ipv4.validated(self.v4.as_ref(), limit, now, wall)?);
        }
        if let Some(ipv6) = snapshot.ipv6 {
            if ipv6.saved_ms != saved {
                return Err(invalid());
            }
            stored.v6 = Some(ipv6.validated(self.v6.as_ref(), limit, now, wall)?);
        }
        stored.handoff(self, now, eligible)
    }
}

impl<A: PoolAddress> PoolSnapshot<A> {
    fn validated(
        self,
        current: Option<&Pool<A>>,
        limit: usize,
        now: Instant,
        wall: u64,
    ) -> Result<Pool<A>, DnsError> {
        if self.mappings.len() > limit
            || self
                .flushed
                .as_ref()
                .is_some_and(|set| set.addresses.len() > limit)
        {
            return Err(invalid());
        }
        let range = self.range.parse().map_err(|_| invalid())?;
        let ttl = current.map_or(super::MAX_MAPPING_TTL_SECS, |pool| {
            pool.mapping_ttl.as_secs()
        });
        let mut pool = Pool::<A>::new(range, limit, ttl).map_err(|_| invalid())?;
        if self.range != pool.network().to_string()
            || (matches!(range, ipnet::IpNet::V6(_))
                && self.mappings.iter().any(|row| !pool.usable(row.address)))
        {
            return Err(invalid());
        }
        pool.restore(self, now, wall, |_| true)?;
        Ok(pool)
    }
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c == '-' || c == '_' || c.is_alphanumeric() && !c.is_ascii_uppercase())
        })
        && hickory_proto::rr::Name::from_utf8(name).is_ok()
}

impl<A: PoolAddress> Pool<A> {
    fn usable(&self, ip: A) -> bool {
        ip.bits()
            .checked_sub(self.network)
            .is_some_and(|offset| (self.first_offset..=self.last_offset).contains(&offset))
    }

    pub(super) fn snapshot(&self, now: Instant, wall: u64) -> PoolSnapshot<A> {
        let deadline = |expires: Instant| {
            wall.saturating_add(expires.saturating_duration_since(now).as_millis() as u64)
        };
        let mut flushed = self
            .flushed
            .as_ref()
            .filter(|set| set.reuse_after > now)
            .cloned();
        let mut mappings = Vec::new();
        for (&address, entry) in self.reverse.iter() {
            if entry.expires <= now
                || entry.domain.len() > 253
                || entry
                    .domain
                    .bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\'))
            {
                FlushedAddresses::reserve(
                    &mut flushed,
                    self.max_entries,
                    address,
                    now,
                    entry.answer_until,
                );
                continue;
            }
            mappings.push(Mapping {
                domain: entry.domain.to_string(),
                address,
                expires_ms: deadline(entry.expires),
                answer_until_ms: reserved_until(entry.answer_until, now, wall),
            });
        }
        PoolSnapshot {
            range: self.range.trunc().to_string(),
            saved_ms: wall,
            next_offset: self.next_offset,
            mappings,
            flushed: flushed.map(|set| Reservation {
                until_ms: reserved_until(set.reuse_after, now, wall),
                whole_pool: set.addresses.is_none(),
                addresses: set
                    .addresses
                    .as_deref()
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect(),
            }),
        }
    }

    /// Install a complete validated pair of indexes into an unused allocator.
    pub(super) fn restore(
        &mut self,
        snapshot: PoolSnapshot<A>,
        now: Instant,
        wall: u64,
        eligible: impl Fn(&str) -> bool,
    ) -> Result<(), DnsError> {
        if self.retired || self.revision != 0 {
            return Err(invalid());
        }
        if snapshot.range != self.range.trunc().to_string() {
            return Ok(());
        }
        if snapshot.saved_ms > wall
            || !(self.first_offset..=self.last_offset).contains(&snapshot.next_offset)
        {
            return Err(invalid());
        }
        let mut next = Self::new(self.range, self.max_entries, self.mapping_ttl.as_secs())?
            .with_answer_ttl(self.answer_ttl);
        next.next_offset = snapshot.next_offset;
        if let Some(set) = snapshot.flushed.filter(|set| set.until_ms > wall) {
            if set.until_ms - snapshot.saved_ms > 60_000
                || set.whole_pool && !set.addresses.is_empty()
                || set.addresses.iter().any(|ip| !next.usable(*ip))
            {
                return Err(invalid());
            }
            let addresses = if set.whole_pool || set.addresses.len() > next.max_entries {
                None
            } else {
                Some(Arc::new(set.addresses.into_iter().collect::<HashSet<_>>()))
            };
            next.flushed = Some(FlushedAddresses {
                addresses,
                reuse_after: now + Duration::from_millis(set.until_ms - wall),
            });
        }
        let mut mappings = snapshot.mappings;
        mappings.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.expires_ms));
        let mut legacy_idns = Vec::new();
        for Mapping {
            domain,
            address,
            expires_ms,
            answer_until_ms,
        } in mappings
        {
            if !next.usable(address) || (expires_ms <= wall && answer_until_ms <= wall) {
                continue;
            }
            if expires_ms.saturating_sub(snapshot.saved_ms) > next.mapping_ttl.as_millis() as u64
                || answer_until_ms.saturating_sub(snapshot.saved_ms) > 60_000
                || next.forward.contains_key(domain.as_str())
                || next.reverse.get(address).is_some()
                || next
                    .flushed
                    .as_ref()
                    .and_then(|set| set.addresses.as_ref())
                    .is_some_and(|ips| ips.contains(&address))
            {
                return Err(invalid());
            }
            let answer_until = now + Duration::from_millis(answer_until_ms.saturating_sub(wall));
            let ascii = (!domain.is_ascii() && valid_domain(&domain))
                .then(|| xudao_common::domain::normalize_labels(&domain));
            let key = ascii.as_deref().unwrap_or(&domain);
            if expires_ms <= wall
                || !key.is_ascii()
                || !valid_domain(key)
                || !eligible(key)
                || next.forward.len() == next.max_entries
            {
                FlushedAddresses::reserve(
                    &mut next.flushed,
                    next.max_entries,
                    address,
                    now,
                    answer_until,
                );
                continue;
            }
            let expires = now + Duration::from_millis(expires_ms - wall);
            let last_used = expires.checked_sub(next.mapping_ttl).unwrap_or(now);
            if let Some(ascii) = ascii {
                legacy_idns.push((address, ascii));
            }
            next.insert(domain, address, last_used, expires, answer_until);
        }
        // Old mixed-case queries could allocate separate Unicode and ASCII
        // keys. Validate the original indexes first. Keep both addresses live
        // on a collision, but only refresh the ASCII key on new queries.
        for (address, ascii) in legacy_idns {
            if next.forward.contains_key(ascii.as_str()) {
                continue;
            }
            let entry = next.reverse.get_mut(address).ok_or_else(invalid)?;
            next.forward.remove(&entry.domain);
            entry.domain = ascii.into();
            next.forward.insert(Arc::clone(&entry.domain), address);
        }
        next.revision = 1;
        *self = next;
        Ok(())
    }

    /// Commit a full reload under the old allocator lock. Queries pinned to the retired
    /// resolver can still read reverse mappings but cannot mint conflicting DNS answers.
    pub(crate) fn handoff(
        &mut self,
        next: Option<&mut Self>,
        now: Instant,
        eligible: impl Fn(&str) -> bool,
    ) {
        if self.retired {
            return;
        }
        self.retired = true;
        // Only the live allocator answers DNS. Move its forward index, leaving
        // pinned resolvers a read-only view of the original reverse mappings.
        let forward = std::mem::take(&mut self.forward);
        let Some(next) = next else { return };
        if self.range.trunc() != next.range.trunc() {
            return;
        }
        next.forward = forward;
        next.reverse = self.reverse.clone();
        next.next_offset = self.next_offset;
        next.next_sequence = self.next_sequence;
        next.flushed = self
            .flushed
            .as_ref()
            .filter(|set| set.reuse_after > now)
            .cloned();
        if let Some(set) = &mut next.flushed
            && set
                .addresses
                .as_ref()
                .is_some_and(|ips| ips.len() > next.max_entries)
        {
            set.addresses = None;
        }
        let mut kept = 0;
        for (&address, entry) in self.reverse.iter() {
            let expires = entry.expires.min(entry.last_used + next.mapping_ttl);
            if expires <= now || kept == next.max_entries || !eligible(&entry.domain) {
                next.remove(address, now);
                continue;
            }
            kept += 1;
            if expires != entry.expires
                && let Some(updated) = next.reverse.get_mut(address)
            {
                updated.expires = expires;
            }
        }
        if next.max_entries < self.max_entries {
            next.forward.shrink_to_fit();
        }
        next.revision = 1;
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
