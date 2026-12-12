use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::{FakeIpAllocator, FlushedAddresses, MAX_ENTRIES_LIMIT};
use crate::DnsError;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIpSnapshot {
    range: String,
    saved_ms: u64,
    next_offset: u64,
    #[serde(deserialize_with = "bounded_list")]
    mappings: Vec<Mapping>,
    flushed: Option<Reservation>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Mapping {
    domain: String,
    address: Ipv4Addr,
    expires_ms: u64,
    answer_until_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    until_ms: u64,
    whole_pool: bool,
    #[serde(deserialize_with = "bounded_list")]
    addresses: Vec<Ipv4Addr>,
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

impl FakeIpSnapshot {
    pub(crate) fn wall_clock_ms() -> Result<u64, DnsError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .ok_or_else(invalid)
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

impl FakeIpAllocator {
    fn usable(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(self.network)
            .is_some_and(|offset| {
                (self.first_offset..=self.last_offset).contains(&u64::from(offset))
            })
    }

    pub(crate) fn snapshot(&self, now: Instant, wall: u64, answer_ttl: Duration) -> FakeIpSnapshot {
        let deadline = |expires: Instant| {
            wall.saturating_add(expires.saturating_duration_since(now).as_millis() as u64)
        };
        FakeIpSnapshot {
            range: self.range.trunc().to_string(),
            saved_ms: wall,
            next_offset: self.next_offset,
            mappings: self
                .reverse
                .iter()
                .filter(|(_, entry)| entry.expires > now && entry.domain.len() <= 253)
                .map(|(address, entry)| Mapping {
                    domain: entry.domain.to_string(),
                    address: *address,
                    expires_ms: deadline(entry.expires),
                    answer_until_ms: deadline(entry.last_used + answer_ttl),
                })
                .collect(),
            flushed: self
                .flushed
                .as_ref()
                .filter(|set| set.reuse_after > now)
                .map(|set| Reservation {
                    until_ms: deadline(set.reuse_after),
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
    pub(crate) fn restore(
        &mut self,
        snapshot: FakeIpSnapshot,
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
        let mut next = Self::new(self.range, self.max_entries, self.mapping_ttl.as_secs())?;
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
        for Mapping {
            domain,
            address,
            expires_ms,
            answer_until_ms,
        } in mappings
        {
            if expires_ms <= wall || !next.usable(address) {
                continue;
            }
            if expires_ms - snapshot.saved_ms > next.mapping_ttl.as_millis() as u64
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
            if !valid_domain(&domain)
                || !eligible(&domain)
                || next.forward.len() == next.max_entries
            {
                if answer_until_ms > wall {
                    next.reserve_until(
                        address,
                        now + Duration::from_millis(answer_until_ms - wall),
                    );
                }
                continue;
            }
            let expires = now + Duration::from_millis(expires_ms - wall);
            let last_used = expires.checked_sub(next.mapping_ttl).unwrap_or(now);
            next.insert(domain, address, last_used, expires);
        }
        next.revision = 1;
        *self = next;
        Ok(())
    }

    fn reserve_until(&mut self, address: Ipv4Addr, deadline: Instant) {
        let set = self.flushed.get_or_insert_with(|| FlushedAddresses {
            reuse_after: deadline,
            addresses: Some(Arc::default()),
        });
        set.reuse_after = set.reuse_after.max(deadline);
        if let Some(addresses) = &mut set.addresses {
            Arc::make_mut(addresses).insert(address);
            if addresses.len() > self.max_entries {
                set.addresses = None;
            }
        }
    }

    /// Commit a full reload under the old allocator lock. Queries pinned to the retired
    /// resolver can still read reverse mappings but cannot mint conflicting DNS answers.
    pub(crate) fn handoff(
        &mut self,
        next: Option<&mut Self>,
        now: Instant,
        answer_ttl: Duration,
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
                next.remove(address);
                let until = entry.last_used + answer_ttl;
                if until > now {
                    next.reserve_until(address, until);
                }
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
