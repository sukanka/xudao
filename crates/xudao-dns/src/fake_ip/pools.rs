use super::*;

/// One lock protects both families, including publication, flush and snapshots.
#[derive(Default)]
pub(crate) struct FakeIpPools {
    pub(super) v4: Option<Pool<Ipv4Addr>>,
    pub(super) v6: Option<Pool<Ipv6Addr>>,
    // Keep a bounded deadline through a disabled family or intervening prefix.
    // A re-enabled pool cannot issue a new owner for an outstanding answer.
    pub(super) held4: Option<Instant>,
    pub(super) held6: Option<Instant>,
    pub(super) retired: bool,
}

impl FakeIpPools {
    pub(crate) fn new(
        v4: Option<IpNet>,
        v6: Option<IpNet>,
        ipv6_enabled: bool,
        capacity: usize,
        mapping_ttl: u64,
        answer_ttl: Duration,
    ) -> Result<Self, DnsError> {
        if v4.is_none() && v6.is_none() {
            return Err(DnsError::Config(
                "fake-IP requires at least one address range".into(),
            ));
        }
        if !ipv6_enabled && let Some(range) = v6 {
            Ipv6Addr::bounds(range)?;
        }
        let v6 = v6.filter(|_| ipv6_enabled);
        // The private profile has one 32 MiB budget for mappings, reservations
        // and both cursors, even when each DNS name is 253 bytes long.
        let limit = if v4.is_some() && v6.is_some() {
            capacity.min(MAX_ENTRIES_LIMIT / 2)
        } else {
            capacity
        };
        Ok(Self {
            v4: v4
                .map(|range| Pool::new(range, limit, mapping_ttl))
                .transpose()?
                .map(|pool| pool.with_answer_ttl(answer_ttl)),
            v6: v6
                .map(|range| Pool::new(range, limit, mapping_ttl))
                .transpose()?
                .map(|pool| pool.with_answer_ttl(answer_ttl)),
            ..Self::default()
        })
    }

    pub(crate) fn ranges(&self) -> [Option<IpNet>; 2] {
        [
            self.v4.as_ref().map(Pool::network),
            self.v6.as_ref().map(Pool::network),
        ]
    }

    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        fn same<A: PoolAddress>(a: &Option<Pool<A>>, b: &Option<Pool<A>>) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => a.same_settings(b),
                (None, None) => true,
                _ => false,
            }
        }
        !self.retired && same(&self.v4, &other.v4) && same(&self.v6, &other.v6)
    }

    pub(crate) fn revision(&self) -> u64 {
        self.v4
            .as_ref()
            .map_or(0, |p| p.revision)
            .wrapping_add(self.v6.as_ref().map_or(0, |p| p.revision))
    }

    pub(crate) fn allocate(
        &mut self,
        domain: &str,
        ipv6: bool,
    ) -> Result<Option<IpAddr>, DnsError> {
        if ipv6 {
            self.v6
                .as_mut()
                .map(|pool| pool.allocate(domain).map(IpAddr::V6))
                .transpose()
        } else {
            self.v4
                .as_mut()
                .map(|pool| pool.allocate(domain).map(IpAddr::V4))
                .transpose()
        }
    }

    pub(crate) fn domain_for_ip(&self, address: IpAddr) -> Option<String> {
        match address {
            IpAddr::V4(ip) => self.v4.as_ref()?.domain_for_ip(ip),
            IpAddr::V6(ip) => self.v6.as_ref()?.domain_for_ip(ip),
        }
    }

    pub(crate) fn flush(&mut self, now: Instant) {
        if self.retired {
            return;
        }
        if let Some(pool) = &mut self.v4 {
            pool.flush(now);
        }
        if let Some(pool) = &mut self.v6 {
            pool.flush(now);
        }
    }

    pub(crate) fn handoff(
        &mut self,
        next: &mut Self,
        now: Instant,
        eligible: impl Fn(&str) -> bool,
    ) {
        if self.retired {
            return;
        }
        self.retired = true;
        // The IPv4-only contract resets ownership on a prefix change. Guard
        // transitions involving a second family, including a temporary disable.
        let dual = self.v6.is_some()
            || next.v6.is_some()
            || self.held4.is_some_and(|deadline| deadline > now)
            || self.held6.is_some_and(|deadline| deadline > now);
        next.held4 = handoff_family(&mut self.v4, &mut next.v4, self.held4, dual, now, &eligible);
        next.held6 = handoff_family(&mut self.v6, &mut next.v6, self.held6, true, now, &eligible);
    }
}

fn handoff_family<A: PoolAddress>(
    previous: &mut Option<Pool<A>>,
    next: &mut Option<Pool<A>>,
    held: Option<Instant>,
    guard_changes: bool,
    now: Instant,
    eligible: &impl Fn(&str) -> bool,
) -> Option<Instant> {
    let held = held.filter(|deadline| *deadline > now);
    let old_range = previous.as_ref().map(Pool::network);
    let new_range = next.as_ref().map(Pool::network);
    if !guard_changes || old_range == new_range {
        if let Some(old) = previous {
            old.handoff(next.as_mut(), now, eligible);
        }
        return held;
    }

    let mut until = held;
    if let Some(old) = previous {
        let latest = old
            .reverse
            .iter()
            .map(|(_, entry)| entry.answer_until)
            .chain(
                old.flushed
                    .as_ref()
                    .map(|reservation| reservation.reuse_after),
            )
            .filter(|deadline| *deadline > now)
            .max();
        old.handoff(None, now, eligible);
        until = until.max(latest);
    }
    if let Some(pool) = next {
        let overlap = old_range.is_some_and(|old| {
            old.contains(&pool.range.network()) || pool.range.contains(&old.network())
        });
        // With a different cursor and bounds we can no longer prove individual
        // slots reusable. A disjoint replacement can start immediately.
        if let Some(reuse_after) = if overlap { until } else { held } {
            pool.flushed = Some(FlushedAddresses {
                reuse_after,
                addresses: None,
            });
        }
    }
    until
}
