use super::*;

/// Bound exact retired ranges. Never coalesce them into unrelated LAN space.
pub(crate) fn check_range_limit(count: usize) -> Result<(), DnsError> {
    if count > 32 {
        return Err(DnsError::Policy(
            "too many unexpired Fake-IP ranges during reload",
        ));
    }
    Ok(())
}

/// One lock protects both families, including publication, flush and snapshots.
#[derive(Default)]
pub(crate) struct FakeIpPools {
    pub(super) v4: Option<Pool<Ipv4Addr>>,
    pub(super) v6: Option<Pool<Ipv6Addr>>,
    pub(crate) held: Vec<(IpNet, Instant)>,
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
    ) -> Result<(), DnsError> {
        if self.retired {
            return Ok(());
        }
        let mut held: Vec<_> = self
            .held
            .iter()
            .copied()
            .filter(|(_, until)| *until > now)
            .collect();
        // The IPv4-only contract resets ownership on a prefix change. Guard
        // transitions involving a second family, including a temporary disable.
        if self.v6.is_some() || next.v6.is_some() || !held.is_empty() {
            // Disabling the IPv6 pool retires the IPv4 LAN override too.
            // Preserve answers issued under it even if the allocator survives.
            let next_v4 = if self.v6.is_some() && next.v6.is_none() {
                &None
            } else {
                &next.v4
            };
            hold_replaced(&self.v4, next_v4, &mut held, now);
            hold_replaced(&self.v6, &next.v6, &mut held, now);
        }
        check_range_limit(held.len())?;
        self.retired = true;
        handoff_family(&mut self.v4, &mut next.v4, &held, now, &eligible);
        handoff_family(&mut self.v6, &mut next.v6, &held, now, &eligible);
        next.held = held;
        Ok(())
    }
}

fn hold_replaced<A: PoolAddress>(
    previous: &Option<Pool<A>>,
    next: &Option<Pool<A>>,
    held: &mut Vec<(IpNet, Instant)>,
    now: Instant,
) {
    let Some(old) = previous else { return };
    let range = old.network();
    if next.as_ref().is_some_and(|pool| pool.network() == range) {
        return;
    }
    let Some(until) = old
        .reverse
        .iter()
        .map(|(_, entry)| entry.answer_until)
        .chain(
            old.flushed
                .as_ref()
                .map(|reservation| reservation.reuse_after),
        )
        .filter(|deadline| *deadline > now)
        .max()
    else {
        return;
    };
    if let Some((_, prior)) = held.iter_mut().find(|(net, _)| *net == range) {
        *prior = (*prior).max(until);
    } else {
        held.push((range, until));
    }
}

fn handoff_family<A: PoolAddress>(
    previous: &mut Option<Pool<A>>,
    next: &mut Option<Pool<A>>,
    held: &[(IpNet, Instant)],
    now: Instant,
    eligible: &impl Fn(&str) -> bool,
) {
    let retained = previous.as_ref().map(Pool::network);
    if let Some(old) = previous {
        old.handoff(next.as_mut(), now, eligible);
    }
    let Some(pool) = next else { return };
    if let Some(until) = held
        .iter()
        .filter(|(range, _)| {
            // A continuing allocator already carries its per-address holds.
            // Its own timed LAN override is not a conflicting allocator.
            !(retained == Some(*range) && pool.network() == *range)
                && (range.contains(&pool.range.network()) || pool.range.contains(&range.network()))
        })
        .map(|(_, until)| *until)
        .max()
    {
        let reuse_after = pool
            .flushed
            .as_ref()
            .map_or(until, |old| old.reuse_after.max(until));
        pool.flushed = Some(FlushedAddresses {
            reuse_after,
            addresses: None,
        });
    }
}
