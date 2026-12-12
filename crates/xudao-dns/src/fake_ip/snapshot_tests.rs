use super::*;
use std::time::Duration;

fn pool(prefix: &str, cap: usize) -> FakeIpAllocator {
    FakeIpAllocator::new(prefix.parse().expect("IPv4 network"), cap, 60).expect("allocator")
}

#[test]
fn repeated_handoffs_keep_one_forward_table_and_share_unchanged_reverse_pages() {
    let now = Instant::now();
    let ttl = Duration::from_secs(60);
    let mut live = pool("198.18.0.0/15", 4096).with_answer_ttl(ttl);
    live.allocate_at("flushed.test", now).expect("first");
    live.flush(now);
    for i in 0..4096 {
        live.allocate_at(&format!("{i}.test"), now).expect("fill");
    }
    let first = live.forward["0.test"];
    let untouched = live.forward["4095.test"];
    let first_slot = std::ptr::from_ref(&live.forward["0.test"]);
    let reserved = |allocator: &FakeIpAllocator| {
        allocator
            .flushed
            .as_ref()
            .and_then(|set| set.addresses.as_ref())
            .map(Arc::as_ptr)
    };
    let original_reservations = reserved(&live).expect("reserved addresses");
    let mut pinned = Vec::new();
    for round in 1..=16 {
        let at = now + Duration::from_secs(round);
        let mut next = pool("198.18.0.1/15", 4096).with_answer_ttl(ttl);
        live.handoff(Some(&mut next), at, |_| true);
        assert_eq!(live.forward.capacity(), 0);
        assert_eq!(std::ptr::from_ref(&next.forward["0.test"]), first_slot);
        assert!(Arc::ptr_eq(&live.reverse.pages, &next.reverse.pages));
        assert_eq!(reserved(&next), Some(original_reservations));
        assert!(live.allocate_at("late.test", at).is_err());
        pinned.push(live);
        live = next;
        // A whole-index copy on first write would pin a full table every other generation.
        if round % 2 == 0 {
            assert_eq!(live.allocate_at("0.test", at).ok(), Some(first));
        }
    }
    let pages: HashSet<_> = pinned
        .iter()
        .chain([&live])
        .flat_map(|allocator| allocator.reverse.pages.values().map(Arc::as_ptr))
        .collect();
    assert_eq!(pages.len(), live.reverse.pages.len() + 8);
    assert_eq!(pinned[0].domain_for_ip_at(first, now + ttl), None);
    assert_eq!(
        live.domain_for_ip_at(first, now + ttl).as_deref(),
        Some("0.test")
    );
    assert_eq!(live.domain_for_ip_at(untouched, now + ttl), None);
}

#[test]
fn handoff_preserves_retired_bindings_across_flush_and_address_reuse() {
    let now = Instant::now();
    let ttl = Duration::from_secs(10);
    let mut old = pool("198.18.0.0/30", 2).with_answer_ttl(ttl);
    let first = old.allocate_at("first.test", now).expect("first");
    old.flush(now);
    let second = old.allocate_at("second.test", now).expect("second");
    let mut live = pool("198.18.0.0/30", 2);
    old.handoff(Some(&mut live), now, |_| true);
    assert!(live.allocate_at("third.test", now).is_err());
    live.flush(now);
    assert!(
        live.allocate_at("third.test", now + Duration::from_secs(2))
            .is_err()
    );
    assert_eq!(live.allocate_at("third.test", now + ttl).ok(), Some(first));
    assert_eq!(
        live.allocate_at("fourth.test", now + ttl).ok(),
        Some(second)
    );
    assert_eq!(old.domain_for_ip_at(first, now + ttl), None);
    assert_eq!(
        old.domain_for_ip_at(second, now + ttl).as_deref(),
        Some("second.test")
    );
    assert_eq!(
        live.domain_for_ip_at(second, now + ttl).as_deref(),
        Some("fourth.test")
    );
    let saved = old.snapshot(now, 10_000);
    assert_eq!(saved.mappings.len(), 1);
    assert_eq!(saved.mappings[0].address, second);
    assert_eq!(saved.flushed.expect("old reservations").addresses, [first]);
}

#[test]
fn shorter_answer_ttl_preserves_outstanding_answers_until_their_original_deadline() {
    let now = Instant::now();
    let long = Duration::from_secs(30);
    let short = Duration::from_secs(1);
    for flush in [true, false] {
        let mut old = pool("198.18.0.1/32", 1).with_answer_ttl(long);
        let ip = old.allocate_at("cached.test", now).expect("answer");
        let mut live = pool("198.18.0.1/32", 1).with_answer_ttl(short);
        old.handoff(Some(&mut live), now + short, |_| true);
        assert_eq!(live.allocate_at("cached.test", now + short).ok(), Some(ip));
        if flush {
            live.flush(now + short);
        } else {
            let mut filtered = pool("198.18.0.1/32", 1);
            live.handoff(Some(&mut filtered), now + short, |_| false);
            live = filtered;
        }
        assert_eq!(live.domain_for_ip_at(ip, now + short), None);
        assert!(live.allocate_at("other.test", now + long - short).is_err());
        assert_eq!(live.allocate_at("other.test", now + long).ok(), Some(ip));
    }
}

#[test]
fn full_pool_keeps_the_inherited_mapping_until_eviction_is_safe() {
    let now = Instant::now();
    let ttl = Duration::from_secs(10);
    let mut old = pool("198.18.0.1/32", 1).with_answer_ttl(ttl);
    let ip = old.allocate_at("cached.test", now).expect("answer");
    let mut live = pool("198.18.0.1/32", 1);
    let later = now + Duration::from_secs(2);
    old.handoff(Some(&mut live), later, |_| true);
    assert!(live.allocate_at("other.test", later).is_err());
    assert_eq!(
        live.domain_for_ip_at(ip, later).as_deref(),
        Some("cached.test")
    );
    assert_eq!(live.allocate_at("other.test", now + ttl).ok(), Some(ip));
    assert_eq!(
        live.domain_for_ip_at(ip, now + ttl).as_deref(),
        Some("other.test")
    );
    assert_eq!(
        old.domain_for_ip_at(ip, now + ttl).as_deref(),
        Some("cached.test")
    );
}

#[test]
fn shortened_mapping_expires_without_reassigning_a_still_cached_address() {
    let now = Instant::now();
    let ttl = Duration::from_secs(30);
    let mut old = pool("198.18.0.1/32", 1).with_answer_ttl(ttl);
    let ip = old.allocate_at("cached.test", now).expect("answer");
    let mut live = FakeIpAllocator::new(old.range, 1, 5).expect("shorter mapping");
    old.handoff(Some(&mut live), now + Duration::from_secs(1), |_| true);
    let expiry = now + Duration::from_secs(5);
    assert_eq!(live.domain_for_ip_at(ip, expiry), None);
    assert!(old.domain_for_ip_at(ip, expiry).is_some());
    for saved_at in [now + Duration::from_secs(2), expiry] {
        let snapshot = live.snapshot(saved_at, 10_000);
        if saved_at == expiry {
            assert!(snapshot.mappings.is_empty());
            assert!(snapshot.flushed.is_some());
        }
        let wall = 10_000 + (expiry - saved_at).as_millis() as u64;
        let mut restored = pool("198.18.0.1/32", 1);
        restored
            .restore(snapshot, expiry, wall, |_| true)
            .expect("restore");
        assert_eq!(restored.domain_for_ip_at(ip, expiry), None);
        assert!(restored.allocate_at("other.test", expiry).is_err());
        assert_eq!(restored.allocate_at("other.test", now + ttl).ok(), Some(ip));
    }
    assert!(live.allocate_at("other.test", expiry).is_err());
    assert_eq!(live.allocate_at("other.test", now + ttl).ok(), Some(ip));
}

#[test]
fn handoff_applies_capacity_and_ttl_limits_without_extending_deadlines() {
    let now = Instant::now();
    let ttl = Duration::from_secs(30);
    let mut old = pool("198.18.0.0/29", 6).with_answer_ttl(ttl);
    for name in ["a.test", "b.test", "c.test"] {
        old.allocate_at(name, now).expect("live answer");
    }
    let mut smaller = FakeIpAllocator::new(old.range, 1, 10).expect("smaller");
    old.handoff(Some(&mut smaller), now + Duration::from_secs(1), |_| true);
    assert_eq!(smaller.len(), 1);
    assert!(
        smaller
            .flushed
            .as_ref()
            .expect("quarantine")
            .addresses
            .is_none()
    );
    let mut larger = pool("198.18.0.0/29", 6);
    let later = now + Duration::from_secs(2);
    assert!(smaller.allocate_at("blocked.test", later).is_err());
    assert_eq!(smaller.len(), 1);
    smaller.handoff(Some(&mut larger), later, |_| true);
    let (&ip, entry) = larger.reverse.iter().next().expect("survivor");
    let deadline = now + Duration::from_secs(10);
    assert_eq!(entry.expires, deadline);
    assert_eq!(larger.domain_for_ip_at(ip, deadline), None);
    assert!(old.domain_for_ip_at(ip, deadline).is_some());
    assert!(larger.allocate_at("late.test", deadline).is_err());
    assert!(larger.allocate_at("late.test", now + ttl).is_ok());
}

#[test]
fn restart_preserves_expiry_cursor_and_active_flush_reservations() {
    let now = Instant::now();
    let ttl = Duration::from_secs(10);
    let mut original = pool("198.18.0.0/30", 2).with_answer_ttl(ttl);
    let flushed = original.allocate_at("old.test", now).expect("first");
    original.flush(now);
    let kept = original.allocate_at("kept.test", now).expect("second");
    let snapshot = original.snapshot(now, 100_000);
    let mut restored = pool("198.18.0.0/30", 2);
    restored
        .restore(snapshot, now, 105_000, |_| true)
        .expect("restore");
    assert_eq!(
        restored.domain_for_ip_at(kept, now).as_deref(),
        Some("kept.test")
    );
    assert_eq!(restored.domain_for_ip_at(flushed, now), None);
    assert!(restored.allocate_at("third.test", now).is_err());
    assert_eq!(
        restored
            .allocate_at("third.test", now + Duration::from_secs(5))
            .expect("reservation expired"),
        flushed
    );
    assert_eq!(
        restored.domain_for_ip_at(kept, now + Duration::from_secs(55)),
        None
    );
}

#[test]
fn stale_rows_are_filtered_and_conflicting_indexes_are_rejected_atomically() {
    let now = Instant::now();
    let mut original = pool("198.18.0.0/29", 4);
    let one = original.allocate_at("one.test", now).expect("first");
    let two = original.allocate_at("two.test", now).expect("second");
    let snapshot = || original.snapshot(now, 10_000);
    let mut restored = pool("198.18.0.0/29", 4);
    let mut corrupt = snapshot();
    corrupt.mappings.push(Mapping {
        domain: "alias.test".into(),
        address: one,
        expires_ms: 40_000,
        answer_until_ms: 10_000,
    });
    assert!(restored.restore(corrupt, now, 10_000, |_| true).is_err());
    assert_eq!(restored.len(), 0);
    let mut corrupt = snapshot();
    corrupt.mappings.push(Mapping {
        domain: "one.test".into(),
        address: Ipv4Addr::new(198, 18, 0, 3),
        expires_ms: 40_000,
        answer_until_ms: 10_000,
    });
    assert!(restored.restore(corrupt, now, 10_000, |_| true).is_err());
    assert!(restored.restore(snapshot(), now, 9_999, |_| true).is_err());
    let mut corrupt = snapshot();
    corrupt.next_offset = 0;
    assert!(restored.restore(corrupt, now, 10_000, |_| true).is_err());
    let mut stale = snapshot();
    for (name, address, expires_ms) in [
        ("net.test", "198.18.0.0", 40_000),
        ("broadcast.test", "198.18.0.7", 40_000),
        ("outside.test", "192.0.2.1", 40_000),
        ("bad domain", "198.18.0.3", 40_000),
        ("expired.test", "198.18.0.4", 10_000),
    ] {
        stale.mappings.push(Mapping {
            domain: name.into(),
            address: address.parse().expect("IPv4"),
            expires_ms,
            answer_until_ms: 10_000,
        });
    }
    restored
        .restore(stale, now, 10_000, |name| name != "two.test")
        .expect("restore eligible rows");
    assert_eq!(restored.len(), 1);
    assert_eq!(
        restored.domain_for_ip_at(one, now).as_deref(),
        Some("one.test")
    );
    assert_eq!(restored.domain_for_ip_at(two, now), None);
    let mut changed = pool("198.18.0.0/28", 4);
    changed
        .restore(snapshot(), now, 10_000, |_| true)
        .expect("range changed");
    assert_eq!(changed.len(), 0);
}

#[test]
fn restore_obeys_new_capacity_and_whole_pool_quarantine() {
    let now = Instant::now();
    let ttl = Duration::from_secs(10);
    let mut original = pool("198.18.0.0/24", 2).with_answer_ttl(ttl);
    original.allocate_at("first.test", now).expect("first");
    let newer = original.allocate_at("next.test", now + ttl).expect("next");
    let mut smaller = pool("198.18.0.0/24", 1).with_answer_ttl(ttl);
    smaller
        .restore(original.snapshot(now + ttl, 20_000), now, 20_000, |_| true)
        .expect("smaller capacity");
    assert_eq!(smaller.len(), 1);
    assert_eq!(
        smaller.domain_for_ip_at(newer, now).as_deref(),
        Some("next.test")
    );
    smaller.flush(now);
    smaller.allocate_at("third.test", now).expect("third");
    smaller.flush(now);
    let mut restored = pool("198.18.0.0/24", 1);
    restored
        .restore(smaller.snapshot(now, 20_000), now, 25_000, |_| true)
        .expect("whole pool reserved");
    assert!(restored.allocate_at("other.test", now).is_err());
    assert!(
        restored
            .allocate_at("other.test", now + Duration::from_secs(5))
            .is_ok()
    );
}
