use super::*;
use std::time::Duration;

fn pool(prefix: &str, cap: usize) -> FakeIpAllocator {
    FakeIpAllocator::new(prefix.parse().expect("IPv4 network"), cap, 60).expect("allocator")
}

#[test]
fn restart_preserves_expiry_cursor_and_active_flush_reservations() {
    let now = Instant::now();
    let ttl = Duration::from_secs(10);
    let mut original = pool("198.18.0.0/30", 2);
    let flushed = original.allocate_at("old.test", now).expect("first");
    original.flush(now, ttl);
    let kept = original.allocate_at("kept.test", now).expect("second");
    let snapshot = original.snapshot(now, 100_000, ttl);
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
    let ttl = Duration::from_secs(1);
    let snapshot = || original.snapshot(now, 10_000, ttl);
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
    let mut original = pool("198.18.0.0/24", 2);
    original.allocate_at("first.test", now).expect("first");
    let newer = original.allocate_at("next.test", now + ttl).expect("next");
    let mut smaller = pool("198.18.0.0/24", 1);
    smaller
        .restore(
            original.snapshot(now + ttl, 20_000, ttl),
            now,
            20_000,
            |_| true,
        )
        .expect("smaller capacity");
    assert_eq!(smaller.len(), 1);
    assert_eq!(
        smaller.domain_for_ip_at(newer, now).as_deref(),
        Some("next.test")
    );
    smaller.flush(now, ttl);
    smaller.allocate_at("third.test", now).expect("third");
    smaller.flush(now, ttl);
    let mut restored = pool("198.18.0.0/24", 1);
    restored
        .restore(smaller.snapshot(now, 20_000, ttl), now, 25_000, |_| true)
        .expect("whole pool reserved");
    assert!(restored.allocate_at("other.test", now).is_err());
    assert!(
        restored
            .allocate_at("other.test", now + Duration::from_secs(5))
            .is_ok()
    );
}
