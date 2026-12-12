# 0052. Preserve fake-IP assignments across Linux configuration reloads

- Status: accepted
- Date: 2026-12-13
- Updates: [0007](0007-zero-downtime-reload.md), [0023](0023-fake-ip-cache-flush.md),
  [0034](0034-cli-profile-persistence.md)

## Context

Clients can reuse a cached A record after a rules-only reload. Losing the
reverse mapping breaks new flows. Reusing a flushed address too soon can send
those flows to a different domain.

## Decision

On full [Linux daemon reload](../../crates/xudao-core/src/engine.rs), use the
[allocator handoff](../../crates/xudao-dns/src/fake_ip/snapshot.rs)
when both resolvers use fake-IP with the same network and prefix length.
Preserve eligible live mappings in both directions, the allocation cursor and
unexpired flush reservations. Respect the new filters, hosts, TTL and capacity
limits. Reserve dropped addresses while the old A answers can still be cached.

`profile.store_fake_ip` controls disk persistence only. Transfer live state even
without a profile store or with persistence disabled in both generations.
Perform the handoff after all fallible publication checks. A rejected reload
leaves the active allocator unchanged. If the pool changes or fake-IP is
absent on either side, transfer no state. The retired allocator still supports
reverse lookups for existing flows but cannot allocate new addresses.
Provider-only updates continue to share the live allocator.

## Verification

[Reload tests](../../crates/xudao-core/src/engine/tests/fake_ip.rs) cover cached
destinations without a profile store, pool wrap after a flush, changed filters,
hosts and prefixes, and failed publication. [Profile tests](../../crates/xudao-core/src/engine/profile/tests.rs)
cover toggling persistence and restoring both indexes on restart.
