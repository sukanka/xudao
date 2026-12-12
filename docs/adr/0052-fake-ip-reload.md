# 0052. Preserve fake-IP assignments across Linux configuration reloads

- Status: proposed
- Date: 2026-12-13
- Updates: [0007](0007-zero-downtime-reload.md), [0023](0023-fake-ip-cache-flush.md),
  [0034](0034-cli-profile-persistence.md)

## Context

Clients can reuse a cached A record after a rules-only reload. Losing the
reverse mapping breaks new flows. Reusing a flushed address too soon can send
those flows to a different domain.

## Decision

On ordinary Linux reload, use the existing [allocator handoff](../../crates/xudao-dns/src/fake_ip/snapshot.rs)
when both resolvers use fake-IP with the same network and prefix length.
Preserve eligible live mappings in both directions, the allocation cursor and
unexpired flush reservations. Respect the new filters, hosts, TTL and capacity
limits. Keep the existing safeguards against early reuse of dropped addresses.

`profile.store_fake_ip` controls disk persistence only. Transfer live state even
without a profile store or with persistence disabled in both generations.
Perform the handoff after all fallible publication checks. A rejected reload
leaves the active allocator unchanged. If the pool changes or fake-IP is
absent on either side, retain the existing behavior with no mapping transfer.
Add no DNS queries to the traffic path.

## Tests

Reload with persistence off, on, toggled and without a store. Verify a cached
address still routes to its domain without a new client lookup. Force a small
pool to wrap and check that flushed addresses stay reserved until expiry.
Cover a newly filtered name, a changed range and a failed reload that leaves
both reverse lookup and allocation working.
