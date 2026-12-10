# 0023: Flush the current resolver’s fake-IP mappings

- Status: accepted
- Date: 2026-12-10
- Deciders: xudao maintainers

## Context

A dashboard can request a fake-IP cache flush while clients hold synthesized A
answers and established connections. Reload publishes a new resolver while old
flows retain their routing snapshot. [ADR 0007](0007-zero-downtime-reload.md)

## Decision

`POST /cache/fakeip/flush` uses the controller’s bearer authorization check.
Browsers can send this POST without a preflight. A secretless controller checks
cross-origin requests against its CORS allowlist before flushing. [Controller](../../crates/xudao-api/src/lib.rs)

After authorization the engine loads its snapshot once. Under that resolver’s
allocator lock it clears both the domain-to-address and address-to-domain maps.
Success returns an empty HTTP 204, including when fake-IP mode is disabled or
the maps are empty. Established flows already own their mapped targets. Real
DNS answers and learned real-IP associations have separate storage.

The allocator keeps its cursor and reserves the flushed addresses for one
advertised A-record TTL from the flush. A repeated flush with new mappings
combines the reservations. It keeps at most one mapping table’s worth of
address-only reservations. If overlapping flushes exceed that limit, the
allocator reserves the whole pool until the TTL elapses. Only a flush that
removes mappings starts a new deadline. An eligible A query receives `SERVFAIL` while no safe
address is available. [Allocator](../../crates/xudao-dns/src/fake_ip.rs)

## Consequences

A new connection to a flushed address fails while it has no mapping. The
client can resolve the domain again to obtain a fresh address.
Small pools can temporarily run out of addresses. Provider-only publications
share the allocator, including its live mappings and quarantine deadlines.
Flushing during preparation therefore also clears those mappings in the
candidate. A full configuration reload creates a fresh allocator. The CLI serializes a flush with configuration publication. With profile persistence enabled, the new resolver inherits valid reservations and the flush waits for a durable checkpoint. [CLI profile persistence](0034-cli-profile-persistence.md) [Engine](../../crates/xudao-core/src/engine.rs) · [Live provider updates](0025-provider-live-updates.md)

## Alternatives

Restarting allocation at the first address can route a cached answer to another
domain. Preserving only the cursor has the same problem when a small pool wraps.
Keeping every flushed address across arbitrarily many flushes would permit
unbounded memory growth.
