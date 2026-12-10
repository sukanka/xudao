# 0034. Persist CLI selector choices and fake-IP assignments

Status accepted, 2026-12-11.

[ADR 0037](0037-deferred-http-providers.md) updates cold bootstrap for saved
choices supplied by provider members.

## Context

A controller can change the active member of a select group. Clients can also keep a synthesized DNS answer across a daemon restart. Both operations depend on runtime state. HTTP providers can need a download route before the full group membership is available. [Provider routing](0020-provider-fetch-routing.md) · [Fake-IP flush](0023-fake-ip-cache-flush.md)

## Decision

The Linux CLI owns one profile per data directory. `store-selected` and `store-fake-ip` independently enable versioned snapshots in a private `profile` subdirectory. The packaged `/etc/xudao` layout places this subdirectory under `/var/lib/xudao`. Each snapshot contains only the state needed by its feature. Embedded engines continue to use the lifecycle of their host application.

Read the selected snapshot once for a cold load. Project saved choices onto the static group table used by the provider transport and its DNS dialer. A choice that might be provider-derived requires a seed. An unreadable choice table also requires seeds for group-routed downloads. Once providers expand, restore only explicit choices that still belong to select groups. Reload uses the live choices and the existing cache policy.

Save the allocator's range, cursor, live domain/address pairs with wall-clock expirations, and outstanding flush reservations. Rebuild both indexes together and validate against the current pool bounds, DNS policy, capacity and TTLs. A full reload with fake-IP persistence enabled in either generation hands off live assignments under the allocator lock after successful publication checks. The retired resolver keeps its reverse mappings for existing flows. Provider-only updates continue to share the allocator. [Reload](0007-zero-downtime-reload.md) · [Provider updates](0025-provider-live-updates.md)

A single periodic CLI worker samples the published state, coalesces changes and makes a final checkpoint on orderly shutdown. Only memory state and a revision change on DNS allocation. Periodic, reload, controller flush and shutdown checkpoints share one writer lock. Serialization, file synchronization and atomic replacement run outside the DNS and routing paths. A successful fake-IP flush acknowledges the replacement on disk. The read path bounds bytes before decoding. The write path keeps the previous complete file on failure. Changing a flag on reload applies to the published generation. Enabling a section starts from current memory, and disabling a previously managed section removes its snapshot.

## Consequences

A crash can lose changes since the last completed checkpoint. Absolute deadlines require a usable system clock. Directory ownership and private modes protect the routing choices and queried domains from other local accounts. Independent daemons that need different choices use separate data directories. The snapshot format belongs to xudao.

[Profile runtime](../../crates/xudao-core/src/engine/profile.rs) · [Private snapshot storage](../../crates/xudao-core/src/engine/profile/storage.rs) · [Allocator snapshots](../../crates/xudao-dns/src/fake_ip/snapshot.rs)
