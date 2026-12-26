# 0076: Lifetime of a confirmed URL-test backup

- Status: accepted
- Date: 2026-12-26
- Amends: [0075](0075-url-test-stability.md)
- Related: [0025](0025-provider-live-updates.md), [0065](0065-automatic-proxy-stability.md), [0069](0069-automatic-recovery.md)

## Context

In a paused-clock test on v0.2.7, A failed and a TCP retry confirmed B. One
second later, editing another selector or publishing an unrelated rule provider
or subscription lost both the preference for B and the temporary avoidance of A.
With no edit or an unchanged provider body, both windows lasted as intended.

## Decision

Limit this change to `url-test` groups whose members are all directly listed
proxy leaves. Exclude nested members, `DIRECT` and `REJECT`, including aliases.

- **Pending retries.** Keep the global selection revision and active generation
  checks for [retry and confirmation](../../crates/xudao-core/src/engine/tcp.rs).
  Recheck pin recovery and health. Only the first upstream data within the
  original deadline can confirm a backup. Keep compare-and-swap so a late
  confirmation cannot displace a concurrent winner.
- **Confirmed backups.** Scope invalidation by selector edits to the group's
  own pin. Setting, changing or clearing it invalidates the old preference
  permanently, even if the previous choice returns. Use the same validity check
  for TCP, eligible [UDP/443](../../crates/xudao-core/src/engine/udp_route.rs),
  group preview, retry reuse and avoidance of A.
- **Provider publication.** In the [engine](../../crates/xudao-core/src/engine.rs),
  retire the old generation and reconcile selections and health before copying
  a still-active, eligible preference into an independent slot in the new
  snapshot. Do this only at provider commit, before publication. Never copy
  during candidate construction or across SIGHUP, geo updates or profile changes.
  Require the same group, complete definition and member order, pin state, and
  every leaf's canonical identity, full outbound configuration, probe source and
  effective probe policy. Discard the preference if equivalence is uncertain.

Preserve both member indices and the original `confirmed_at`. Keep one bounded
preference per group and add no per-flow membership scan. New rules still choose
which group handles a flow. Keep live pins authoritative, enforce socket policy,
HTTP health, UDP capability and cooldowns, and preserve DNS, TCP/53, control and
isolated-flow exclusions. Ranking, retry budgets and probe schedules stay
unchanged. Never replay traffic or migrate established flows.

## Acceptance checks

Repeat each trace with A ranked ahead of a measured C. Expect B on new TCP,
eligible UDP/443 and preview at 1, 29, 30 and 59 seconds after confirmation.
In separate runs, fail setup on B. The retry should choose C at 29 seconds and
A at 30 seconds. At 60 seconds B's preference expires, even after repeated
updates. Also test pin edits followed by clearing, reordered members, a changed
third leaf, changed probe ownership, rejected publication and late confirmation
from a retired generation.
