# 0057: URL-test UDP/443 affinity

- Status: accepted
- Date: 2026-12-14
- Amends: [0055](0055-udp-group-routing.md) ranking for `url-test` on UDP/443
- Related: [0046](0046-connection-chains.md), [0055](0055-udp-group-routing.md)
- Implementation: [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`Planner::automatic`, `Ranked::prefer_for_url_test`), [health.rs](../../crates/xudao-core/src/health.rs) (`HealthState::selected`), [engine.rs](../../crates/xudao-core/src/engine.rs) (`refresh_url_test`)
- Tests: [udp_selection.rs](../../crates/xudao-core/src/engine/tests/udp_selection.rs), [e2e.rs](../../crates/xudao-core/tests/e2e.rs)

## Context

[0055](0055-udp-group-routing.md) ranks UDP/443 candidates by positive reply evidence and, when a
group is cold, by native transport before configured order. The group also saves a live `url-test`
selection for TCP. A recent reply on a non-selected member, or a native transport in a cold group,
can therefore send a new UDP/443 flow to a different member than the group's current TCP choice.
That splits HTTP/3 from the active member and makes admission depend on passive observations from
other flows. The saved member is the choice the group already presents, and `connect_udp` reports an
unsupported or failed path explicitly.

## Decision

**Scope.** Change only `url-test` ranking for new UDP/443 flows. Explicit selectors and rules,
non-443 UDP, `fallback`, `load-balance`, TCP, HTTP probes, UDP capability checks, depth bounds, and
health timers keep their behavior.

**Preferred member.** Treat the saved live `url-test` selection as the current TCP choice. A new
UDP/443 flow uses it when it resolves through nested groups to a UDP-capable leaf, is alive under
HTTP health, and its UDP/443 path is not cooling. No other member's positive recent UDP/443
observation or native transport preference can displace an eligible preferred member.

**No saved choice.** When no live `url-test` choice is saved, sort eligible actual nested UDP leaves
by HTTP latency, then configured order; unmeasured cold members are included rather than skipped.
This path considers neither positive UDP/443 evidence nor native transport preference. Existing
capability filtering and the depth bound still decide which nested leaves are candidates.

**Fallback.** When the preferred member is unsupported, cooling, or unavailable (missing, HTTP-dead,
or unresolvable), use 0055's UDP-aware fallback ranking: positive recent UDP/443 reply, then HTTP
latency, then the cold native transport preference, then configured order. Existing stall reselection
uses the same ranking.

**Stalls.** Unanswered QUIC Initials after successful sends keep the existing session-retirement and
reselect behavior. Idle expiry alone does not prove a QUIC handshake failed, so it neither cools a
member nor triggers reselection.

## Consequences

New UDP/443 flows follow the group's current TCP member when it can carry UDP, so passive replies
from another member and cold native preferences no longer move them. Cold groups become predictable:
HTTP latency first, configured order second. When the preferred member cannot serve UDP/443, 0055's
evidence and native fallback still avoid an unsupported or broken path. The group's `now` remains its
HTTP/TCP selection; a differing UDP leaf is limited to that fallback. No new state, probes, timers,
or settings are added.

## Limitations

The decision applies per admission and makes no cross-flow guarantee. A later HTTP probe can change
the saved choice, nested load-balance rotation can pick another leaf, distinct rules or flows can
resolve differently, existing flows keep their member, and a path failure after admission is not
predicted. Positive observations and the saved choice do not guarantee later reachability.

## Alternatives

- Keeping 0055's ranking for `url-test` lets positive evidence or a cold native preference split
  UDP/443 from the current TCP member.
- Always using the saved choice even when it cannot serve UDP/443 would break HTTP/3 or ignore a
  known broken path.
- Preferring native transport for every UDP/443 flow would displace an eligible preferred member
  and override the group's current TCP choice.
- Active QUIC probes would add startup work and conflate target and outbound failures.
