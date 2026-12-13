# 0057: URL-test UDP/443 affinity

- Status: accepted
- Date: 2026-12-14
- Amends: [0055](0055-udp-group-routing.md) ranking for `url-test` on UDP/443
- Related: [0046](0046-connection-chains.md), [0055](0055-udp-group-routing.md)
- Implementation: [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`Planner::automatic`, `Ranked::prefer_for_url_test`), [health.rs](../../crates/xudao-core/src/health.rs) (`HealthState::selected`), [engine.rs](../../crates/xudao-core/src/engine.rs) (`refresh_url_test`)
- Tests: [udp_selection.rs](../../crates/xudao-core/src/engine/tests/udp_selection.rs), [e2e.rs](../../crates/xudao-core/tests/e2e.rs)

## Context

[0055](0055-udp-group-routing.md) ranks UDP/443 candidates by positive reply
evidence and by native transport for cold groups. A live `url-test` selection is
saved for TCP. Recent replies from another member and cold native preferences can
therefore send a new UDP/443 flow to a member other than the group's current TCP
choice. That splits HTTP/3 from the active member and makes admission depend on
passive observations from other flows.

## Decision

Change only `url-test` ranking for new UDP/443 flows. Explicit selectors and
rules, non-443 UDP, `fallback`, `load-balance`, TCP, HTTP probes, capability
checks, depth bounds, and health timers keep their behavior.

A new flow uses the group's current TCP choice when it resolves through nested
groups to a UDP-capable leaf that is not cooling. The current choice is the saved
live selection while HTTP health considers it alive. If the saved node is
HTTP-dead, recompute the fastest live HTTP choice over the resolved leaves and
use that leaf. Positive UDP/443 replies or a cold native preference on another
leaf cannot displace the chosen leaf.

Without a saved live choice, order eligible nested leaves by HTTP delay and then
configured order, including unmeasured cold leaves. This path ignores positive
evidence and native preference.

If the preferred leaf is UDP-unsupported or cooling, or no live HTTP choice
resolves, use 0055's UDP-aware order for alternatives. It prefers a positive
UDP/443 reply from the last 60 seconds, then HTTP delay, then a cold Hysteria2 or
TUIC preference, then configured order. Stall reselection uses the same order.
A transient setup failure, negotiation refusal, or unanswered QUIC Initials
cools the path for 30 seconds, while DNS and socket-policy errors do not. Idle
expiry alone does not prove a QUIC failure and does not cool a member or trigger
reselect.

## Consequences

New UDP/443 flows follow the current TCP choice when it can carry UDP, so
passive replies and cold native preferences no longer move them. Without a saved
choice, cold groups become predictable. When the preferred leaf cannot serve
UDP/443, the UDP-aware order still avoids an unsupported or broken path.

Passive evidence is recorded per outbound, and no active UDP probe runs. The
API reports the current TCP choice in `now` and each flow's actual outbound in
`/connections` → `chains`. A later probe, a different rule, or nested load
balancing can still produce different paths. Existing flows keep their member.
Positive observations and the saved choice do not guarantee later reachability.
No new state, probes, timers, or settings are added.
