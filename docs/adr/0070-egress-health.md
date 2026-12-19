# 0070: Local egress policy failures in automatic groups

- Status: accepted
- Date: 2026-12-19
- Amends: [0065](0065-automatic-proxy-stability.md), [0066](0066-quic-transfer-health.md), [0069](0069-automatic-recovery.md)
- Related: [0055](0055-udp-group-routing.md), [0064](0064-isolated-policy.md)
- Implementation: [net.rs](../../crates/xudao-common/src/net.rs), [dialer.rs](../../crates/xudao-proxy/src/dialer.rs), [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs)

## Context

Synthetic local TUN route failures surface as `NetworkUnreachable`. The generic
transient classifier treats that kind as transport loss, so a failure before any
proxy contact can cool a healthy proxy. With several addresses the dialer also
keeps the last transient error, which can mask a real remote failure.

## Decision

Add a Linux-only typed marker in `xudao-common::net` for local egress-policy
failures. Keep `NetworkUnreachable` and the existing stable `E_TUN_EGRESS`
messages. No change to global transient classification, policies, retry
budgets, error secrecy, or established flows.

Dial failures aggregate by existing non-transient precedence, then a genuine
transient transport failure, then a marked local egress failure, last within
class. Pure local policy failures do not count as UDP proxy failures.

## Consequences

A local route problem no longer cools a healthy proxy or hides a real remote
failure across addresses. Genuine UDP transport failures keep their handling.

## Alternatives

Treating all `NetworkUnreachable` as non-transient would hide real loss. A new
error kind or outer filter would instead break kind handling or duplicate rules.
