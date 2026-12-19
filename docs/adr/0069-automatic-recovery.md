# 0069: Automatic-group recovery with a fixed preference

- Status: accepted
- Date: 2026-12-19
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md), [0065](0065-automatic-proxy-stability.md), [0066](0066-quic-transfer-health.md)
- Related: [0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md), [0046](0046-connection-chains.md), [0058](0058-tcp-diagnostics.md)
- Implementation:
  - [engine.rs](../../crates/xudao-core/src/engine.rs) (`choose_member`, `walk_tcp`, `group_now`, `group_fixed`, `resolve_tcp_route`, `clear_failed_fallbacks`)
  - [tcp.rs](../../crates/xudao-core/src/engine/tcp.rs) (`Retry::capture`, `preferred`)
  - [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`udp_alternative`, `Feedback`)
  - [udp_relay.rs](../../crates/xudao-core/src/engine/udp_relay.rs) (`Client::relay`, `RetryRoute`)
  - [profile.rs](../../crates/xudao-core/src/engine/profile.rs) (`build_engine`, saved selections)
  - [health.rs](../../crates/xudao-core/src/health.rs) (`selected`, `url_test_delay`)
  - [udp.rs](../../crates/xudao-proxy/src/udp.rs) (`UdpObserver`, `Observation`)
  - [outbound.rs](../../crates/xudao-proxy/src/outbound.rs) (outbound definitions)

## Context

Ordinary fallback recovery already works through the unpinned retry and confirmed backup. Unpinned `url-test` groups also align application TCP with the UDP/443 choice ([0065](0065-automatic-proxy-stability.md), [0066](0066-quic-transfer-health.md)). Two guards and one mask weaken recovery for a stored pin. `Retry::capture` refuses a fixed selection, `udp_alternative` returns no alignment, and a stored but HTTP-dead pin hides a confirmed backup because `choose_member` evaluates the stored selection before `tcp::preferred`. Fallback pins have a separate lifecycle. `clear_failed_fallbacks` removes an explicit fallback choice after a qualifying probe round reaches its health threshold, while `url-test` pins stay stored. Current stall diagnostics omit the target, and the no-reply event records only a session retirement.

## Decision

Keep the existing pin storage and clearing lifecycle. A stored `url-test` or `fallback` pin is authoritative while its route through the selected nested paths is HTTP-live under the group's existing `max-failed-times`. `group_fixed` reports a stored pin and the profile keeps it. `clear_failed_fallbacks` keeps its fallback-only behavior.

While a stored pin is HTTP-dead, treat it as inactive for recovery. New application TCP flows, eligible application UDP/443 flows, and the group preview may use the existing narrow bounded TCP retry, confirmed backup, and `url-test` alignment, with the existing eligibility gates. The retry, backup, and alignment readings never rewrite a stored pin. A confirmed backup stays transient.

When a stored pin recovers, it wins immediately for new eligible flows. For UDP/443, recovery priority applies only when the pinned route is UDP-capable and not cooling.

The retry still requires the automatic group to list the proxy directly, with no other automatic group in the path. Keep the existing exclusions: port 53, isolated flows, DNS and provider traffic, implicit `DIRECT` or `REJECT`, and cross-group or domain guessing. No replay or migration.

Emit bounded structured debug events for suspected QUIC stalls and silent Initials. Include the known routing host even when the target is dialed as an IP, plus the outbound and transport. A stall event gains the missing target. Report silent-Initials detection separately from the retirement record. Add no payload, secrets, new history, per-packet logs, or new configuration keys.

## Consequences

Pinned groups gain secondary recovery while their stored pin remains the durable choice. Fallback clearing keeps its current behavior and `url-test` pins survive until recovery or manual change. Preview and active routes agree during the outage. Diagnostics identify the target, host, outbound, and transport without changing health history.

## Alternatives

Rewriting a stored pin to a confirmed backup would erase the user choice and need migration. Treating a dead pin as authoritative leaves secondary recovery unavailable. New settings for retry or diagnostics would duplicate existing group limits.
