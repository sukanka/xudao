# 0066: QUIC transfer health after the first reply

- Status: accepted
- Date: 2026-12-18
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md), [0065](0065-automatic-proxy-stability.md)
- Related: [0046](0046-connection-chains.md), [0054](0054-linux-udp-memory.md)
- Implementation: [udp.rs](../../crates/xudao-proxy/src/udp.rs) (`Observation`, `UdpObserver`), [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`UdpHealth`, `udp_alternative`), [engine.rs](../../crates/xudao-core/src/engine.rs) (`walk_tcp`, `group_now`), [tracker.rs](../../crates/xudao-core/src/tracker.rs) (`UdpQuality`), [live.rs](../../crates/xudao-api/src/live.rs) (`udpQuality`)

## Context

In v0.2.1 the relay detaches its UDP observer on the first valid reply and
marks the session reported, so a QUIC flow that finishes its handshake and then
stalls keeps its member until the idle timer. HTTP/HTTPS probes measure TCP
reachability only and cannot see a UDP/443 path that forwards the handshake and
then loses later packets. Reply and cooldown evidence also shared one slot in
`UdpHealth`, so a positive reply from another flow could erase a cooldown that a
stalling flow had just recorded.

## Decision

**Post-handshake monitoring.** `Observation` keeps a passive monitor after the
first reply. When a recognized client Initial was forwarded and the session has
returned a reply, the relay tracks send spacing rather than payload. Three sends
spaced by the send gap over at least the minimum span, with no inbound progress,
arm a stall deadline. On expiry the relay reports `on_quic_stall` once per
session and keeps relaying, so no payload is replayed and no session is
migrated. A reply returns the monitor to the established state and clears the
deadline. Bursts, post-reply idle, cancellation, local queue or reply-channel
pressure, and ordinary UDP stay neutral. The initial-only early retirement is
unchanged. Before any reply, the existing connection-ID retry deadline still
retires the session for the next client datagram.

**Typed transient errors.** `on_relay_error` reports a session send or receive
failure and the observer applies the existing transient transport
classification. Idle expiry remains separate and neutral. DNS and socket-policy
errors still do not count, and nothing is logged per packet or per byte.

**Cooldown under concurrent replies.** `UdpHealth` stores separate reply and
failure timestamps. Cooling comes from the latest failure and a reply never ends
an active cooldown. The verified flag requires a reply newer than the latest
failure and inside the reply window. A failure is recorded once per session, so
a stall followed by a transport error counts once. Cooldown and reply evidence
stay distinct from raw HTTP health, so probes, history, and schedules are
untouched.

**Exit consistency for application TCP.** Two failures within the failure
window, with the latest inside the cooldown, mark a leaf as repeatedly failing.
For an eligible unpinned `url-test` group the engine then runs the real UDP
planner with advance disabled and returns a healthy UDP-capable member for the
current decision. The lookup skips `Direct`, `Reject`, cooling or HTTP-dead
leaves, nested winners, and explicit selections. It publishes no stored backup
preference, takes no rotation, and activates no probes. The result applies only
to new application TCP flows and to the group preview, not to manual routes,
control traffic such as DNS, providers, health probes or subscription refreshes,
rule crossing, or an implicit `DIRECT`. Isolated-policy flows are also excluded.
Qualifying UDP/443 flows still require a UDP-capable leaf that is not cooling.

**Diagnostics.** `/connections` adds a top-level `udpQuality` object with
engine-lifetime counters for first replies, setup failures, unanswered Initials,
QUIC stalls, and relay failures. The counters are bounded and aggregate. They
report relay observations and not per-flow or per-transfer state, encrypted HTTP
progress, or status. Exact timings live in the
[proxy group settings](../config.md).

## Consequences

A QUIC flow that completes its handshake and then silently stalls now cools its
leaf for later flows while the current session keeps its channels. Concurrent
replies can no longer erase a cooldown. Application TCP can follow the same
healthy UDP-capable alternative inside a `url-test` group, which improves exit
consistency without changing manual choices, rules, or control traffic. The
observer reports at most once per session, and the quality counters are
constant-size, so state and log volume stay bounded. Idle, bursts, ordinary UDP,
cancellation, and queue pressure remain neutral, so healthy one-way flows are
not penalized.

## Limitations

The relay sees encrypted QUIC payloads and can only watch send and receive
cadence, so it cannot distinguish an application stall from a path that silently
drops packets. A report says a path stopped progressing and not why. It makes no
claim that encrypted HTTP progress or status is visible and does not solve
Cloudflare or other target-side challenges. The established session is never
replayed or migrated, so a client that has already stalled recovers only through
its own retries. A recent reply does not guarantee later reachability, and one
flow does not prove another.

## Alternatives

- Continuing to detach on the first reply leaves post-handshake stalls
  undetected.
- Cooling on any silence would penalize one-way UDP, bursts, and idle flows.
- Parsing encrypted QUIC payloads would need decryption or invasive inspection
  and cannot be done reliably.
- Replaying or migrating the stalled session would duplicate side effects and
  break QUIC state.
- A stored backup preference or a domain heuristic would outlive the cooldown or
  override configured routing, while a planner lookup on repeated failures keeps
  the scope inside the automatic group.
