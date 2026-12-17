# 0066: QUIC transfer health after the first reply

- Status: accepted
- Date: 2026-12-18
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md), [0065](0065-automatic-proxy-stability.md)
- Related: [0046](0046-connection-chains.md), [0054](0054-linux-udp-memory.md)
- Implementation: [udp.rs](../../crates/xudao-proxy/src/udp.rs) (`Observation`, `UdpObserver`), [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`UdpHealth`, `Planner::choose`, `udp_alternative`), [engine.rs](../../crates/xudao-core/src/engine.rs) (`walk_tcp`, `group_now`), [tracker.rs](../../crates/xudao-core/src/tracker.rs) (`UdpQuality`), [live.rs](../../crates/xudao-api/src/live.rs) (`udpQuality`)

## Context

In v0.2.1 the relay detaches its UDP observer on the first valid reply, so a
QUIC flow that finishes its handshake and then stalls keeps its member until the
idle timer. HTTP/HTTPS probes measure TCP reachability and cannot see a UDP/443
path that forwards the handshake and then loses later packets. Reply and
cooldown evidence also shared one slot in `UdpHealth`, so a reply from another
flow could erase a cooldown from a stalling flow.

## Decision

**Post-handshake monitoring.** `Observation` keeps a passive monitor after the
first reply. A recognized client Initial that was forwarded successfully and a
returned reply start the monitor, which tracks send spacing. Three sends spaced
by the send gap over at least the minimum span, with no inbound progress, arm a
stall deadline. On expiry the relay reports `on_quic_stall` once per session and
keeps relaying, so no payload is replayed and no session is migrated. A later
reply returns the monitor to the established state and clears the deadline. A
recognized Initial after the first reply discards earlier samples, and sampling
resumes only after the next reply. Bursts, post-reply idle, cancellation, local
queue or reply-channel pressure, and ordinary UDP stay neutral. Before any
reply, the existing connection-ID retry deadline still retires the session for
the next client datagram.

**Typed transient errors.** `on_relay_error` reports a session send or receive
failure and applies the existing transient transport classification. Idle
expiry stays neutral. DNS and socket-policy errors do not count, and nothing is
logged per packet or per byte.

**Baseline health.** `UdpHealth` keeps a signed baseline deadline for DNS and
`DIRECT` eligibility with the v0.2.1 last-writer behavior. A reply writes a
positive value and a setup or unanswered-Initial failure writes a negative one,
so the newest write decides eligibility. Application health uses separate reply
and failure timestamps. Cooling comes from the latest application failure and a
reply never ends an active cooldown. The verified flag requires a reply newer
than the latest failure and inside the reply window. A failure is recorded once
per session, so a stall followed by a transport error counts once. This evidence
stays separate from raw HTTP health, so probes, history, and schedules are
untouched.

**Application reranking.** For application UDP/443 the baseline pass runs first
and reserves exactly one original rotation. A proxy-only replacement pass runs
only when the baseline winner is a cooling application proxy with a Ready proxy
sibling, and it advances no cursor. The nested baseline path is charged once,
and the replacement pass never selects `DIRECT` or `REJECT`.

**Exit consistency for application TCP.** Two failures within the failure
window, with the latest inside the cooldown, mark a leaf as repeatedly failing.
For an eligible unpinned `url-test` group the engine runs the real UDP planner
with advance disabled and returns a healthy UDP-capable member for the current
decision. The lookup skips `Direct`, `Reject`, cooling or HTTP-dead leaves,
nested winners, and explicit selections. It also requires the candidate socket
path to pass the socket policy gate. It publishes no stored backup preference,
takes no rotation, and activates no probes. The result applies to new
application TCP flows and the group preview. Manual routes, control traffic such
as DNS, providers, health probes or subscription refreshes, rule crossing, and
isolated-policy flows keep their behavior. The baseline signed health keeps
`DIRECT` eligibility, so transfer evidence never displaces a usable proxy with
`DIRECT`. Qualifying UDP/443 flows still require a UDP-capable leaf that is not
cooling.

**Diagnostics.** `/connections` adds a top-level `udpQuality` object with
engine-lifetime counters for first replies, setup failures, unanswered Initials,
QUIC stalls, and relay failures. The counters are bounded aggregate relay
observations. They expose no per-flow or per-transfer state, encrypted HTTP
progress, or status. Exact timings live in the
[proxy group settings](../config.md).

## Consequences

A QUIC flow that finishes its handshake and then stalls cools its leaf for later
flows, and the current session keeps its channels. Concurrent replies no longer
erase a cooldown. Application TCP can follow the same healthy UDP-capable
alternative inside a `url-test` group, which improves exit consistency and
leaves manual choices, rules, and control traffic unchanged. The observer
reports at most once per session and the counters are constant-size, so state
and log volume stay bounded. Idle, bursts, ordinary UDP, cancellation, and queue
pressure stay neutral.

## Limitations

The relay observes send and receive cadence. It does not inspect encrypted
payloads, so a report indicates that a path stopped progressing without
identifying the cause. Encrypted HTTP progress and status remain outside the
relay's view. The established session is never replayed or migrated, so a client
that has already stalled recovers through its own retries. A recent reply does
not guarantee later reachability, and one flow does not prove another.

## Alternatives

- Continuing to detach on the first reply leaves post-handshake stalls
  unobserved.
- Cooling on any silence would penalize one-way UDP, bursts, and idle flows.
- Parsing encrypted QUIC payloads would need decryption or invasive inspection
  and cannot be done reliably.
- Replaying or migrating the stalled session would duplicate side effects and
  break QUIC state.
- A stored backup preference or a domain heuristic would outlive the cooldown or
  override configured routing. A planner lookup on repeated failures keeps the
  scope inside the automatic group.
