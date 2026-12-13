# 0055: UDP-aware automatic group routing

- Status: accepted
- Date: 2026-12-13
- Related: [0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md), [0036](0036-vless-reality-client.md), [0046](0046-connection-chains.md), [0054](0054-linux-udp-memory.md), [0057](0057-url-test-udp-443.md)

## Context

HTTP/3 runs QUIC over UDP/443. After a restart the health store is empty, so automatic groups in
[`engine.rs`](../../crates/xudao-core/src/engine.rs) pick an untested member from HTTP evidence alone. When it
lacks UDP support or has a broken UDP path, HTTP/3 fails intermittently. `health.rs` stores only HTTP probe
settings and results, and `connect_udp` in [`outbound.rs`](../../crates/xudao-proxy/src/outbound.rs) returns an
unsupported or transport error when it cannot open the flow. Every upload or reply restarts the [`udp.rs`](../../crates/xudao-proxy/src/udp.rs)
idle timer, so Initial retransmissions keep a stalled flow alive.

## Decision

Make automatic outbound selection UDP-aware. Only `url-test`, `fallback`, and `load-balance` change. Explicit
selectors, rules, `DIRECT`, `REJECT`, `GLOBAL`, and connection chains keep their configured choice.

**Static capability.** Add a side-effect-free UDP check to `Outbound` in
[`outbound.rs`](../../crates/xudao-proxy/src/outbound.rs), matching the protocol and transport conditions
that `connect_udp` supports. HTTP and SSH lack UDP support. VLESS support follows its UDP mode and
transport, and Hysteria2 and TUIC carry UDP natively. The check reports local capability only, and a peer
can still refuse UDP during negotiation. Automatic groups skip members without it, including nested
members. A nested `select` resolves its explicit selection. Explicit choices and rules keep their
configured target, and reaching a member without UDP support fails.

**Passive health.** Record per-outbound health from real flows. The first valid reply from a flow samples
positive health before reply-queue admission and favors the member for 60 seconds. A transient UDP setup
failure, an explicit negotiation refusal, or unanswered QUIC Initials cool the UDP/443 path for 30
seconds. DNS and socket-policy errors do not. Keep this state separate from the HTTP settings and history
in `health.rs`, bounded, expiring, and scoped per outbound. HTTP probes leave it untouched, and passive
UDP observations leave provider and HTTP health untouched. Do not carry observations across a replaced
provider node with the same name and a new endpoint
([0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md)). Track UDP/443 separately
from other UDP.

**Ranking.** For UDP/443, only `url-test` uses the positive reply evidence to rank a member above HTTP
latency. Positive replies do not reorder `fallback` or `load-balance`. HTTP health still marks members
dead and drives TCP probes. In a cold group, avoid the first untested TCP tunnel among unmeasured
members. Prefer native-UDP transports such as Hysteria2 and TUIC, then configured order. These
preferences apply only where measurements are absent. Evaluate at flow routing without unsolicited
probes or startup blocking, and keep lazy activation. Amended by [0057](0057-url-test-udp-443.md): a
usable saved live TCP choice is preferred for new UDP/443 flows, with this order reserved for an
unsupported, cooling, or unavailable preferred member.

**Stalled QUIC flows.** In [`udp.rs`](../../crates/xudao-proxy/src/udp.rs), using [`sniff/quic.rs`](../../crates/xudao-proxy/src/sniff/quic.rs),
watch client Initials after a successful send. Two Initials with matching connection IDs sent at least
200 ms apart start a two-second deadline from the first send, and a later retry can start it immediately.
If the deadline passes without a reply and the route passes through an automatic group with another
candidate, retire only the outbound session. The handler, target, rule, sniffed domain, and existing
channels stay. On the next client datagram only, reselect inside the matched group. Retries without a
complete ClientHello therefore avoid new rule evaluation. If the replacement session fails setup, the
admitted route stays for the next fresh client datagram within the idle deadline. Log
`[udp-quic-no-reply]`. No payload is replayed, and a flow that received a reply keeps its member.
Unsolicited one-way UDP, idleness, cancellation, and queue pressure are not failed probes. Only
unanswered Initial retries after successful sends cause early session retirement. Initial headers are
recognizable even when payloads are encrypted.

## Consequences

Automatic groups avoid members that cannot carry UDP, so HTTP/3 is more likely to recover on the first
post-restart connection. Passive evidence needs real traffic, so cold starts remain heuristic. A retired
session keeps the client flow and its channels, so the next datagram reselects without replay. Bounded UDP
health state follows the existing reload lifecycle. TCP selection, HTTP health, provider overrides, lazy
activation, tolerance, load-balance rotation, and startup timing keep their behavior. Exact timings belong in
the [proxy group settings](../config.md).

## Limitations

The design relies on passive detection and makes no reachability guarantee. A broken UDP path is discovered
only when the client retries. Static support reports local capability, and a peer refusal is known only from
traffic. Only QUIC Initial packets are inspected. Early retirement ends the outbound session and keeps the
client flow and its channels, so the next datagram reselects on a new member. A recent reply does not
guarantee later reachability.

## Alternatives

- Active UDP probes add startup work and traffic, and can conflate target and outbound failures.
- Keeping HTTP-only selection leaves the current intermittent failure.
- Requiring QUIC transports regardless of evidence would override explicit selectors and rules.
- In-place migration or payload replay would duplicate side effects and break QUIC state.
