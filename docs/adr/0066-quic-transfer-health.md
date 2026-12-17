# 0066: QUIC transfer health after the first reply

- Status: proposed
- Date: 2026-12-18
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md), [0065](0065-automatic-proxy-stability.md)
- Related: [0046](0046-connection-chains.md), [0054](0054-linux-udp-memory.md)
- Planned implementation: [udp.rs](../../crates/xudao-proxy/src/udp.rs) (`run_queued_observed`, `UdpObserver`, `RelayExit::Stalled`), [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`Feedback`, `UdpHealth`), [tcp.rs](../../crates/xudao-core/src/engine/tcp.rs) (`preferred`), [tracker.rs](../../crates/xudao-core/src/tracker.rs)

## Context

As of v0.2.1 the relay detaches its UDP observer on the first valid reply. In
[`udp.rs`](../../crates/xudao-proxy/src/udp.rs), `run_queued_observed` takes the
observer when a reply is forwarded and marks the initial state reported, so a
QUIC flow that completes its handshake and then stops making progress keeps its
member until the idle timer. HTTP/HTTPS probes describe TCP reachability only;
they cannot see a UDP/443 path that forwards the handshake and then loses later
packets.

Concurrent first replies compound the problem. Reply and cooldown evidence share
one slot in `UdpHealth`, so a positive reply from another flow can overwrite a
cooldown that a stalling flow just recorded, and the automatic group keeps
selecting a path that already failed for QUIC. Operators also lack a per-flow
signal that separates a stalled transfer from ordinary one-way UDP or a quiet
but healthy flow.

## Decision

**Post-handshake monitoring.** Keep passive monitoring attached after the first
reply. Once a recognized client Initial has been forwarded successfully and the
session has returned a reply, continue to observe the relay's datagram cadence
for the life of the session. The stream is treated as QUIC from that point on,
so the relay does not need to parse encrypted short headers. Report a stall at
most once per session, and only for sustained, spaced outbound sends with no
inbound progress over a sustained interval. Inbound progress is any received
datagram. A short silence, a burst of sends, idle expiry, cancellation, local
queue or reply-channel pressure, and ordinary (non-QUIC) UDP stay neutral: they
neither report a stall nor cool a member. The existing initial-only early
retirement is unchanged; when no reply ever arrives, the connection-ID retry
deadline of [0055](0055-udp-group-routing.md) still retires the session early.
The post-handshake report is additive: it does not replay or migrate an
established session.

**Typed transient errors.** Report typed transient UDP relay failures, such as a
send or transport error classified as transient, separately from idle. Idle
expiry is not a failure and stays neutral. DNS and socket-policy errors still do
not count. Nothing is logged per packet or per byte.

**Cooldown under concurrent replies.** A sustained-stall or transient report
records the same kind of UDP/443 cooldown as [0055](0055-udp-group-routing.md)
and [0057](0057-url-test-udp-443.md). Automatic selection must honor that
cooldown even when another flow returns a positive reply at the same time: reply
evidence may refresh availability but must not overwrite a newer cooldown.
Cooldown and reply evidence stay separate from raw HTTP health, so HTTP probes
are neither raised nor lowered, and passive UDP observations do not alter probe
history or schedules.

**Exit consistency for application TCP.** Repeated failures across flows for a
group member should also guide eligible application TCP toward the same healthy,
UDP-capable alternative within that group, so HTTP/3 and the rest of a session
exit consistently. This reuses the bounded, expiring per-group preference of
[0065](0065-automatic-proxy-stability.md) and applies only to new, unpinned
`url-test` application TCP flows whose automatic group reaches a healthy
UDP-capable leaf. It does not use domain heuristics, does not touch manual routes
or explicit pins, does not apply to control traffic such as DNS, providers,
health probes, or subscription refreshes, and does not cross rules or substitute
an implicit `DIRECT`. Qualifying UDP/443 flows still require a UDP-capable leaf
that is not cooling.

**Diagnostics.** Extend `/connections` with bounded per-flow UDP/443 quality
fields, such as the latest stall or transient report and whether the session is
progressing, alongside the existing chains and byte counters. The fields are
sampled with the connection snapshot, are bounded per flow and per snapshot, and
never include payloads, credentials, or other secrets. They describe observed
relay behavior, not encrypted HTTP progress or status.

Exact thresholds and timings live in the [proxy group settings](../config.md)
and are not fixed here.

## Consequences

A QUIC flow that completes its handshake and then silently stalls becomes
visible for selection, so an automatic group can cool that leaf for subsequent
flows while the current session's channels stay intact. Concurrent replies can
no longer erase a cooldown that another flow just recorded. Exit consistency
improves because application TCP can follow the same healthy UDP-capable
alternative, without changing manual choices, rules, or control traffic.
Detection depends on real traffic and reports at most once per session, so state
and log volume stay bounded. Idle, bursts, ordinary UDP, cancellation, and queue
pressure remain neutral, so healthy one-way flows are not penalized.

## Limitations

The relay can only decide from what it can observe. After the handshake, QUIC
payloads are encrypted, so detection watches send and receive cadence rather
than decrypted frames; it cannot tell an application-level stall from a path
that silently drops packets. A report says the path stopped progressing, not
why. It makes no claim that encrypted HTTP progress or status is visible, and it
does not solve Cloudflare or other target-side challenges. The established
session is never replayed or migrated, so a flow that has already stalled in the
client recovers only through the client's own retries. A recent reply still does
not guarantee later reachability, and measurements from one flow do not prove
another.

## Alternatives

- Continuing to detach on the first reply leaves post-handshake stalls undetected
  and keeps selecting a path that already failed.
- Cooling on any silence would penalize one-way UDP, bursts, and idle flows.
- Parsing encrypted QUIC payloads would require decryption or invasive
  inspection and cannot be done reliably.
- Replaying or migrating the stalled session would duplicate side effects and
  break QUIC connection state.
- Reordering TCP by domain heuristics would override configured routing; a
  bounded per-group preference keeps the scope inside the automatic group.
