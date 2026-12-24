# 0074: Adaptive QUIC fallback through Hysteria2

- Status: accepted
- Date: 2026-12-25
- Related: [0055](0055-udp-group-routing.md), [0066](0066-quic-transfer-health.md), [0069](0069-automatic-recovery.md)

## Context

HTTP/3 can stall through Hysteria2 even after the first reply. Automatic groups
can choose another proxy, but an explicit route or a group with no healthy
alternative can keep sending new attempts over the same path. The goal is to
let the client try TCP while keeping QUIC available on other paths.

## Decision

Enable fallback with `adaptive_quic = true` under `[general]` in TOML or
`adaptive-quic: true` at the top level of mihomo YAML. Both default to `false`.

Run the normal planner, health checks and alternative selection first. Only
consider new application flows starting with a QUIC v1 or v2 client Initial on
UDP/443 when the routing domain is known and the selected leaf is Hysteria2. The
name must come from an explicit domain, a fake-IP mapping, an accepted QUIC SNI,
or a unique Linux DNS association while `[routing] strict` is false; a name known
only from a non-Linux DNS association or Linux strict history does not qualify.
Explicit Hysteria2 selections qualify. Exclude DNS, control traffic and isolated
`xudao exec` flows.

Keep a bounded, expiring cache per engine snapshot, keyed by canonical routing
host and selected leaf. A replacement snapshot starts empty. Count each session
once if the relay reports a suspected stall after a reply or a retried Initial
that went unanswered. Two distinct sessions for the same key within 60 seconds
start a 60-second cooldown. After each expiry, a fresh pair within 60 seconds
raises the cooldown to 300 seconds, then 900 seconds at most. Forget the history
after a quiet period. A held admission counts once in the statistics, not once
per retransmitted Initial; an immediate refusal on a new flow sets up no guard,
so separate attempts can count again. Neither counts as a failure nor extends the
cooldown.

While the planner still selects that leaf, a fresh matching Initial during
cooldown opens no new session. A new explicit-domain or fake-IP flow is refused
immediately, while a suppressed replacement attempt only discards its datagram
and keeps the remaining deadline. A real-IP flow keeps its admitted route,
tracker entry and client channels within the original UDP idle deadline:
suppressed Initials are dropped without replay, non-Initial datagrams and a
fresh Initial after expiry pass on that route, so a retransmission of the same
connection without a usable SNI keeps its rule. Only a different connection with
an accepted, different SNI is routed as a new flow. Never override a rule,
introduce `DIRECT` or change a manual selection. Never migrate, end or replay an
established flow.

Retain the suppressed IDs on the bounded client across host changes, automatic
handoffs and failed setups. Earlier hosts' IDs never follow a later route,
including `DIRECT`, and stay blocked after expiry. Hold at most 8 exact IDs; a
further distinct ID overflows the guard, which stops evicting and drops all
Initials until expiry. Only that overflow makes a later host change allow just
the most recently admitted ID for the rest of the flow. Non-Initial datagrams
stay eligible and no payloads are retained.

If a guarded tuple cannot continue after a terminal failure, release the outbound
and discard every datagram on it until closure or the remaining original
admission deadline, where an earlier retry deadline wins. Never replay.

## Consequences

The client decides whether and when to retry over TCP. Recovery may take time,
and a client that only supports QUIC may fail during cooldown.

Keep `udpQuality` unchanged on `/connections`. Add aggregate `quicFallback`
status with active cooldown counts, remaining time and a breakdown by reason.
Add `hysteria2Udp` counters for fragmentation, reassembly and local queue drops.
Expose no host identifiers in either summary. These observations cannot establish
packet loss. Preserve queue and reassembly limits and collision checks, including
protection against stale fragments when random packet IDs are reused.

## Alternatives

Blocking all QUIC also disables healthy paths. Cooling an entire proxy for one
host affects unrelated destinations. Switching proxies outside the matched rule
would bypass routing policy.

## Estimated implementation scope

- [Native TOML](../../crates/xudao-config/src/native.rs) and [mihomo YAML](../../crates/xudao-config/src/mihomo.rs)
- [UDP routing](../../crates/xudao-core/src/engine/udp_route.rs), [relay](../../crates/xudao-core/src/engine/udp_relay.rs) and [session observations](../../crates/xudao-proxy/src/udp.rs)
- [Hysteria2 fragments](../../third_party/rsteria2/src/protocol.rs), [UDP queues](../../third_party/rsteria2/src/udp.rs) and [connection diagnostics](../../crates/xudao-api/src/live.rs)
