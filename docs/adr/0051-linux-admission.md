# 0051. Bound Linux daemon admission under load

- Status: proposed
- Date: 2026-12-13
- Related: [0040](0040-peak-memory.md), [0049](0049-ebpf-tcp-socket.md)

## Context

Linux listeners share a process descriptor limit. Per-listener limits multiply
with the listener count, and checks inside a handler leave tasks waiting for
the first byte unbounded. Either can exhaust resources needed by DNS and the
controller.

## Decision

Give each running Linux daemon `Engine` one TCP admission object across rule
reloads. Expose it through an optional `TrafficHandler` method that
defaults to `None`. Existing handlers need no changes. Keep the Android private
VPN configuration and behavior unchanged.

After each accept, [mixed](../../crates/xudao-proxy/src/inbound.rs),
[transparent, forwarded and private TCP listeners](../../crates/xudao-datapath/src/tproxy.rs)
must try to acquire a permit before spawning. Close excess sockets immediately
without queuing or evicting existing streams. Hold the permit through handshake
and relay, releasing it on completion, error or cancellation.

At startup, set the descriptor safety limit to `max(1, soft RLIMIT_NOFILE / 4)`
using integer division. Default to `min(8192, safety limit)`. Allow an optional
integer override from 1 through 65536 via TOML `[general] max_tcp_connections`
(alias `max-tcp-connections`) or top-level mihomo YAML `max-tcp-connections`.
Clamp it to the safety limit to leave spare descriptors for outbounds and
other services. Reject changes on reload as restart-required.

Use one 10-second deadline for the entire initial HTTP or SOCKS5 handshake,
including the first peek. Partial progress never resets it. Add no idle or
lifetime limit to established streams. On `EMFILE` or `ENFILE`, retry accepts
with bounded, shutdown-aware backoff.

On Linux, extend the existing authenticated `GET /connections` response with
`tcpAdmission`. Report the shared limit and active permit count. Across all
proxy listeners, count accepted and rejected connections, handshake timeouts
and separate `EMFILE` and `ENFILE` accept failures.

Give DNS TCP and UDP independent bounded capacity so either can make progress
when the other is full. Retry DNS TCP accepts with the same backoff. Bound
controller WebSocket subscribers on `/traffic` and `/logs`, disconnect slow
readers on send timeout and cancel outstanding work on shutdown. Release all
permits and subscriptions on every exit.

## Required tests

- Check both config formats, range validation, low soft limits, clamping and
  restart-only reloads. Verify authenticated counters and unchanged handlers.
- With one permit, stall the first peek and trickle HTTP and SOCKS5 requests.
  Verify prompt rejection, timeout recovery and idle relay survival past 10 s.
- In a network namespace, saturate mixed, forwarded and private TCP paths
  against the same limit. Verify original destinations and reuse after close.
- Force descriptor exhaustion, verify bounded retries and resume after release.
  Saturate each DNS transport and slow WebSocket readers independently. Check
  continued service, send timeouts and leak-free shutdown.
