# 0051. Bound Linux daemon admission under load

- Status: accepted
- Date: 2026-12-13
- Related: [0040](0040-peak-memory.md), [0049](0049-ebpf-tcp-socket.md)

## Context

Linux listeners share a process descriptor limit. Per-listener limits multiply
with the listener count, and checks inside a handler leave tasks waiting for
the first byte unbounded. Either can exhaust resources needed by DNS and the
controller.

## Decision

Each Linux daemon `Engine` keeps one [TCP admission limit](../../crates/xudao-proxy/src/admission.rs)
across reloads. `TrafficHandler::tcp_admission` defaults to `None`.
Android VPN ignores the setting and warns when it is present.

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

Linux `/connections` HTTP and WebSocket snapshots expose `tcpAdmission` under
existing access controls. Count active permits, admissions, rejections,
handshake timeouts and each descriptor error across all proxy listeners.

The [DNS listener](../../crates/xudao-dns/src/server.rs) independently caps
UDP at 256 concurrent requests and TCP at 256 sessions. Each [controller](../../crates/xudao-api/src/live.rs)
allows eight WebSockets for `/traffic`, eight for `/logs` and eight shared by
`/connections` and `/memory`. Return HTTP 429 on excess upgrades, disconnect
on a five-second write timeout and cancel subscriptions on shutdown.

## Verification

[Listener tests](../../crates/xudao-proxy/src/inbound/tests.rs) cover stalled
handshakes, idle relays and descriptor recovery. [DNS](../../crates/xudao-dns/tests/capacity.rs)
and [WebSocket tests](../../crates/xudao-api/src/live/tests.rs) check isolation
and shutdown. [linux_admission.py](../../tests/netns/linux_admission.py) passed
on Linux 7.3.8 with mixed, forwarded and private TCP sharing two permits,
including reload at capacity and a separate low `RLIMIT_NOFILE` run.
