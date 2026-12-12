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

Use one 10-second deadline from accept through the initial HTTP or SOCKS5
handshake, including the first peek and reply. [UDP ASSOCIATE](../../crates/xudao-proxy/src/socks5_udp.rs)
registration, acknowledgement and reply must fit the remaining time. Partial
progress never resets it. The association holds its permit until it ends.
On `EMFILE` or `ENFILE`, retry accepts with bounded, shutdown-aware backoff.

After route selection, the [engine](../../crates/xudao-core/src/engine.rs)
allows 30 seconds total for TCP or UDP outbound setup, including resolution,
dialing and negotiation. Shorter deadlines still apply. In particular, an
[upstream HTTP CONNECT](../../crates/xudao-proxy/src/outbound.rs) request write
and response head share 10 seconds. Closing a tracked flow cancels pending
setup or relay. These deadlines impose no idle or lifetime limit on established
TCP streams.

Linux `/connections` HTTP and WebSocket snapshots expose `tcpAdmission` under
existing access controls. Count active permits, admissions, rejections,
inbound handshake timeouts and each descriptor error across all proxy listeners.

At startup the Linux [DNS listener](../../crates/xudao-dns/src/server.rs) sets
independent limits for concurrent UDP requests and TCP sessions, each
`min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))`. This leaves descriptor
headroom for dials and probes when both pools fill. Pause UDP reads and close
excess TCP sessions. Each [controller](../../crates/xudao-api/src/live.rs)
allows eight WebSockets for `/traffic`, eight for `/logs` and eight shared by
`/connections` and `/memory`. Return HTTP 429 on excess upgrades, disconnect
on a five-second write timeout and cancel subscriptions on shutdown.

## Verification

[Listener tests](../../crates/xudao-proxy/src/inbound/tests.rs) cover stalled
handshakes, UDP registration cleanup and descriptor recovery. [Engine tests](../../crates/xudao-core/tests/e2e.rs)
cover cancellation during setup, slot reuse and idle TCP relays.
[DNS tests](../../crates/xudao-dns/tests/capacity.rs) exercise probe headroom
with both pools full. [WebSocket tests](../../crates/xudao-api/src/live/tests.rs)
check isolation and shutdown. [linux_admission.py](../../tests/netns/linux_admission.py) passed
on Linux 7.3.8 with mixed, forwarded and private TCP sharing two permits,
including reload at capacity and a separate low `RLIMIT_NOFILE` run.
