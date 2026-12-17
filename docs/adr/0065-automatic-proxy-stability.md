# 0065: Automatic proxy stability on weak links

- Status: accepted
- Date: 2026-12-17
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md)
- Related: [0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md), [0046](0046-connection-chains.md), [0064](0064-isolated-policy.md)
- Implementation:
  - [health.rs](../../crates/xudao-core/src/health.rs) - URL-test ranking delay
  - [engine.rs](../../crates/xudao-core/src/engine.rs) - refresh and setup deadline
  - [tcp.rs](../../crates/xudao-core/src/engine/tcp.rs) - retry and backup preference
  - [domain.rs](../../crates/xudao-core/src/engine/domain.rs) - flow tracking
  - [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) - automatic selection
  - [tracker.rs](../../crates/xudao-core/src/tracker.rs) - connection chains
  - [dialer.rs](../../crates/xudao-proxy/src/dialer.rs) - sequential dialing
  - [error.rs](../../crates/xudao-proxy/src/error.rs) - transient error classification

## Context

Weak proxies alternate between acceptable and poor latency on adjacent probes.
Some selected paths stall without failing cleanly. Ranking on the latest probe
alone can move a `url-test` exit on noise, and a stalled setup can consume the
full 30-second outbound setup deadline while another group member is healthy.
Default sequential dialing also spends the shared deadline on the first
proxy-server address, so later addresses of the same family are never tried.
Users see slow page loads and frequent public-IP changes.

## Decision

**URL-test ranking.** A periodic `url-test` refresh ranks members by the median
of their latest three consecutive successful probe delays when such a run
exists. It uses the latest successful delay otherwise. The median uses only a
current run of consecutive successes. A failed latest probe is unranked and
cannot reuse older successful history. The median is only a ranking input.
Per-probe history, the latest reported delay, HTTP status
handling, and provider and group probe schedules keep recording and exposing
the same raw results. A saved live choice survives missing observations while
consecutive failures remain below `max-failed-times`. When failures reach
`max-failed-times` and another member is available, the choice is replaced
immediately. Tolerance still decides whether the saved choice is close enough
to the fastest member. Manual pins, lazy provider activation, provider result
reuse, and per-group probe bounds keep their behavior. Fallback groups keep
configured-order selection. No extra probe runs.

The existing `max-failed-times` threshold is accepted in native TOML as both
`max-failed-times` and `max_failed_times`, including when a native group
overlays a mihomo YAML profile. It is the same documented setting, and no new
tuning is required.

**New-flow setup retry.** An ordinary TCP flow admitted through an unpinned
`url-test` or `fallback` group, optionally behind manual select groups, may make
at most one sequential setup retry to a different healthy proxy leaf of the
same group. The retry applies only when the first attempt fails with a typed
transient transport error or stalls. When a backup exists, the first attempt is
abandoned after five seconds of total setup time measured from the start of
setup, including resolution. Progress does not reset that timer. The five-second
window covers the whole setup phase, not only the proxy-server connection. The
retry still finishes within the original 30-second outbound setup deadline.

The scope is deliberately narrow. The automatic group must list proxy nodes
directly, with no group between the automatic group and the leaf. No other
automatic group may be in the path. The path must contain no implicit `DIRECT`
or `REJECT`, and isolated-policy flows are excluded. TCP port 53 flows are
excluded. Typed DNS errors, socket-policy failures, protocol rejection,
authentication failure, and certificate failure are terminal. No application
byte is replayed and no established flow is migrated.
Manual selection always wins, and the retry uses the routing snapshot pinned
for the flow.

Connection tracking keeps one ID across setup attempts and updates only the
leaf and chains that completed setup. A failed attempt is not a separate
connection, and byte counters attach to the path that carried them. A retry
confirms the backup only when the first real upstream bytes arrive within the
original 30-second setup deadline. The group then prefers that backup for new
connections for about 60 seconds while it remains healthy. Concurrent reuse
does not extend the window. The preference applies only to new application TCP
flows except port 53, eligible application UDP/443 flows, and group preview. It
does not apply to DNS upstreams or provider and geo refresh downloads. The
preference is bounded and expiring per group. It changes neither raw HTTP
health nor the probe schedule. Eligible UDP/443 flows still require a
UDP-capable leaf that is not cooling, so a TCP backup cannot override
[0057](0057-url-test-udp-443.md) or the cooling rules of
[0055](0055-udp-group-routing.md).

**Sequential dialing.** In default sequential dialing, addresses within each
family are tried one at a time. A later address of a proxy server gets a share
of the remaining shared deadline when an earlier same-family address stalls,
so the first address no longer consumes the whole budget. The existing
IPv4/IPv6 family race remains, so at most one socket per family is active.
Dialing keeps the original overall deadline and applies socket protection and
the configured socket mark before connecting. No additional simultaneous
sockets are opened within a family.

No new configuration keys or settings are introduced.

## Consequences

Browsing sees fewer exit changes from single-probe noise. Once a member has a
full run, the median ignores a single outlier and reflects a sustained step in
latency only after the second new observation. A member that keeps returning no
observation can remain selected until it reaches `max-failed-times`. When a
backup exists, a first attempt that reaches five seconds of total setup time
yields to the backup, which shares the remaining 30-second deadline. A backup
becomes preferred only after its first upstream bytes arrive within that
deadline. There is no fixed added latency. A retry can also end the flow before
the deadline when the backup fails. The 60-second preference can keep new
flows on a secondary leaf after a transient failure, but health and manual
selection can remove it at any time. More paths are tried without changing
probe traffic, raw telemetry, or configuration.

## Alternatives

Using only the latest probe is simpler but keeps the observed oscillation.
Averaging or a moving average reacts more slowly than a short median and still
treats one outlier as signal. Active probing before selection adds traffic and
startup latency and can conflate target and proxy failures. Hedged parallel
setup would open extra sockets and complicate socket protection, policy routing,
and accounting. Retrying through nested groups, `DIRECT`, `REJECT`, or isolated
flows would change routing semantics beyond the admitted group. Persisting a
backup preference without expiry would hide recovery of the original member.
A configurable retry timeout or preference window would add a setting for
behavior that the existing deadline and health rules can express.
