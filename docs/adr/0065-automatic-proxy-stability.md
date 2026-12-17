# 0065: Automatic proxy stability on weak links

- Status: accepted
- Date: 2026-12-17
- Amends: [0055](0055-udp-group-routing.md), [0057](0057-url-test-udp-443.md)
- Related: [0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md), [0046](0046-connection-chains.md), [0064](0064-isolated-policy.md)
- Implementation: [health.rs](../../crates/xudao-core/src/health.rs), [engine.rs](../../crates/xudao-core/src/engine.rs) (`refresh_url_test`, `setup_outbound`), [domain.rs](../../crates/xudao-core/src/engine/domain.rs) (`select_flow`, `FlowTarget::track`), [udp_route.rs](../../crates/xudao-core/src/engine/udp_route.rs) (`Planner::automatic`), [tracker.rs](../../crates/xudao-core/src/tracker.rs) (`ConnectionRecord::chains`), [dialer.rs](../../crates/xudao-proxy/src/dialer.rs) (`dial_sequential`), [error.rs](../../crates/xudao-proxy/src/error.rs) (`ProxyError::is_transient_transport`)

## Context

Weak proxies alternate between acceptable and poor latency on adjacent
probes, while some selected paths stall without failing cleanly. A `url-test`
group that ranks on the latest probe alone can move the exit on noise, and a
stalled setup can consume the full 30-second outbound deadline even though
another member of the same group is healthy. Default sequential dialing also
spends the shared deadline on the first address, so a later address of the same
family is never tried. Users see slow page loads and frequent public-IP changes
from ordinary browsing.

## Decision

**URL-test ranking.** A periodic `url-test` refresh ranks members by the median
of their latest three consecutive successful probe delays when such a run
exists, and by the latest successful delay otherwise. The median is only a
ranking input: per-probe history, the latest reported delay, HTTP status
handling, and provider and group probe schedules keep recording and exposing
the same raw results. A saved live choice survives missing observations while
consecutive failures remain below `max-failed-times`. When failures reach
`max-failed-times` and another member is available, the choice is replaced
immediately. Tolerance still decides whether the saved choice is close enough
to the fastest member. Manual pins, lazy provider activation, provider result
reuse, and per-group probe bounds keep their behavior. Fallback groups keep
configured-order selection, and no extra probe runs.

**New-flow setup retry.** An ordinary TCP flow admitted through an unpinned
`url-test` or `fallback` group, optionally behind manual select groups, may make
at most one sequential setup retry to a different healthy proxy leaf of the
same group. The retry applies only when the first attempt fails with a typed
transient transport error or stalls. With a backup available, a stalled first
attempt is abandoned after about five seconds, and the retry still finishes
within the original 30-second outbound setup deadline. The scope is deliberately
narrow: the automatic group must list proxy nodes directly, with no group
between the automatic group and the leaf, no other automatic group in the path,
no implicit `DIRECT` or `REJECT`, and no isolated-policy flow. DNS failures and
socket-policy failures are not retried, and protocol rejection, authentication
failure, and certificate failure are terminal. No application byte is replayed
and no established flow is migrated. Manual selection always wins, and the
retry uses the routing snapshot pinned for the flow.

Connection tracking and the `/connections` chains name the leaf that completed
setup, so a failed attempt is not reported as a successful flow and byte
counters attach to the path that carried them. After a successful retry, the
group prefers that backup for new connections for about 60 seconds while it
remains healthy. The preference applies only to new flows, is bounded and
expiring per group, and changes neither raw HTTP health nor the probe schedule.
New UDP/443 flows still require a UDP-capable leaf that is not cooling, so a TCP
backup cannot override [0057](0057-url-test-udp-443.md) or the cooling rules of
[0055](0055-udp-group-routing.md).

**Sequential dialing.** In default sequential dialing, a later address of a
proxy server in the same address family gets a share of the shared deadline
when an earlier address stalls, instead of the first address consuming the
whole budget. Dialing keeps one socket at a time, keeps the original overall
deadline, and applies socket protection and the configured socket mark before
connecting. No additional simultaneous sockets are opened.

No new configuration keys or settings are introduced.

## Consequences

Browsing sees fewer exit changes from single-probe noise, and a group can
abandon a stalled path sooner while keeping the original failure deadline.
Saved choices may lag a real improvement by up to two refresh rounds, and a
member that keeps returning no observation can remain selected until it reaches
`max-failed-times`. The single retry can add one setup attempt and about five
seconds of additional latency before a slow but working first path is replaced;
if the backup also fails, the flow still ends at the original deadline. The
60-second preference can keep new flows on a secondary leaf after a transient
failure, but health and manual selection can remove it at any time. More paths
are tried without changing probe traffic, raw telemetry, or configuration.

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
