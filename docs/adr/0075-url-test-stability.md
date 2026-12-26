# 0075: Stable URL-test selection and TCP retries

- Status: accepted
- Date: 2026-12-26
- Amends: [0065](0065-automatic-proxy-stability.md)
- Related: [0066](0066-quic-transfer-health.md), [0069](0069-automatic-recovery.md), [0070](0070-egress-health.md)

## Context

Alternating delays can flip a three-sample median every round. One fast probe
following failures can also displace a steady exit. During TCP recovery a new
flow can retry the very proxy that recently failed. For v0.2.7 we change two
`url-test` decisions.

## Decision

### Periodic selection

Keep the [ranking delay](../../crates/xudao-core/src/health.rs) from ADR 0065.
Use the median of the latest three consecutive successes, or the latest delay
for a shorter run. A failed or absent latest observation has no rank.

When the saved automatic winner is live and measured, [refresh](../../crates/xudao-core/src/engine.rs)
considers a challenger only if its last two actual observations on the same leaf
both succeeded and each raw delay is strictly below the winner's ranking delay.
Repeated refreshes of one sample cannot satisfy this test. Among all qualifying
challengers, choose the lowest ranking delay, breaking ties by configured order.
Switch only if the ranked improvement strictly exceeds `tolerance`. An ineligible
fastest leaf cannot hide another qualifying leaf.

If no winner is saved, the winner has left the group or its route is HTTP-dead,
choose immediately by the existing ranking. Keep a live winner through a missed
probe below `max-failed-times`. A live manual preference still wins and resumes
immediately on HTTP recovery. Automatic selection never rewrites it.

### TCP setup retry

For an eligible [retry](../../crates/xudao-core/src/engine/tcp.rs) without a live
manual preference, first reuse an eligible confirmed backup. Otherwise rank
healthy, permitted proxy leaves listed directly in the same group by the same
short median, then configured order. Unmeasured leaves rank last. The two-sample
promotion test applies only to periodic selection.

If A fails and B returns the first upstream byte within the original setup
deadline, remember A with B's confirmed preference. For the first 30 seconds
from confirmation, if a **new flow** fails setup on B, prefer the best eligible
third proxy C with a successful measurement. A remains eligible when none exists.
Compare canonical leaf identities so case aliases cannot bypass this rule.
At 30 seconds normal retry ranking resumes. Reuse never extends the 60-second
preference. Keep the generation, selection revision, pin recovery and concurrent
confirmation checks.

Only a typed transient transport failure or a 5-second setup stall can trigger
the single sequential retry within the original 30-second budget. Keep all
ADR 0065 exclusions, including TCP/53, DNS, control traffic, isolated flows,
nested automatic groups, `DIRECT` and `REJECT`. Never replay or migrate traffic.

## Consequences and checks

An offline trace holds A at 180 ms and warms B with three 320 ms probes.
With `tolerance = 100` ms and `max-failed-times = 2`, count subsequent changes
of the saved winner. F denotes a failed probe.

| B observations in ms | v0.2.6 switches | v0.2.7 target |
| --- | ---: | ---: |
| 50, 320, 50, 320, 50, 320, 50, 320 | 6 | 0 |
| F, F, 50, F, F, 50, F, F | 4 | 0 |

Also test sustained improvements, strict equality boundaries, immediate failover,
case aliases, two-member recovery and both expiry boundaries. These synthetic
traces establish no website or verification outcome.

A single fast result can now take another probe to confirm. A fixed hold time
would also delay failover. Other group types, raw health data, control APIs,
UDP capability and cooldown rules, reloads and probe schedules stay unchanged.
