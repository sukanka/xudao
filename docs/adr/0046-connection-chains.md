# 0046. Connection chains in the control API

- Status: accepted
- Date: 2026-12-12

## Context

MetaCubeXD 1.280.1 at `yacd.askk.cc` showed only the final node for live
connections. xudao-core stored the selected leaf outbound and xudao-api emitted
it as a one-element `chains` array. mihomo appends a selector's name to the chain
of the child it selects, and the dashboard reverses the array for display, so the
API must keep mihomo's leaf-first order.

## Decision

Capture the canonical route path in xudao-core when a TCP connection or UDP flow
selects its route. Walk from the rule target, from `DIRECT` in direct mode, or
from `GLOBAL` in global mode, through each selected group to the leaf outbound.
Include the implicit runtime `GLOBAL` selector when the flow traversed it. Store
the canonical group names and leaf outbound with the connection record so later
selector, group, or mode changes do not rewrite existing flows.

HTTP and WebSocket `/connections` serialize `chains` leaf-first. An ungrouped
flow produces a single element such as `["DIRECT"]`. When group `Proxy` selects
group `Auto` and `Auto` selects outbound `node-a`, the entry is
`["node-a","Auto","Proxy"]`. A flow in global mode that traverses the implicit
selector ends with `GLOBAL`. Leave `rule` and `rulePayload` unchanged.

## Consequences

Dashboards display the full outer-to-inner path instead of the leaf alone. A
chain describes the selection that admitted the flow, so changing a selector
affects only new flows. Ungrouped routes remain compatible with clients that
expect one entry. The tracker stores one small owned path per flow, and route
resolution already knows the canonical group names.

## Alternatives

Deriving `chains` in xudao-api from the current group graph on each snapshot
cannot reconstruct the path a flow actually took after selections changed. It
would also need to special-case the implicit `GLOBAL` selector. Emitting groups
outermost-first would put the leaf first after display reversal.
