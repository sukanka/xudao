# 0058: TCP connection diagnostics

- Status: accepted
- Date: 2026-12-14
- Related: [0046](0046-connection-chains.md), [0051](0051-linux-admission.md)
- Implementation: `xudao-datapath` transparent TCP handling, `xudao-core` TCP route path, `xudao-proxy` mixed inbound

## Context

The transparent TCP datapath reports a failed handler call as an
original-destination recovery failure, and the transparent and mixed listeners
log every non-success handler result as a connection error. A policy `REJECT`
returns `ProxyError::Rejected`, so a deliberate rejection looks like a datapath
fault and, on the transparent path, like a destination lookup failure. A
connection that never connects and one that fails after the relay starts are
also indistinguishable in logs, and no single record ties a TCP connection to
the peer, target, matched rule, group chain, and outbound.

## Decision

Keep destination recovery and handler execution as separate, typed outcomes in
the datapath. A TCP handler failure carries its typed `ProxyError` source and is
not relabeled as a destination lookup failure. The destination is not duplicated
inside the datapath error, which would make the core error too large; the target
is recorded in the core route log instead. `ProxyError::Rejected` stays an error
result: `REJECT` is a policy decision, not a transport fault, and routing, rule
evaluation, and wire behavior do not change.

Emit one structured debug event per routed TCP connection in the core route
path, after routing decides. Record the peer, matched rule, group chain, and
selected outbound, and distinguish a connect failure from a failure after the
relay has started. Do not log per packet, per byte, or per rule-provider lookup,
and never include payloads, credentials, or other secrets.

In transparent and mixed TCP listeners, do not report a policy rejection as a
listener error. A rejection is expected traffic: it must not raise the
listener's connection-error counters or warning/error logs, and may remain a
debug-level, non-fault event.

## Consequences

`REJECT` no longer resembles a datapath fault, and operators can tell
destination failures, connect failures, and relay failures apart. Each TCP
connection has one correlatable debug record for the route it actually took,
consistent with the chains exposed by the control API. Routing and wire
behavior are unchanged.

The core emits one structured event per routed connection rather than per
packet, so the hot path stays bounded. Rejections become quiet at the listener
and remain visible at debug level.

## Alternatives

Continuing to wrap handler errors as an original-destination failure hides the
real cause and misleads datapath diagnosis. Returning success for `Rejected`
would erase the policy signal and make the rejection indistinguishable from a
completed relay. Logging every handler failure at warning level in the
listeners is noisy for expected rejections and still does not separate connect
from relay failures. Per-packet route events would violate the hot-path logging
rule.
