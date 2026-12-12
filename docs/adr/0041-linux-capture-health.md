# 0041. Detect loss of Linux transparent capture

- Status: accepted
- Date: 2026-12-12
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md), [0039](0039-local-output-tcp-direct.md)

## Context

A firewall reload can remove `inet xudao` or flush its rules while listeners,
policy routes and the TUN remain up. The daemon can still answer API calls as
traffic bypasses the proxy. Only some eBPF consumers previously scheduled a
periodic check. Reloading the configuration preserves the kernel topology.

## Decision

The [daemon](../../crates/xudao/src/main.rs) checks Linux transparent capture
every ten seconds. Run `nft -j -a -t list table inet xudao` on a blocking worker
under the control-plane generation lock. Limit each query to three seconds,
16 MiB of output and 16 KiB of diagnostics. Terse mode omits named set contents,
but nft can still expand anonymous prefix sets. Skip rule expressions during
deserialization. Mixed-only and embedded servers have no capture to poll.
Packet and flow handlers do no extra work.

The [nft guard](../../crates/xudao-datapath/src/nft.rs) identifies the installed
table by its kernel handle and exact table comment. Check that the table is
active and that the rule handles recorded before eBPF attachment remain in
`prerouting`, `output_nat`, hybrid `output_udp` and the optional QUIC
`output_filter` chain. Extra eBPF dispatch rules and changes to
private admission chains are valid. The [engine](../../crates/xudao-core/src/engine.rs)
retains its separate eBPF revalidation and degradation policy.

Loss of nftables capture or failure to verify it reports `E_NFT_CAPTURE` and
exits nonzero. [ADR 0044](0044-linux-capture-policy-routing.md) extends the same
check to installed policy rules and defaults with `E_ROUTE_CAPTURE`. Unwind the
normal guards, removing the owned routes and TUN even if the table disappeared.
Delete only a verified table by handle. Chain and rule
comments can never establish table ownership, including during stale-owner
reconciliation. Leave a conflicting table for the administrator to resolve.

## Consequences

The packaged `Restart=on-failure` policy can rebuild capture through the
normal startup sequence. A restart interrupts active flows. Traffic may bypass
capture between the firewall change and recovery. The check detects structural
loss. In-place edits that preserve rule handles and unrelated routing changes
are outside its scope.

## Alternatives

Reinstalling rules in place would require coordinating table ownership, live
listeners, routing and both eBPF scopes during a firewall reload. Restarting
uses the existing startup and rollback paths. Monitoring all nftables events
would also require a resync path for dropped notifications.
