# 0044. Detect loss of Linux capture policy routing

- Status: accepted
- Date: 2026-12-12
- Related: [0002](0002-hybrid-linux-datapath.md), [0005](0005-ipv6-tcp-transparent.md), [0007](0007-zero-downtime-reload.md), [0041](0041-linux-capture-health.md)

## Context

A network manager can remove an `ip rule` or a capture default while the nftables
table and listeners stay intact. Marked traffic can then bypass the proxy. A
configuration reload preserves the kernel topology.

## Decision

Extend the [guard](../../crates/xudao-datapath/src/nft.rs) check on the existing
10-second blocking worker. Check only the IPv4 and IPv6 entries recorded after
successful installation. Standalone TPROXY needs TCP. Hybrid also needs UDP.
Each protocol can have different family coverage. eBPF is independent and
mixed-only servers skip the check.

Use one numeric, detailed JSON `ip -batch` per installed family. Query rules at
the recorded priorities and exact defaults in the capture tables. Share a
three-second deadline with nftables and cap each ip batch at 256 KiB of output
and 16 KiB of diagnostics. No packet or flow handler performs these queries.

Require protocol 242 on both objects. TCP uses priority 100, mark/mask `0x1/0x1`,
table 2023 and a local default on `lo`. UDP uses priority 110, `0x2/0x2`, table
2024 and a unicast default on the installed TUN. Check the family-specific
scope and reject extra selectors or a different next hop. Specify the IPv6
default metric of 1024 on add and delete so lower metrics survive. Linux can match a
more specific rule on deletion when its extra selectors are omitted. Verify
ownership before cleanup and skip ambiguous deletes. Never flush a priority
or table.

## Consequences

The [engine](../../crates/xudao-core/src/engine.rs) reports `E_ROUTE_CAPTURE`
for missing or unverifiable capture routing. nftables retains `E_NFT_CAPTURE`.
Both follow the existing cleanup and nonzero exit path so `Restart=on-failure`
can rebuild capture. Traffic can bypass capture until recovery and a restart
interrupts flows. The [namespace test](../../tests/netns/capture_health.py)
exercises loss and cleanup alongside foreign state.

These snapshots establish presence. They cannot prove precedence over earlier
rules or more specific routes, distinguish an identical replacement, or make
inspection and deletion atomic against concurrent administrator changes.

## Alternatives

A route lookup tests one destination and can succeed via a foreign rule.
Full routing dumps scale with unrelated tables. Repair in place would duplicate
startup conflict handling and rollback under the reload lock.
