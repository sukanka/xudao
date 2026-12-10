# 0027. Guarded forwarded IPv4 TCP rules

- Status: proposed. The opt-in ABI 3 implementation is experimental. Its 5% performance regression gate remains open. [Measurements and outstanding qualification](../ebpf-port-rules.md#historical-smoke-and-remaining-qualification)
- Date: 2026-12-10
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md), [0010](0010-ebpf-fast-path.md), [0012](0012-ebpf-proxied-redirect.md)

## Context

In the reviewer's namespace experiment, one UDP socket sent an IPv4 datagram
with simple IP options and then an ordinary datagram on the same tuple. WAN
replies were dropped. Hybrid capture transmitted two datagrams through the TUN
and the WAN receiver saw the router source twice. With the transport prototype,
the TUN transmitted once and the WAN receiver saw the router source followed by
the client source. The first datagram started a userspace relay. Without a reply,
conntrack could still report NEW for the second datagram, and admitting it split
the flow. The userspace relay or a queued datagram can also survive conntrack
expiry. Its 60-second idle lifetime is independent of conntrack. A NEW original
tuple alone cannot authorize a new UDP bypass, even at startup.

## Decision

On opt-in Linux builds with the `ebpf` feature, compile at most one conditional
IPv4 `/0` after the disjoint leading CIDRs. The first rule following those CIDRs
can supply an exact `DST-PORT` or a `NETWORK,tcp` wildcard when it selects the
built-in `DIRECT`. Port zero and port 53 are ineligible. `NETWORK,udp`, other
unsupported rules and CIDR overlaps stop compilation before any later fallback.
A literal IPv4 `/0` already covers the family. The terminal `MATCH,DIRECT`
behavior and the per-family capacity remain as in ADR 0010. The IPv4 fallback
uses one slot of that capacity.

The classifier uses one longest-prefix lookup. An earlier CIDR has priority for
all packets, including when its action is PUNT or its PROXY_UDP4 action cannot
handle the packet. Legacy unconditional DIRECT CIDRs retain their IPv4 and IPv6
TCP and UDP behavior. PROXY_UDP4 retains its guarded TUN handoff and existing
reload rules. Without an earlier CIDR action, UDP to the same port or any other
miss on the new fallback punts at TC to normal hybrid capture. Later rules and
IPv6 outside the leading CIDRs use normal userspace evaluation.

The engine requires Rule mode with sniffing and fake-IP rewriting disabled and
a validated built-in DIRECT. It must explicitly provide the complete literal
IPv4 proxy endpoint set, which may be empty when no IPv4 endpoints exist.
Unresolved endpoint names and configured proxy providers prevent that proof.
The legacy compiler entry points and plans constructed without endpoint proof
cannot opt into the fallback. The datapath also requires a live IPv4 hybrid TCP
listener so that failed admissions still have a consumer. Plans for standalone
TPROXY capture keep the existing CIDR subset.

## ABI and admission

ABI **3** uses the existing map names, key layouts, publication word, two slots,
and counters. Both IPv4 and IPv6 LPM maps contain 16-byte C-layout values made of
four native `u32` fields. The action, diagnostic rule ID, publication generation,
and operand are at offsets 0, 4, 8, and 12. Actions 0, 1, and 2 encode PUNT,
DIRECT, and PROXY_UDP4 with a zero operand. Action 3 encodes ordinary IPv4 TCP
DIRECT. Operands 1 through 65535 other than 53 select an exact destination port,
and `0x10000` selects any eligible TCP destination port. Unknown combinations
punt. The loader checks the embedded ELF and kernel map layouts. A rule and
the final publication word must both match the sampled generation.

TC predicts DIRECT with the existing `0x8` mark for ordinary IPv4 TCP on unmarked
unicast Ethernet ingress. It excludes VLAN, IP options, fragments, GSO/GRO,
incomplete transport headers, and zero and DNS source or destination ports.
nftables admits a conditional request only at a configured ingress when it is
tracked NEW in the original direction, has no NAT or confirmed conntrack
status, carries an initial TCP SYN, and has ordinary IPv4 and TCP headers.
Both current and conntrack original destinations must be outside earlier CIDRs,
the hybrid bypass set, and the known endpoint set. Both tuples must have TCP
and ordinary ports, and both destination ports must satisfy the exact selector
when present. The current destination must have a nonlocal unicast route.
Legacy CIDR admission precedes the fallback. A miss clears the request mark
and continues the normal capture path. Established DIRECT conntrack marks win
in either direction, and committing DIRECT preserves unrelated conntrack bits.

The namespace must reserve the TC and netfilter ingress and prerouting path,
including hooks after xudao's mangle hook that could alter a tuple before
routing. The reservation also protects packet layout between TC and nftables.
Forwarding firewall policy and postrouting source NAT still apply. Check the
reservation at startup, reload, and during supervision. The namespace owner
keeps it valid between checks. Reload closes admissions before swapping the
userspace snapshot and reopens them for the current policy. The nftables rule
rechecks delayed marks against that policy while established DIRECT flows keep
their conntrack marks.

## Validation

Regular tests cover first-match ordering, missing endpoint proof, packet and
rule encoding, and the nftables admission and reload rules. Privileged namespace
validation covers actual TC verdicts and WAN source tuples, including same-port
UDP, the unanswered UDP case, and held flows and delayed marks across reload.
The zh-CN translation is pending.
