# 0039. Local-output IPv4/IPv6 TCP DIRECT admission through nft_compat xt_bpf

- Status: accepted
- Date: 2026-12-12
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md), [0010](0010-ebpf-fast-path.md), [0012](0012-ebpf-proxied-redirect.md), [0027](0027-ebpf-port-rules.md), [0038](0038-ebpf-default-linux.md)
- Implementation: present in `xudao-datapath`/`xudao-ebpf`; privileged local e2e passed on Linux `7.3.7-zen1-1-zen` with the `0f514800` binary and fixture `2fb59c9`.

## Context

The Linux `inet xudao` output NAT chain redirects every non-bypassed locally generated TCP connection to the transparent listener. This is correct but needlessly sends literal-DIRECT destinations through userspace. ADR 0010 explicitly left local output as follow-up work: TC egress is too late for the output NAT/TPROXY decision, and cgroup or `SO_MARK` designs would add marks, socket state, and attachment management. ADR 0027's forwarded-ingress classifier cannot be reused at the output hook.

The admission must be conservative. Only a locally generated, original, unmarked, initial TCP SYN whose destination has a true literal DIRECT action in the current validated plan may skip the redirect. Punt, Proxy, conditional TCP, fake-IP, sniffing, first-rule barriers, translated, unknown, DNS, IPv6 extension headers, mapped or malformed IPv6, fragments, and any earlier-mutated tuple must continue to userspace. The mechanism must not set marks, rewrite routes, attach TC egress filters, or use cgroup hooks. It must use the trusted embedded eBPF object, the existing per-generation maps, and the existing publication and fallback protocols, and remain Linux-only and explicitly enabled.

A prior disposable network-namespace experiment on Linux `7.3.7-zen1-1-zen` established only the generic IPv4 kernel plumbing: an eBPF `SOCKET_FILTER` program loaded from an ELF object and referenced by `nft_compat` `xt_bpf` revision 1 (`XT_BPF_MODE_FD_ELF`) in an `inet` output NAT chain can return a match verdict that accepts only that base chain. It used a temporary libbpf + libnftnl harness outside the tree, not the xudao binary or product configuration, and it did not exercise IPv6. It is therefore not the product E2E and makes no IPv6 or product claim. The implementation and privileged local fixture now demonstrate both families through the real binary; the prior experiment remains only historical plumbing evidence.

## Decision

### 1. Verdict point and nftables shape

When the local-output server installs its hook, it creates `local_tcp_direct` and inserts two jumps into `output_nat` only after the existing mark, outbound-mark, DNS, bypass-set, and family gates and immediately before the generic TCP redirect. Removing the hook removes the two jumps and the chain; without them, `output_nat` follows the plain redirect.

```text
chain local_tcp_direct {
    # created by the local hook; exactly one rule while admitted
}

chain output_nat {
    type nat hook output priority -100; policy accept;
    meta mark 0x1 return
    meta mark 0x4 return
    <DNS and port-53 terminal rules>
    ip daddr @<bypass4> return
    ip6 daddr <bypass6> return
    meta nfproto ipv4 meta l4proto tcp jump local_tcp_direct
    meta nfproto ipv6 meta l4proto tcp jump local_tcp_direct
    meta l4proto tcp redirect to :<listener-port>
}
```

The private chain has exactly one rule while admission is installed:

```text
<compat match "bpf" revision 1, XT_BPF_MODE_FD_ELF> counter accept
```

The installed rule includes a native `counter` after the match. It is inserted while the publication word is zero, so it is inert until the generation is resumed. A positive count in `nft list chain inet xudao local_tcp_direct` is the positive datapath observation; if the chain is absent, no hook is installed; when present, it contains exactly one rule; zero packets means no matching SYN has been seen. The chain is referenced only by those two jumps; no other chain, table, or hook may jump or goto it. Without the hook/jumps, or while the publication word is zero, the redirect continues. When the match succeeds, `accept` ends evaluation of the `output_nat` base chain only. It does not accept the packet globally; later base chains and tables (for example a foreign output filter) still see it. When the match misses, the `xt_bpf` match yields `NFT_BREAK`, no later rule exists in the private chain, and the packet returns to `output_nat` and follows the redirect.

The jumps are IPv4 and IPv6 TCP only. The generic redirect remains for all TCP so non-admitted traffic in either family keeps the existing behavior. When the existing configuration disables IPv6 TCP capture, the existing family gate returns IPv6 before the jumps; the feature does not re-enable IPv6. When IPv6 TCP capture is enabled, the IPv6 jump is active.

### 2. Program and execution

- The program is a `SOCKET_FILTER` section in the existing trusted generic host object built by `xudao-ebpf` and embedded with the verified release object ([ADR 0038](0038-ebpf-default-linux.md)). Aya loads it with the other host programs. No separate object, pinned path, or untrusted file is accepted.
- The program is mark-free: it may read `skb->mark` to reject a non-zero value, but it writes no mark, socket option, route, packet, TC, or cgroup state. It calls no helper that mutates a packet or socket. Its return value is a boolean match: non-zero admits, zero punts.
- The loader installs one rule through nf_tables netlink into the chain it created, containing a `nft_compat` `match` expression followed by a native `counter` expression and an `accept` verdict. The match has `NFTA_MATCH_NAME = "bpf"`, `NFTA_MATCH_REV = 1`, and `NFTA_MATCH_INFO` containing `xt_bpf_info_v1` with `mode = XT_BPF_MODE_FD_ELF` and `fd` set to the Aya program's raw descriptor. Revision 1 is required for `FD_ELF`; revision 0 accepts classic bytecode only. `PATH_PINNED` is not used, so there is no bpffs pin, no pathname, and no configurable program name or path. The kernel takes a program reference during rule validation; the descriptor may be closed after successful insertion.
- `nft` userspace cannot create compat expressions. A small, bounded nf_tables netlink helper owned by `xudao-datapath` inserts exactly this one expression into the existing chain, or the loader uses an existing netlink dependency for the same fixed message. The helper never accepts a program path, module name, table name, or match data from configuration. The UAPI layout is asserted at build time; a mismatch or netlink failure is a fallback, not an error that changes traffic.
- A compat expression makes `nft` report the table as managed by `iptables-nft`. This is an ownership consequence, not a permission grant: xudao owns the table, removes its owned jumps and private chain before deleting or recreating it, and never rewrites the table while a map-only reload is in progress. Topology changes restart the process ([ADR 0007](0007-zero-downtime-reload.md)); map contents reload through the existing generation protocol without touching the base chain.

### 3. Admission condition

The installed hook's nft dispatch gates require mark zero, TCP, `ct state new`, original conntrack direction, no confirmed NAT, a unicast FIB destination, and no port 53 in the current or original tuple. The socket filter repeats packet-level checks and admits only when every condition holds:

- The build supports eBPF, `ebpf.enable` is true, `ebpf.local_tcp` is true, and the current plan is conservative and local-output eligible.
- The packet is at the output hook (the chain is reachable nowhere else). For IPv4 it carries an ordinary header: version 4, IHL 5, no IP options, and no fragment (MF clear, fragment offset zero).
- For IPv6 it carries the fixed 40-byte header with byte 6 (next header) exactly TCP (6) and no extension header; hop-by-hop, routing, fragment, AH, ESP, destination options, mobility, and any other non-TCP next header punt. Neither the source at byte 8 nor the destination at byte 24 may be IPv4-mapped (`::ffff:0:0/96`); either address being malformed also punts. The existing `::1`, `fc00::/7`, `fe80::/10`, and `ff00::/8` bypass returns still run before the jumps.
- It is TCP with an initial SYN: SYN set, ACK clear, FIN and RST clear.
- Both source and destination ports are non-zero and neither is 53.
- `skb->mark` is zero. Existing TPROXY, UDP, outbound, DIRECT, and foreign marks therefore punt.
- `XUDAO_STATE[0]`, the single publication word, is nonzero and the active generation is valid.
- In the current ABI 3 value layout, the per-family LPM lookup in the active generation's inner map (`XUDAO_RULES_V4` for IPv4, `XUDAO_RULES_V6` for IPv6) returns a value whose action is exactly `ACTION_DIRECT` (1), condition zero, and `generation` equal to `XUDAO_STATE[0]`. `ACTION_PUNT` (0), `PROXY_UDP4` (2), conditional TCP DIRECT (3), and any unknown action or condition return zero.
- If the namespace cannot prove that no earlier output NAT or mangle hook can rewrite the tuple, local-output admission is not installed (see section 4).

The `rule_id` field is diagnostic only. The program does not evaluate domains, processes, UIDs, endpoints, fake-IP mappings, or provider state, and it does not consult the userspace database. On any parse failure, missing header, stale generation, malformed value, or unsupported action it returns zero; it never guesses DIRECT.

### 4. Conservative plan, DNS, and original destination

This feature does not widen the rule plan. It consumes the existing conservative compiled plan, whose eligibility already requires Rule mode with sniffing and fake-IP rewriting disabled for the accelerated subset ([ADR 0027](0027-ebpf-port-rules.md)). A plan that contains a first-rule barrier, a translated rule, an unknown or unsupported rule type, a domain/process/logical rule, a conditional TCP rule, or any other construct that the compiler cannot encode as a literal DIRECT LPM entry in either family with PUNT exceptions is not local-output eligible. Everything not encoded as a true literal DIRECT action punts to the normal redirect.

DNS is terminal in `output_nat` before the jumps, and the program also rejects port 53. Ordinary IPv6 TCP is accelerated on the same terms as IPv4: the destination must resolve through the active `XUDAO_RULES_V6` LPM map to a true literal DIRECT action. Any IPv6 extension header, IPv4-mapped or malformed IPv6, IPv4 options, or fragment punts and follows the existing redirect; the existing IPv6 bypass returns (loopback, ULA, link-local, multicast) remain before the jumps.

Domain and process fidelity are deliberately limited. A `SOCKET_FILTER` at the output NAT hook has no trustworthy domain or process identity, and adding one would require socket marks, cgroup hooks, or userspace attribution that this decision rejects. Rules that need domain, process, UID, sniffing, fake-IP, or endpoint decisions stay on the userspace/TPROXY path. The acceleration applies to literal destination DIRECT in either family, where the plan already proves the decision from the packet tuple alone.

For a new conntrack entry in either family, the current destination and the original destination are equal unless an earlier output NAT or mangle hook rewrote the tuple. At activation, xudao checks the namespace for earlier output mutation-capable hooks using the reservation/ownership discipline established for forwarded traffic, or an equivalent bounded check. If earlier mutation is possible and cannot be excluded, local-output admission is not installed; without the hook/jumps, or with the publication word zero, every packet follows the redirect. The nft gate itself requires original conntrack direction, untranslated (no NAT) status, a unicast destination route, and no port 53 in the current or original tuple. The design does not pretend to compare `ct original` in the socket filter: `SOCKET_FILTER` has no conntrack access, and nftables cannot compare the original tuple expression to the current tuple expression. The conservative control-plane reservation is the guard. If a future mechanism can prove equality on the hot path, it may tighten this, but it is not required for safety.

### 5. Per-generation publication and reload

TC and local output use the same map ABI but do not share kernel map instances. Each scope loads its own `XUDAO_STATE` and `XUDAO_RULES_V4`/`XUDAO_RULES_V6` maps from the embedded object, with its own generation counter and nft hook. Map names and ABI match; kernel objects, publication words, and IDs do not. Do not treat a particular `bpftool` map id as the one authoritative state.

Local reload uses this written order:

1. Build both new complete per-family inner maps and publish them into the inactive slot of the local server's own outer map while the old generation remains usable.
2. After staging, write zero to the local `XUDAO_STATE[0]` and issue the global `membarrier` drain. This is the quiesce barrier before the userspace swap.
3. Publish the userspace snapshot.
4. Resume by writing the new nonzero generation to the local `XUDAO_STATE[0]` only after the matching snapshot is visible.

If compilation cleanly rejects the plan before any staging mutation, the previously active scope should remain unchanged. If any staging step has touched state and the outcome is uncertain, the scope writes zero and drains so new SYNs punt to the redirect; a required reload fails instead. If userspace publication fails, xudao restores the previous plan and resumes its scopes; if resume fails, the scope remains zero and redirects. TC performs its own stage/suspend/resume on its own instances; xudao swaps userspace only after the requested scopes have staged and suspended. A mixed plan is never published.

The compat rule/hook stays installed across map-only reloads; a zero publication word is the quiesce barrier. Removing/reinserting the hook is start/stop or topology, not a map reload. Existing TCP conntrack is sticky: only the initial SYN consults the admission, a direct flow stays direct and a redirected flow stays redirected across reload, stop, and republish, and a new connection follows the newly published policy. The active per-family value's generation is checked, so a value from a stale generation never admits.

### 6. Configuration, lifecycle, and fallback

The native TOML key is `ebpf.local_tcp` and defaults to false; the Linux `enable = true` default does not turn it on. It is Linux-only. The mihomo YAML frontend exposes the same documented extension, as with the rest of `[ebpf]`, and Android normalization rejects or ignores it. Enabling it without `ebpf.enable = true` is a no-op with a warning, not an implicit enable. It is `[ebpf]` topology: changing it requires a restart ([ADR 0007](0007-zero-downtime-reload.md)); plan contents still reload in process.

Local output is independent of LAN TC. `local_tcp = true` works with an empty `interfaces` list: no interface is discovered, no TC program is attached, and only the output admission is attempted. A non-empty `interfaces` list still attaches LAN TC independently. The same compiled plan may feed each requested scope, but each scope has its own maps/state and a failure of one does not force the other into a different security posture.

With `ebpf.require = false`, a missing object, missing `xt_bpf`/`nft_compat`, failed program load, failed netlink insertion, ineligible plan, or failed publication is a stable fallback to the existing redirect. Use stable codes such as `ebpf.local_tcp.disabled`, `ebpf.local_tcp.unavailable.object`, `ebpf.local_tcp.unavailable.module`, `ebpf.local_tcp.load`, `ebpf.local_tcp.nft`, `ebpf.local_tcp.plan`, and `ebpf.local_tcp.publish`. With `require = true`, the existing startup and reload failure semantics apply; a reload keeps the old configuration.

`nft_compat` and `xt_bpf` are Linux kernel dependencies. A distribution may build them in or as modules. When they are modular, the administrator or package must make `xt_bpf` available, for example with `modprobe xt_bpf`; the prior plumbing experiment observed that an `inet` insert did not autoload `xt_bpf` when it was absent, and the privileged fixture requires preloaded modules and does not load or unload them. xudao does not request modules, does not assume `CAP_SYS_MODULE`, and needs no permission beyond the `CAP_BPF`/`CAP_NET_ADMIN` already required for eBPF loading, map updates, and nftables. Insertion failure is a fallback, never a reason to elevate.

Ownership is explicit. The hook creates the chain/jumps and inserts the rule while the publication word is zero; it enables only after the matching userspace snapshot. On stop, xudao writes zero, drains, removes the two jumps and private chain, and releases the program reference. A cleanup failure logs `local-output TCP admission cleanup failed` and leaves publication zero. If a foreign actor removes the rule or chain, traffic reverts to the redirect; lost prerequisites log `local-output TCP admission prerequisites changed`. The daemon logs `local-output TCP DIRECT admission started` with generation and rule counts, `local-output TCP DIRECT admission unavailable` with a stable code, and `local-output TCP admission rejected` for a required reload failure. There is no separate local-output status field; a configured key or a loaded program is not traffic proof. Only a positive nft counter and peer observation show admitted traffic.

## Validation

### Prior IPv4 plumbing experiment

A prior disposable network namespace on Linux `7.3.7-zen1-1-zen` used `nft_compat` and `xt_bpf`, an `inet` table with the private chain and jump, and a minimal IPv4-only `SOCKET_FILTER` program. It exercised only the generic verdict plumbing: ordinary IPv4/TCP/SYN, mark, destination, and enabled-barrier checks. The rule was `xt match "bpf" accept` and omitted the counter; `bpftool` showed a `socket_filter` program loaded by descriptor with no pin. This was not the xudao binary or the product E2E; it did not exercise IPv6, product plan compilation, or generation publication. The observed IPv4 behavior was:

- A connection to the literal-direct destination `203.0.113.2:19000` reached the controlled peer with the client source, with no redirect and no `SO_ORIGINAL_DST` substitution.
- A connection to a non-matching destination `203.0.113.3:19000` reached the local redirect listener, which observed the original destination `203.0.113.3:19000`.
- UDP to the peer was delivered unchanged; the IPv4 TCP rule had no effect on it.
- Setting the harness's publication word (standing in for `XUDAO_STATE[0]`) to zero made a new connection to the direct destination redirect, while established direct and redirected connections continued to exchange payloads. Re-enabling made a new connection direct again.
- Flushing the temporary harness chain returned a new connection to the redirect, proving that harness cleanup and its empty-chain fallback.
- A separate `inet` output filter base chain still counted the accepted direct packets (14 packets in the run), proving that `accept` ended only the `output_nat` base chain and did not bypass later filtering.
- Conntrack records carried `mark=0`, and `ip rule` was unchanged: the admission set no marks and added no policy routing.
- With `xt_bpf` unloaded, the netlink insertion failed, the module did not autoload for `NFPROTO_INET`, and the temporary harness left its empty private chain as the fallback proven above.

This experiment establishes only the IPv4 nft_compat verdict mechanism. It is not evidence of IPv6 or the product path; the implementation and privileged fixture below provide that evidence. The prior experiment used a temporary libbpf + libnftnl harness outside the repository. Production uses Aya and the trusted embedded host object; the harness is not part of this change.

### Privileged local E2E

The privileged local fixture (`tests/netns/local_tcp_direct.py`) passed on this kernel with the `0f514800` binary and fixture `2fb59c9`. It runs the real daemon in disposable router and peer namespaces and observed:

- IPv4/IPv6 literal DIRECT reach the peer once with the router's original source; the local counter increments; a later foreign output filter sees the packets; nothing is redirected.
- Nonmatching v4/v6 misses do not increment the local counter, do not reach the peer, and traverse the output redirect.
- TCP/53, UDP, and UDP/53 do not increment the local counter and remain on their existing paths.
- A held direct TCP flow survives a policy-swapping SIGHUP reload without re-entering the admission, creating a new peer connection, or being redirected; new v4/v6 misses redirect and new direct flows admit after resume.
- Cleanup removes the owned `inet xudao` table, TUN, eBPF maps/programs, policy-routing state, and listener.
- `xt_bpf`/`nft_compat` prerequisites are checked; the fixture never loads or unloads modules and skips in optional mode when they are absent.

This is a disposable-netns test, not a host deployment, and it makes no throughput or latency claim. Configuration, a loaded program, or a zero counter is not traffic proof; only the positive counter/peer observation is. The decision is accepted, but this fixture is partial evidence and does not discharge the full acceptance criteria.

### Remaining acceptance criteria

The following original criteria remain required and are not established by this fixture:

- IPv4 and IPv6 Proxy/Punt/non-DIRECT redirection with the original destination preserved. The fixture observes the redirect path but does not read `SO_ORIGINAL_DST` at the listener.
- Established redirected TCP flow retention across reload, admission stop, and republish; only a held direct flow across a policy-swapping reload is observed. Publication failure or stop leaving new SYNs redirected is also not exercised.
- Unusual packet forms: IPv6 extension headers, IPv4-mapped/malformed IPv6, IP options, fragments, nonzero skb or conntrack marks, and earlier-mutated tuples. The fixture uses ordinary headers.
- No blanket bypass for Punt, Proxy, conditional TCP, fake-IP, sniffing, first-rule barriers, translated, unknown, and existing IPv6 bypass destinations. The fixture covers nonmatching destinations, TCP/53, UDP, and UDP/53.
- No skb or conntrack mark, policy route, TC egress filter, or cgroup attachment. The fixture checks the client socket `SO_MARK` and cleanup state, not the full kernel state set.
- Missing `xt_bpf`, missing object, insertion failure, and cleanup-failure fallback. The fixture checks prerequisites and successful cleanup; optional mode skips when modules are absent rather than exercising daemon fallback.
- The process is not elevated and does not receive `CAP_SYS_MODULE`; this is not a runtime assertion in the fixture.

### Verification coverage

In-tree unit tests cover local plan projection (only `ACTION_DIRECT` with condition zero; conditional TCP and UDP request actions suppress), the xt_bpf v1 layout, netlink batch shape, foreign-hook reservation rejection, and exact private-rule shape. This report does not claim those tests were run for this change. The kernel loader test is `#[ignore]`d behind `CAP_BPF`/`CAP_NET_ADMIN` and is not claimed as run. The only network coverage asserted here is the privileged fixture result above; it is not a host deployment or a performance run.

## Consequences

### Benefits

- Literal DIRECT IPv4 and IPv6 local TCP can avoid userspace without marks, policy routing, TC egress, or cgroup state.
- The plan compiler, ABI, publication pattern, and per-flow stickiness are reused; each scope owns its own maps/state.
- The decision is conservative: unsupported or uncertain rules punt, and absence of the hook/jumps or a zero publication word is the existing redirect.
- The feature is explicit, Linux-only, independent of LAN TC, and does not change Android.
- No new daemon capability is required; only the existing eBPF/nftables permissions are used.

### Costs and limitations

- The distro must provide `xt_bpf` and `nft_compat`; a modular `xt_bpf` may need an administrator `modprobe`. Minimal kernels without these modules cannot use the optimization.
- The loader needs a bounded nf_tables netlink path for the compat expression, and the table is reported by `nft` as iptables-nft-managed while the rule is present. Hook removal deletes the owned jumps and chain first.
- Only ordinary IPv4 and IPv6 TCP literal-DIRECT SYNs are accelerated. IPv6 extension headers, IPv4-mapped or malformed IPv6, domain, process/UID, fake-IP, sniffing, conditional TCP, non-DIRECT ports, and other transports remain on the existing path.
- The guard combines nft original-direction, no-NAT, unicast-route, and port-53 gates with the namespace reservation; the socket filter itself has no conntrack access. If earlier output mutation cannot be excluded, the feature stays off.
- This ADR makes no performance claim; correctness and stable fallback come first.

### Compatibility and migration

- `ebpf.local_tcp` defaults to false, so existing configurations and traffic are unchanged.
- Enabling it with an empty `interfaces` list is valid and accelerates local output only; enabling it with LAN interfaces keeps the two attachments independent.
- It is restart-only topology, like the rest of `[ebpf]`; a plan reload does not require a restart.
- Packaging and user documentation include the module dependency and the new key; the English and zh-CN docs are updated.
- Existing eBPF deployments without `xt_bpf` continue on the redirect and report the fallback instead of failing when `require = false`.

### Security

- The program comes only from the verified embedded host object; no path, pin, or user-supplied program is accepted.
- The rule holds a trusted program reference, and the private chain is reachable only from `output_nat`.
- A match accepts only the `output_nat` base chain; it does not bypass later filtering, routing, conntrack, or other tables.
- The hot path reads only the mark and the prevalidated maps. It performs no DNS, endpoint, provider, process, or database lookup.
- Failure is closed: every missing or invalid prerequisite leaves no hook/jumps or a zero publication word and the existing redirect. No elevation or module loading occurs inside the daemon.

## Alternatives

- **cgroup or socket `SO_MARK`.** A cgroup hook or per-socket mark could identify a direct socket and let nft accept by mark. It requires socket cooperation or cgroup attachment, introduces mark state and contention, can leak across sockets, and still cannot provide domain fidelity. Rejected because it violates the mark-free, no-cgroup, and no-extra-attachment requirements.
- **A pure nftables set of DIRECT prefixes.** A userspace-published `ip daddr @direct` set before the redirect is simpler at first glance. It duplicates the plan outside the eBPF ABI, needs its own atomic set publication and PUNT-exception expansion, cannot express the conservative per-packet SYN/mark/generation checks in one place, and diverges from the classifier's map model. Rejected for this slice.
- **TC egress or `bpf_sk_assign`.** TC egress is after the output NAT/TPROXY decision, so it cannot choose DIRECT before the redirect. `bpf_sk_assign` is a proxy-handoff primitive, not a local DIRECT admission. Rejected.
- **`xt_bpf` revision 0 bytecode or `PATH_PINNED`.** Revision 0 needs classic bytecode and cannot use the eBPF map ABI. `PATH_PINNED` requires a bpffs pin and a trusted path. Rejected in favor of revision 1 `FD_ELF`.
- **iptables-nft `-m bpf`.** The available libxt_bpf offers bytecode or a pinned object, not the FD-based ELF mode, and it would add an iptables compatibility path. Rejected.
- **Keep redirecting all local TCP.** This remains the safe fallback and is unchanged for every ineligible plan, but it forgoes the acceleration this ADR scopes.

## References

- [ADR 0002: Hybrid Linux datapath](0002-hybrid-linux-datapath.md)
- [ADR 0007: Zero-downtime reload](0007-zero-downtime-reload.md)
- [ADR 0010: eBPF fast path](0010-ebpf-fast-path.md)
- [ADR 0012: Forwarded IPv4 UDP PROXY delivery](0012-ebpf-proxied-redirect.md)
- [ADR 0027: Guarded forwarded IPv4 TCP rules](0027-ebpf-port-rules.md)
- [ADR 0038: eBPF enabled by default on Linux distributions](0038-ebpf-default-linux.md)
- Linux `net/netfilter/x_tables.c`, `net/netfilter/xt_bpf.c`, and `net/netfilter/nft_compat.c` for the `match`/`xt_bpf` FD_ELF contract.
