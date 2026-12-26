# Architecture Decision Records

ADRs capture decisions that are expensive to reverse: datapath design, public
configuration schema, security boundaries, licensing, and dependency choices.

## Rules

- English only.
- One decision per file.
- Number sequentially: `0001-short-title.md`.
- Status: `proposed`, `accepted`, `rejected`, `superseded by NNNN`.
- Link related ADRs and the code/PRs that implement them.
- Update `AGENTS.md` only when a decision becomes a hard project rule.

## Linux fast path

- [0010: eBPF fast path](0010-ebpf-fast-path.md)
- [0012: Forwarded IPv4 UDP PROXY delivery](0012-ebpf-proxied-redirect.md)
- [0027: Guarded forwarded IPv4 TCP rules](0027-ebpf-port-rules.md)
- [0038: eBPF enabled by default on Linux distributions](0038-ebpf-default-linux.md)
- [0039: Local-output IPv4/IPv6 TCP DIRECT admission](0039-local-output-tcp-direct.md)
- [0048: Deliver Linux transparent UDP to sockets without a TUN](0048-ebpf-udp-socket.md)
- [0049: Deliver local Linux TCP to transparent sockets with eBPF](0049-ebpf-tcp-socket.md)

## Configuration

- [0035: Managed mihomo geo databases](0035-managed-mihomo-geo-data.md)
- [0037: Deferred HTTP providers at startup](0037-deferred-http-providers.md)
- [0042: Controller and inbound access validation](0042-controller-and-inbound-access.md)
- [0043: Offline and strict configuration checks](0043-offline-config-check.md)
- [0045: Dashboard proxy selection and mode switching](0045-dashboard-switching.md)
- [0046: Connection chains in the control API](0046-connection-chains.md)
- [0047: Include one mihomo YAML file in native TOML](0047-mihomo-dropin.md)
- [0056: Defer failed managed geo downloads at cold startup](0056-deferred-managed-geo.md)
- [0060: Dashboard proxy-group order](0060-dashboard-group-order.md)
- [0071: Subscription metadata for HTTP proxy providers](0071-subscription-metadata.md)

## Routing

- [0061: Linux domain-aware network policy](0061-linux-domain-routing.md)
- [0062: Isolated application networking with `xudao exec` on Linux](0062-linux-isolated-exec.md)
- [0063: Named rootless network namespaces on Linux](0063-named-linux-netns.md)
- [0064: Constrained egress selection for isolated Linux flows](0064-isolated-policy.md)

## DNS

- [0059: Strict DNS leak protection](0059-dns-leak-protection.md)

## Outbounds

- [0029: TUIC v5 outbound](0029-tuic-v5-outbound.md)
- [0030: SSH outbound with pinned host keys](0030-ssh-outbound.md)
- [0033: Sing-mux Yamux for outbound TCP](0033-sing-mux-yamux.md)
- [0036: VLESS REALITY client transport](0036-vless-reality-client.md)
- [0055: UDP-aware automatic group routing](0055-udp-group-routing.md)
- [0057: URL-test UDP/443 affinity](0057-url-test-udp-443.md)
- [0065: Automatic proxy stability on weak links](0065-automatic-proxy-stability.md)
- [0066: QUIC transfer health after the first reply](0066-quic-transfer-health.md)
- [0069: Automatic-group recovery with a fixed preference](0069-automatic-recovery.md)
- [0070: Local egress policy failures in automatic groups](0070-egress-health.md)
- [0074: Adaptive QUIC fallback through Hysteria2](0074-adaptive-quic-fallback.md)
- [0075: Stable URL-test selection and TCP retries](0075-url-test-stability.md)
- [0076: Lifetime of a confirmed URL-test backup](0076-confirmed-backup-lifetime.md)

## Daemon

- [0040: Reducing peak daemon RSS](0040-peak-memory.md)
- [0041: Detect loss of Linux transparent capture](0041-linux-capture-health.md)
- [0044: Detect loss of Linux capture policy routing](0044-linux-capture-policy-routing.md)
- [0050: Inspect Linux capture with `xudao status`](0050-linux-capture-status.md)
- [0051: Bound Linux daemon admission under load](0051-linux-admission.md)
- [0052: Preserve fake-IP assignments across Linux configuration reloads](0052-fake-ip-reload.md)
- [0053: Honor explicit Linux outbound interface pins independently of TUN detection](0053-linux-interface-pin.md)
- [0054: Bound queued memory for Linux transparent UDP](0054-linux-udp-memory.md)
- [0058: TCP connection diagnostics](0058-tcp-diagnostics.md)

## Android

- [0011: Unrooted Android VpnService vertical slice](0011-android-vpnservice.md)
- [0067: Native Compose Android client](0067-android-client.md)
- [0068: Offline Clash profile import on Android](0068-android-profile-import.md)
- [0077: Android 14 minimum](0077-android-14-minimum.md)

## Template

```markdown
# NNNN: Title

- Status: proposed
- Date: YYYY-MM-DD
- Deciders: ...

## Context

What problem are we solving? What constraints and prior art matter?

## Decision

What will we do?

## Consequences

What becomes easier, what becomes harder, and what must be migrated?

## Alternatives

What else was considered and why was it rejected?
```
