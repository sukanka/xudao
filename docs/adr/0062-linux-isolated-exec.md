# 0062: Isolated application networking with `xudao exec` on Linux

- Status: proposed
- Date: 2026-12-15
- Related: [0002](0002-hybrid-linux-datapath.md), [0008](0008-process-metadata.md),
  [0010](0010-ebpf-fast-path.md), [0034](0034-cli-profile-persistence.md),
  [0043](0043-offline-config-check.md), [0054](0054-linux-udp-memory.md),
  [0055](0055-udp-group-routing.md), [0059](0059-dns-leak-protection.md)

## Context

A Linux desktop user may want one application and its children to use a
specific proxy while other applications keep their routes. Process attribution
can miss a flow, and extending host eBPF capture still requires privileges.
Evaluate a separate network environment per launch before extending eBPF.

## Decision

Limit the first [CLI](../../crates/xudao/src/main.rs) milestone to a rootless,
ephemeral Linux invocation.

```text
xudao exec -f profile.yaml [-d data] --proxy Japan [--dns IP] -- command args...
```

### Pin one proxy before launch

Reuse the [offline loader](../../crates/xudao-core/src/lib.rs) and
[saved selections](../../crates/xudao-core/src/engine/profile.rs) read-only.
Resolve `--proxy` once, following explicit choices through nested `select`
groups. Require a named proxy with a literal server IP and
[UDP support](../../crates/xudao-proxy/src/outbound.rs). Reject `DIRECT`
(including aliases), `REJECT`, automatic groups, missing or cyclic selections,
hostname endpoints and unsupported transports.

Pin that leaf in a private [engine](../../crates/xudao-core/src/engine.rs).
No daemon control, health probes, refreshes, routing overrides, bootstrap
lookups or DNS fallback are available. Preserve each original IP and port.

### Isolate the child

Create private user, mount and network namespaces. Bring up only `lo` and a
nonpersistent TUN carrying the only external IPv4 and IPv6 routes. This needs
no host network privileges and changes no host routes or firewall rules.

Use `--dns IP` or the first usable plain IP literal in the configured
nameserver list. Require `--dns` if none qualifies. Mount private
`/etc/resolv.conf` with that one server and `/etc/nsswitch.conf` with
`hosts: files dns`. Mask known host resolver IPC sockets, including those of
systemd-resolved and nscd. Carry ordinary TCP and UDP DNS through the pinned
proxy just like every other external IP destination.

Pass the TUN descriptor to the host supervisor over a private Unix socket
with `SCM_RIGHTS`. The supervisor runs the existing [smoltcp TCP stack](../../crates/xudao-netstack/src/lib.rs)
and [queued Linux UDP relay](../../crates/xudao-datapath/src/tun.rs). Wait for
readiness before launch. Reject socket-backed stdio, close the child's TUN copy
and all other unneeded descriptors, set `no_new_privs` and drop all capabilities
before executing the command. Any setup failure aborts launch.

## Consequences

Proxy failure stops affected flows. Supervisor loss closes the last TUN
descriptor and removes the device. Neither leaves an alternate path. Forward
signals, reap the child, propagate its exit status and release resources on
all exits. Defer named or persistent namespaces and desktop integration.

This isolates network routes only. Arbitrary programs can use host filesystem
IPC, including handing a URL to an existing browser. Host capture can still
intercept supervisor traffic, and an untrusted proxy can observe or alter it.

## Acceptance

Require an isolated Linux namespace test with loopback-only proxy, DNS and
target mocks. Verify IPv4 and IPv6 TCP, UDP and DNS over both transports reach
only the pinned proxy, with original destinations intact. Prove setup errors
prevent launch and proxy or supervisor loss permits no direct traffic or DNS
fallback. Check exit status, cleanup and unchanged host routes.
