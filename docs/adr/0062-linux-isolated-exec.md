# 0062: Isolated application networking with `xudao exec` on Linux

- Status: accepted
- Date: 2026-12-15
- Related: [0002](0002-hybrid-linux-datapath.md), [0008](0008-process-metadata.md),
  [0010](0010-ebpf-fast-path.md), [0034](0034-cli-profile-persistence.md),
  [0043](0043-offline-config-check.md), [0054](0054-linux-udp-memory.md),
  [0055](0055-udp-group-routing.md), [0059](0059-dns-leak-protection.md)

## Context

Linux desktop users need to pin one command to a proxy without changing other
applications' routes. Process attribution can miss flows, and host eBPF capture
requires privileges. Prioritize per-command isolation over wider eBPF rules.

## Decision

The [Linux CLI](../../crates/xudao/src/main.rs) runs one foreground command
in ephemeral namespaces. It requires an unprivileged login user.

```text
xudao exec -f profile.yaml [-d data] --proxy Japan [--dns IP] -- command args...
```

### Pin one proxy before launch

The [offline loader](../../crates/xudao-core/src/lib.rs) reads local files,
caches and saved selections without downloads or writes. `--proxy` names a
proxy or a chain of up to 16 explicit `select` groups. Each uses its saved
choice when enabled and available, then its default or first member if unset.
Automatic groups, implicit `GLOBAL` and missing, stale, cyclic or unreadable
selections on that path abort launch.

The [isolated engine](../../crates/xudao-core/src/engine/profile/isolated.rs)
pins one UDP-capable proxy with a dialable literal IP and nonzero port. It
rejects `DIRECT` (including aliases) and `REJECT` and ignores profile mode
and rules. `exec` binds no listeners and starts no controller, health checks,
refreshes or bootstrap lookups. The [SOCKS5 UDP relay](../../crates/xudao-proxy/src/outbound.rs)
accepts only the TCP control peer's IP or an unspecified address mapped to
that IP. Loss of the control connection closes the association.

### Isolate the child

The [helper](../../crates/xudao-datapath/src/isolation.rs) creates private
user, mount and network namespaces. Only `lo` and a nonpersistent TUN come
up. The TUN carries both IPv4 and IPv6 default routes. Setup leaves host
routes, firewall rules and resolver settings unchanged.

Without `--dns IP`, use the first usable plain nameserver IP on port 53 in
the profile or require `--dns`. The helper builds a private read-only
[`/etc`](../../crates/xudao-datapath/src/isolation/resolver.rs) using OverlayFS
or bind mounts for inherited submounts. The single server in `resolv.conf`
and `hosts: files dns` in `nsswitch.conf` survive atomic host replacements.
Private `/run` preserves `/run/user` but hides other services, including
systemd-resolved and nscd, even if they start later.

The helper sends the TUN descriptor to the host supervisor over a private
Unix socket using `SCM_RIGHTS`, closes its copy and waits for readiness.
The [packet pump](../../crates/xudao-datapath/src/tun/isolated.rs) uses
smoltcp for TCP and the queued Linux UDP relay. Both carry DNS and other
external traffic through the pinned proxy with the original IP and port.
Reject socket-backed stdio and abort on any setup error. The command inherits
no extra descriptors or capabilities and runs with `no_new_privs`.

## Consequences

The supervisor forwards `SIGINT`, `SIGTERM` and `SIGHUP`, reaps the foreground
command and returns its exit code or `128 + signal`. Command exit or supervisor
loss removes the TUN even for detached descendants. Proxy loss stops affected
flows. Neither failure allows direct traffic or DNS fallback.

This provides no sandbox for malicious programs. Shared filesystem IPC allows
handoff to an existing browser. Host capture can intercept supervisor traffic,
and an untrusted proxy can observe or alter traffic. Named or persistent
namespaces and desktop integration remain out of scope.

## Acceptance

The [rootless test](../../tests/netns/isolated_exec.py) passed with loopback-only
mocks for IPv4 and IPv6 TCP and UDP, including DNS over both transports. It
checks launch rejection, exit status, cleanup and unchanged host routes.
Revision `cba0dae` also checks inherited sockets, atomic resolver replacement
and late creation of `/run/nscd`. Neither proxy nor supervisor loss produced
any direct connection or DNS fallback.
