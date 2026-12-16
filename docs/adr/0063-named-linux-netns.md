# 0063: Named rootless network namespaces on Linux

- Status: accepted
- Date: 2026-12-16
- Related: [0062](0062-linux-isolated-exec.md), [0064](0064-isolated-policy.md)

## Context

In v0.1.6, isolated `xudao exec` tears down networking when its foreground
command exits. The next Linux priority (P1) is to let users start commands
independently and share a private network, DNS settings and egress across
invocations.

## Decision

```text
xudao netns create NAME -f profile [-d DATA] (--proxy NAME | --policy NAME) [--dns IP]
xudao netns list
xudao netns delete NAME
xudao exec --netns NAME -- PROGRAM ARGS...
```

Choose egress once at creation. `--proxy` keeps the offline validation and
single pinned proxy of [ADR 0062](0062-linux-isolated-exec.md). Only `--policy`
opts into [constrained egress selection](0064-isolated-policy.md). Joining
uses the existing selection and private DNS without reloading the profile.

### Create and discover

One unprivileged supervisor per name stays on the host and runs the private
[TUN pump](../../crates/xudao-datapath/src/tun/isolated.rs) between commands.
The [helper](../../crates/xudao-datapath/src/isolation.rs) repeats ephemeral
setup, mapping the caller's UID and GID in a new user namespace that owns
both the mount and network namespaces. It installs private resolver mounts,
loopback and a nonpersistent TUN with the only IPv4 and IPv6 default routes.
It sends exactly four descriptors via `SCM_RIGHTS` over a private socket
pair (TUN, user, mount, network), closes its copies and exits. Only the
supervisor retains the TUN. This requires no root, host `ip netns` entry,
host route changes or nftables rules. Never write credentials to state files.

Use a filesystem Unix control socket per name under a verified, caller-owned
`0700` directory beneath a secure `XDG_RUNTIME_DIR`. Reject unsafe names and
paths. Both peers verify the same UID with `SO_PEERCRED`. The socket accepts
status, join and delete requests only. It never runs commands on the host.

Serialize creation and cleanup per name. Reject duplicates without disturbing
a live supervisor. Publish the name atomically and report success only once
the namespaces, pump and control socket are ready. `list` reports live names.
On failure or deletion, remove only this instance's state. Reclaim stale
sockets under the same lock only after confirming the owner is gone.

### Join and execute

Before starting an async runtime, the single-threaded client synchronously
receives exactly the three namespace descriptors via `SCM_RIGHTS`, never the
TUN. Verify their types and ownership. Use `setns` to enter the user namespace
first, then its mount and network namespaces. Preserve the caller's identity,
working directory and argument vector, and use the environment's private DNS.

Reject socket-backed standard streams. Close all other inherited descriptors
and the control and namespace descriptors. Set `no_new_privs` and drop all
capabilities. Abort on any failure before launch. `exec` replaces the client
with the foreground program, preserving normal signal and exit behavior.

## Consequences

Commands in one environment share loopback and trust other processes of the
same user. This offers no sandbox for hostile code. Exiting a command leaves
the environment available. Deletion or supervisor loss closes the TUN and
disconnects existing processes from external networks without killing them
or falling back to host routes or DNS. Names do not survive reboot.
