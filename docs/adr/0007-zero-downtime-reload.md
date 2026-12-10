# 0007: Zero-downtime in-process configuration reload

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0006](0006-scheduled-provider-refresh.md),
  [0009](0009-scheduled-rule-provider-refresh.md),
  [0010](0010-ebpf-fast-path.md)

## Context

The daemon validated a new configuration on SIGHUP and on a changed provider
refresh, then re-executed its own binary. Re-exec is easy to reason about
because every socket, route, and task is recreated from scratch, but it drops
every established TCP connection and every UDP flow. It also briefly removes
the proxy from the network, so clients can fail or fall back to a direct
connection. Scheduled proxy-provider refresh makes this worse: subscription
rotation is routine, and every rotation interrupted user traffic.

The engine is already built around one immutable routing snapshot: rules,
outbounds, groups, resolver, sniffer, and dialer are assembled once and never
mutated afterwards. Only connection tracking, health history, the domain map,
and user-selected group members are runtime state. That shape allows a reload
that builds a second snapshot and publishes it atomically instead of rebuilding
kernel state.

## Decision

`Engine` becomes a stable, cloneable handle:

```text
Engine { state: ArcSwap<EngineState>, shared: Arc<SharedState> }
```

`EngineState` is the old `Engine` value renamed: the immutable routing
snapshot. `SharedState` holds the connection `Tracker`, `HealthState`, the
global health-probe semaphore, the `DomainMap`, selector choices, and
load-balance counters.

`ArcSwap` is used because it gives lock-free reads on the per-connection path
and a single atomic pointer swap for publication; a `RwLock<Arc<_>>` would
serialize every read or require an allocation and a lock upgrade.

The `TrafficHandler` implementation for `Engine` loads the current
`Arc<EngineState>` once when a TCP connection or UDP flow reaches the handler
and keeps that `Arc` for the flow's lifetime. Routing, sniffing, fake-IP
mapping, DNS upstream selection, and outbound dialing for that flow therefore
keep using the snapshot they started with. New flows load the newly published
snapshot. The datapath servers and non-transparent listeners hold `Arc<Engine>`
and are not rebuilt, so they automatically route new flows through the current
snapshot.

`RunningServer::reload` takes an already validated `Config`, compares the
listener and datapath topology with the running configuration, builds and
fully validates the new `EngineState`, and only then publishes it. If any step
fails, the old snapshot stays live. DNS nameserver/policy changes replace the
resolver held by a live `DnsService`; the UDP and TCP sockets stay bound. The
provider-refresh task is replaced with specs derived from the new config,
health loops are restarted for the new group set, and old task handles are
aborted.

### Topology restrictions

The following changes cannot be applied without binding or removing kernel
state and are rejected with `CoreError::RestartRequired`, keeping the old
configuration:

- the set, names, listen addresses, or protocols of non-transparent inbounds;
- transparent inbound set, names, listen addresses, or `block_quic`;
- enabling, disabling, or any setting of `tun` (device, MTU, stack, route
  exclusions, DNS hijack, and the ignored mihomo routing knobs);
- the `[ebpf]` topology (`enable`, `interfaces`, `require`, `max_rules`), per
  [ADR 0010](0010-ebpf-fast-path.md); the compiled rule maps still reload in
  process;
- enabling/disabling the DNS listener or changing its listen address;
- changes that would change the derived outbound socket mark.

Rules, outbounds, proxy groups, DNS nameservers and policies on the same
listen address, sniffer settings, mode, geo data, provider definitions, and
API-readable configuration metadata apply in process.

### Shared state and lifecycle

`Tracker` and `HealthState` live in the wrapper, so the control API and new
snapshots continue to see existing connections, byte counters, and health
history across reload. The `DomainMap` is shared so real-IP-to-domain
associations and DNS learning survive. Selector choices are seeded for new
select groups, preserved for surviving groups, and pruned when a group or its
selected member disappears. Health entries for removed outbounds and selected
url-test members are pruned against the new outbound/group sets.

Each snapshot owns its resolver and DNS dialer. The dialer holds a weak
reference back to its own `EngineState`, so DNS upstream traffic configured
through a proxy keeps the routes belonging to that resolver. The DNS service
loads the current resolver once per request; requests already in flight finish
with the previous resolver. Full configuration reload rebuilds the fake-IP
allocator, so a client with a cached fake IP may need to resolve its name
again. The Linux CLI transfers eligible mappings and reservations when either generation enables fake-IP persistence. Established connections keep their mapped destinations. [CLI profile persistence](0034-cli-profile-persistence.md)

Named provider updates share the generation lock with full reload. They
rebuild the resolver with a dialer for the new routes and retain the active
fake-IP allocator, including reservations from a flush. Peer providers keep
their polling deadlines. [Live provider updates](0025-provider-live-updates.md)

### API and logging constraints

The control API is bound by `ApiConfig`. Changing its listen address or secret
would require binding a new socket and restarting the HTTP server, so the
daemon rejects an API change with a clear "API changes require a process
restart" error and keeps the old configuration; silently keeping a mismatched
API config would make the running control plane lie about the file.

`log_level` is installed once in the tracing subscriber. The daemon logs that
log-level changes require a process restart and leaves the current filter in
place. The reloaded configuration still reports its configured `log_level`
through the API, matching how the file would be read after a restart.

## Alternatives

- **Re-exec (previous behavior).** Simple and always consistent, but drops all
  connections, briefly loses datapath readiness, and makes subscription refresh
  disruptive.
- **SO_REUSEPORT listener restart.** Could hand new connections to a fresh
  process or listener generation while old connections drain, but it still
  needs a second set of kernel datapath state (nftables tables, TUN device,
  policy routing, marks) unless only userspace listeners change; coordinating
  ownership and cleanup is more complex than swapping an in-process snapshot.
- **Per-field locks.** Mutating rules, outbounds, and groups behind independent
  locks would allow partial configurations to be observed and would put
  contention on every packet or connection. Snapshot swaps keep reads
  lock-free and always publish a consistent rule/outbound/group set.
- **Keeping old connections in a table of snapshots.** The per-flow `Arc` keeps
  the old snapshot alive only as long as a connection needs it, with no global
  registry or reaper.

## Consequences

- New flows are routed by the new snapshot immediately after the atomic store;
  old flows finish on the snapshot they started with.
- The engine hot path is an `ArcSwap` load per connection or UDP flow, not per
  packet or byte.
- Topology changes remain restart-only and must be documented for operators.
- Reload validation covers the resolver, provider-derived outbounds, groups,
  geo expansion, sniffer, and rule targets before publication.
- Fake-IP mappings may be reallocated after a DNS-affecting reload; the shared
  domain map still covers learned real-IP mappings.
- Provider refresh, health loops, and DNS requests keep running across reload
  without leaked tasks or rebinding listening sockets.
