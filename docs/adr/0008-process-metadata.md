# 0008: Process and UID metadata sources

> [ADR 0077](0077-android-14-minimum.md) supersedes the earlier Android
> minimum and pre-API 29 compatibility requirements. Android 14 (API 34) is
> the minimum. UID lookup can still fail on supported devices.

- Status: accepted
- Date: 2026-12-08
- Deciders: xudao maintainers
- Related: [0002](0002-hybrid-linux-datapath.md),
  [0005](0005-ipv6-tcp-transparent.md),
  [0010](0010-ebpf-fast-path.md)
- Implementation: Linux attribution and Android UID lookup are implemented.
  Linux netns IPv4/IPv6 attribution coverage, including the
  IPv6 e2e fixture, has passed. Android device qualification, eBPF metadata,
  runtime warnings/metrics, and benchmarks remain pending. See the checklist
  below.

## Linux service amendment, 2026-12-11

A packaged proxy runs as a dedicated service UID. Exact socket diagnostics can
identify a desktop user's socket, but procfs denies the proxy access to that
user's descriptor links and executable. For login users, the system manager
creates a local socket node owned by the proxy service UID with mode `0600` and
starts an observer as the login user's **ordinary UID with an empty capability
set**. The observer verifies the service UID on each accepted connection. Both
sides check the client tuple in their own namespace and compare the kernel socket
identity. The observer looks only for its own UID's descriptor and rechecks the
tuple, UID, inode and cookie immediately before disclosing an executable. The
proxy independently rechecks before using the reply. Socket verification and
executable lookup run in independently bounded worker pools and share one
250 ms setup deadline per flow. Unavailable, timed-out or unsuccessful socket
verification leaves all process metadata empty. A busy or timed-out executable
lookup preserves the UID verified at flow setup. Attribution failure itself
never aborts a flow. Routing evaluates the available metadata with ordinary
rule semantics, and a matching rule can still select `REJECT`.

For Linux, this amends the proposed cache, `comm` and rule-trigger details
below. A new flow performs a fresh tuple lookup and checks for a single
visible descriptor holder within the scan budget. The executable target
and its basename supply the same process fields that mihomo exposes. Strict
lookup follows rule evaluation order. Always requests identity for dashboard
records regardless of rules. [Linux process attribution](../linux-process.md)

## Context

`xudao-rules` parses and matches `PROCESS-NAME`, `PROCESS-PATH`, and `UID`, and
`Flow` already carries `process_name`, `process_path`, and `uid`
([rule.rs](../../crates/xudao-rules/src/rule.rs)). At the time of this decision,
the datapath did not supply them: `Engine::select` constructed `Flow` with
`None` for all three ([engine.rs](../../crates/xudao-core/src/engine.rs)), and
`ConnectionMeta` only contained the inbound name/port and client address
([inbound.rs](../../crates/xudao-proxy/src/inbound.rs)). `docs/config.md`
therefore documented that these rules never match and warned at load time; this
ADR replaced that limitation.

The metadata must be supplied without violating the project constraints:

- **Hot path:** no allocation, contended locks, blocking I/O, `/proc` scans, or
  formatted logging per packet or byte (`AGENTS.md` rule 5). Attribution is
  per connection/flow, never per packet.
- **Boundaries:** `xudao-proxy` must not depend on `xudao-datapath`; the
  datapath must not depend on protocol implementations. The proxy engine must
  not know which backend delivered the traffic.
- **Unsafe:** `#![forbid(unsafe_code)]` outside `xudao-ebpf`,
  `xudao-datapath`, `xudao-netstack`, and `xudao-android`.
- **Correctness:** attribution failure must never fail the connection, and a
  guessed identity must never be presented as fact.
- **Platforms:** Linux 6.18+; Android unrooted through `VpnService`; rooted
  Android through eBPF later. The first eBPF DIRECT slice exists
  ([ADR 0010](0010-ebpf-fast-path.md)), but eBPF process metadata is not
  implemented and must not be a prerequisite.

### Test environment

The findings below were measured on:

- Linux 7.3.7-zen x86_64.
- Test process with uid 1000 and no effective capabilities. Passwordless sudo
  was used only to create isolated network namespaces and nftables rules.
- Throwaway C programs under `/tmp/xudao-pm-exp`; none are part of the
  repository.
- Test addresses are loopback, `10.200.0.0/24`, and TEST-NET-2
  `198.51.100.10`. Unrelated processes and sockets are omitted.

### SO_PEERCRED is empty for TCP

A loopback TCP pair was created by a parent and a child process. Both ends
reported:

```text
accepted TCP socket: SO_PEERCRED pid=0 uid=4294967295 gid=4294967295 len=12
listener socket:     SO_PEERCRED pid=0 uid=4294967295 gid=4294967295 len=12
client socket:       SO_PEERCRED pid=0 uid=4294967295 gid=4294967295 len=12
```

`uid=4294967295` is `(uid_t)-1`. The same program over `AF_UNIX` returned the
real peer process:

```text
accepted UNIX socket: SO_PEERCRED pid=<child-pid> uid=1000 gid=1000 len=12
```

TCP sockets do not carry a peer process identity; the kernel only
populates `sk_peer_cred` for sockets that have a process peer (notably
`AF_UNIX`). Even the local client socket returns `pid=0, uid=-1`, so the option
cannot be used on either side of a TCP connection.

Transparent acceptance does not change this. In the TPROXY test the accepted
socket was `local=198.51.100.10:80 peer=10.200.0.2:40000` and returned the same
zero/`-1` credentials. `SO_ORIGINAL_DST` failed on that socket, as expected:
TPROXY keeps the original destination in the local address. In the locally
redirected test the accepted socket was `local=127.0.0.1:19090
peer=127.0.0.1:40001`, returned the same zero/`-1` credentials, and
`SO_ORIGINAL_DST` returned `198.51.100.10:80`.

**Conclusion:** `SO_PEERCRED` is rejected for TCP attribution. Keep it only for
`AF_UNIX` control/API sockets where it is useful.

### SOCK_DIAG maps a client tuple to an inode and UID

`NETLINK_SOCK_DIAG` with `SOCK_DIAG_BY_FAMILY` and `inet_diag_req_v2` was used
to query exact tuples. The reply `inet_diag_msg` contains `idiag_uid`,
`idiag_inode`, the state, and the local/remote tuple. `tcp_diag`, `udp_diag`,
and `inet_diag` modules were loaded; no new kernel feature beyond 6.18 is
needed.

#### TCP, IPv4 and IPv6

For a loopback TCP pair, the client tuple
`(src=127.0.0.1:<client>, dst=127.0.0.1:<proxy>)` returned the client socket:

```text
query client tuple (client -> proxy):
  match: state=1 local=127.0.0.1:<client> remote=127.0.0.1:<proxy>
         uid=1000 inode=8144504
```

The reverse tuple returned the accepted socket (`inode=8130966`, uid 1000).
IPv6 behaved identically (`state=1`, client inode 8135815, accepted inode
8139893).

`idiag_states` matters for exact lookups. With all states enabled, a tuple whose
local address/port matched a wildcard listener returned the listener (`state=10`
`TCP_LISTEN`) instead of an established socket. Restricting the query to
established/closing states (and rejecting `idiag_inode == 0`) avoids that.
`TIME_WAIT` entries have `inode=0` and cannot identify a process.

#### UDP, IPv4 and IPv6, connected and unconnected

TCP and UDP exact handlers do **not** use the same request orientation on this
kernel. For a UDP client with local port 37525 and server port 33848:

```text
query with sport=37525 dport=33848 (TCP-like orientation):
  match: state=7 local=127.0.0.1:33848 remote=0.0.0.0:0
         uid=1000 inode=8150718        # the server socket
query with sport=33848 dport=37525 (reversed orientation):
  match: state=1 local=127.0.0.1:37525 remote=127.0.0.1:33848
         uid=1000 inode=8152262        # the client socket
```

The UDP request must therefore put the **remote** peer in
`idiag_src`/`idiag_sport` and the **local** socket in `idiag_dst`/`idiag_dport`.
Both connected and unconnected sockets were verified on IPv4 and IPv6:

- Connected UDP v4: client inode 8152262, uid 1000.
- Unconnected UDP v4 bound to `0.0.0.0`: diag reported
  `local=0.0.0.0:38586 remote=0.0.0.0:0`; the query using the concrete packet
  source still matched with the reversed orientation (inode 8221278, uid 1000).
- Connected UDP v6: client inode 8151156, uid 1000.
- Unconnected UDP v6: client inode 8220301, uid 1000.

Partial UDP exact queries (wildcard address/port, or only one port) failed with
`ENOENT` (`No such file or directory`). A full `NLM_F_DUMP` works as a fallback,
but the datapath knows both endpoints for a captured connection/flow, so exact
queries are sufficient for the normal path.

#### Network namespaces and capabilities

A two-namespace TPROXY test was used: a client in one netns connected to
`198.51.100.10:80` through a proxy netns. The accepted socket in the proxy netns
was `local=198.51.100.10:80 peer=10.200.0.2:40000`. A SOCK_DIAG query for the
client tuple from the proxy netns returned `ENOENT`. The same query from the
client netns matched:

```text
match: state=1 local=10.200.0.2:40000 remote=198.51.100.10:80
       uid=1000 inode=8160077
```

`ss` showed the accepted socket only in the proxy netns and the client socket
only in the client netns. SOCK_DIAG is per network namespace: forwarded clients
and clients in another container netns cannot be attributed by a proxy in its
own netns.

As uid 1000, exact queries of the test sockets and a full dump needed no
capability; the dump even returned `idiag_uid` for sockets owned by other UIDs.
A separate test connected from a uid-0 client to a uid-1000 listener: the
uid-1000 process's exact query for the root client tuple returned
`uid=0 inode=8261852`. UID lookup therefore works across UIDs for local TCP
(UDP uses the same netlink path). Process name/path still require `/proc`
access, which unprivileged cross-UID callers do not have. `SOCK_DESTROY` is the
privileged operation and is not used. The TPROXY datapath already holds `CAP_NET_ADMIN`;
the resolver itself requires no additional capability for the UID lookup on
this kernel. If a kernel, seccomp policy, or LSM denies a lookup, the resolver
treats the metadata as unavailable.

#### Cost

5000 exact TCP queries against a live loopback socket:

```text
min=2.3us median=3.4us mean=3.5us p95=3.8us max=41.9us
```

The exact SOCK_DIAG lookup is cheap enough to run once per new TCP connection
and once per new UDP flow.

### /proc maps an inode to a process, with strict limits

Once SOCK_DIAG gives an inode and UID, a `/proc` scan can find the owning PID
and read `/proc/<pid>/comm` and `/proc/<pid>/exe`. The scan opened
`/proc/<pid>/fd`, read each symlink, and compared `socket:[inode]`.

Measurements on the test workstation:

| Measurement                           | Value                                               |
| ------------------------------------- | --------------------------------------------------- |
| Visible numeric `/proc` entries       | 409                                                 |
| Readable `fd` directories             | 56                                                  |
| Permission-denied `fd` directories    | 352                                                 |
| `fd` entries visited                  | 1,560                                               |
| Socket symlinks seen                  | 371                                                 |
| Full scan, 100 runs                   | median 8.6 ms, min 7.9 ms, p95 11.4 ms, max 12.8 ms |
| Early-exit scan (target was last PID) | median 8.2 ms                                       |
| Same-UID-filtered early-exit scan     | median 7.5 ms                                       |
| Earlier 100-run pass with 392 PIDs    | median 5.7 ms                                       |
| `comm` + `exe` after PID is known     | 36-97 us                                            |
| `hidepid=2` proc mount                | 45 visible PIDs, median 5.0 ms                      |

The workstation was busy, so the numbers vary by roughly a factor of two; plan
for **5-13 ms per uncached scan** on a desktop with hundreds of processes and
1-2 thousand open FDs, growing with PID and FD count. This cost is acceptable
only when process metadata is actually required and the result is cached.

Permissions and races matter:

- `/proc/1/fd` was denied to uid 1000, and root PID 1's `exe` symlink was denied;
  its `comm` was readable. A non-root daemon can attribute its own UID but not
  other users' processes. UID itself is still available through SOCK_DIAG for
  other users' sockets; only the process identity needs `/proc` access.
- Same-UID access worked despite `kernel.yama.ptrace_scope=1`: 46 of 47
  same-UID `fd` directories and 45 of 47 `exe` symlinks were readable. One
  process may still be non-dumpable or exit during the scan; handle every
  permission error as "no metadata".
- `hidepid=2` hid other UIDs entirely: only 45 own-UID PIDs were visible.
  Root/CAP_SYS_PTRACE may see more, depending on mount options and LSM policy.
- A socket can close or its inode can be reused between SOCK_DIAG and the
  `/proc` scan. A PID can also exit or be reused between the scan and reading
  `comm`/`exe`. Keep cache TTLs short and treat a failed read as no metadata.
- A process in another PID or network namespace may be invisible or have no
  matching socket in the proxy's namespace. The two-netns experiment showed
  the socket lookup failing; container attribution needs the proxy to run in
  the container's namespace or a host-side eBPF/cgroup mechanism, out of scope
  here.

Process identity is advisory, not a security boundary:

- `/proc/<pid>/comm` is truncated to 15 characters. Calling
  `prctl(PR_SET_NAME, "spoofed-process-name-1234567890")` made both `comm` and
  a copied binary report `spoofed-process`; a process can choose this name.
- `/proc/<pid>/exe` is a symlink. For a deleted binary the kernel reports the
  path with a ` (deleted)` suffix. Scripts point at their interpreter, not the
  script. The symlink may be unreadable even when `comm` is readable.
- UID from SOCK_DIAG is the socket's inode UID (the creator's UID at socket
  creation), which is the useful value for `UID` rules. It is not necessarily
  the process's current UID after a setuid transition.

### eBPF is the scalable future path, not a prerequisite

The first eBPF DIRECT slice is implemented ([ADR 0010](0010-ebpf-fast-path.md)),
but eBPF process metadata is not. The following are relevant for the later
stage, but none is assumed by this decision:

- `bpf_get_current_pid_tgid()` and `bpf_get_current_uid_gid()` return the
  current task's IDs. They are only meaningful in process context. At TC egress
  for locally generated traffic the current task is usually the sender; at TC
  ingress, forwarded traffic, or deferred transmit, it can be an unrelated
  kernel thread. cgroup/skb and socket-creation hooks are more reliable for
  local app attribution than TC alone.
- `bpf_get_socket_cookie(skb)` gives a stable 64-bit cookie for the skb's
  socket. A bounded map filled at socket creation/connect can map a cookie or a
  4-tuple to uid/pid/comm and be read later. For REDIRECT/TPROXY, the client's
  socket cookie is not the accepted socket's cookie, so correlation is needed.
- `bpf_sk_lookup_tcp()`/`bpf_sk_lookup_udp()` can find a socket by tuple in the
  current netns; CO-RE can read socket UID fields, but not a process path.
- `bpf_get_current_comm()` gives the 16-byte task comm, not an executable path.
- Forwarded traffic has no local process. eBPF at the proxy cannot invent one;
  only eBPF/cgroup instrumentation on the source host could, and container PID
  mapping adds another layer.
- BTF was present at `/sys/kernel/btf/vmlinux` on the test kernel, but this ADR
  does not make BTF or elevated BPF privileges a requirement for correct
  process/UID rules.

eBPF is the right long-term mechanism for high-rate local attribution and for
rooted Android. It must not replace the SOCK_DIAG `/proc` fallback until process
attribution is implemented, validated, and has a no-BTF/no-privilege fallback.

### Android: per-connection UID without /proc

`VpnService` does not provide a UID per packet. It gives Kotlin the TUN file
descriptor and controls which apps are routed into the tunnel; per-app routing
(`addAllowedApplication`) is not attribution.

On Android 10 (API 29) and later, `ConnectivityManager.getConnectionOwnerUid(
protocol, local, remote)` returns the UID of a TCP or UDP connection when the
connection is found and the caller may observe it (for example, the active
`VpnService` for its own tunnel), or `Process.INVALID_UID` when it is not. It
throws `IllegalArgumentException` for unsupported protocols and
`SecurityException` when the caller is not the active `VpnService` for the
current user. This is the unrooted Android UID path and does not use `/proc`.

The original 5-tuple seen on the TUN packet is the key: `local` is the app's
source address/port and `remote` is the original destination. The call is a
Binder call, so it belongs off the packet path: resolve once per TCP connection
or UDP flow, cache the result, handle exceptions and `INVALID_UID` as
unavailable, and never fail the connection.

On Android versions before API 29, there is no equivalent unprivileged API.
Since `minSdk` is low (24 provisional), the implementation must guard with
`Build.VERSION.SDK_INT` and degrade to no UID/process metadata. Modern Android
also restricts `/proc` through SELinux and hidepid, so `/proc` process scanning
is not a portable unrooted fallback.

UID to package/application name can be done with `PackageManager` (for example,
`getPackagesForUid`) without `/proc`. PROCESS-NAME and PROCESS-PATH remain
unavailable for unrooted Android in this design; matching them as false is
explicit. Rooted Android uses the eBPF datapath and can use current-UID/PID
helpers for local app traffic; it still cannot attribute forwarded hotspot
clients to a process.

### Availability by path

| Path                                | Client socket in proxy netns                            | UID                     | PROCESS-NAME/PATH                 |
| ----------------------------------- | ------------------------------------------------------- | ----------------------- | --------------------------------- |
| Local TCP, output NAT REDIRECT      | Yes, query the client tuple from `SO_ORIGINAL_DST`      | SOCK_DIAG               | Bounded `/proc`, same UID or root |
| Forwarded TCP, TPROXY               | No; accepted socket belongs to the proxy                | No                      | No                                |
| Local TCP, SOCKS/HTTP mixed inbound | Yes, query the client's reverse tuple                   | SOCK_DIAG               | Bounded `/proc`                   |
| Local UDP, TUN                      | Yes, query the reversed UDP tuple on the first datagram | SOCK_DIAG               | Bounded `/proc`                   |
| Forwarded UDP, TUN                  | No                                                      | No                      | No                                |
| Container with a separate netns     | No, unless xudao runs in that netns                     | No                      | No                                |
| Android `VpnService`, API 29+       | Yes, app socket in the same kernel                      | `getConnectionOwnerUid` | No                                |
| Android `VpnService`, API < 29      | Yes                                                     | No                      | No                                |
| Rooted Android eBPF, local app      | Yes, via eBPF                                           | Current UID helpers     | comm/pid via eBPF, future         |

## Decision

### Data model

Add optional process metadata to `ConnectionMeta` and use it in `Flow`:

```rust
pub struct ProcessMetadata {
    pub uid: Option<u32>,
    pub pid: Option<u32>,
    pub name: Option<Arc<str>>,
    pub path: Option<Arc<str>>,
}

pub struct ConnectionMeta {
    pub inbound: Arc<str>,
    pub inbound_port: u16,
    pub source: SocketAddr,
    /// Remote endpoint of the client's socket, used only for attribution.
    pub client_remote: Option<SocketAddr>,
    pub process: Option<Arc<ProcessMetadata>>,
}
```

- `source` remains the client address used by source rules and tracking.
- `client_remote` is not the proxy's dial target; it is the remote endpoint the
  client socket was connected to (or sent the first UDP datagram to).
- `process` is `None` when attribution was not attempted or unavailable. A
  present value may contain only `uid`.
- `Engine::select` maps the fields into the existing `Flow` fields:

```rust
let process = meta.process.as_deref();
Flow {
    // ...
    process_name: process.and_then(|p| p.name.as_deref()),
    process_path: process.and_then(|p| p.path.as_deref()),
    uid: process.and_then(|p| p.uid),
}
```

- Update every `ConnectionMeta` constructor: the TPROXY accept path, the TUN UDP
  flow path, the mixed inbound, and tests. Set `client_remote: None` and
  `process: None` where no real metadata is available; behavior is unchanged
  until a resolver is wired.

### Resolver placement and API

- `ProcessMetadata` lives in `xudao-proxy` next to `ConnectionMeta`. It is plain
  data with no I/O.
- The `ProcessResolver` trait and its Linux implementation live in
  `xudao-datapath`, which is allowed to use unsafe and SOCK_DIAG and already
  depends on `xudao-proxy`. `xudao-proxy` does not depend on `xudao-datapath`.
- `xudao-core` owns one resolver and injects it into `Engine` (constructor or
  builder). Tests and non-Linux platforms can use `None`.
- `xudao-android` may implement the same trait through JNI for the
  `VpnService` UID lookup; it already depends on the datapath for the TUN path.

Proposed trait shape:

```rust
pub trait ProcessResolver: Send + Sync {
    fn resolve(&self, query: ProcessQuery) -> Option<ProcessMetadata>;
}

pub struct ProcessQuery {
    pub protocol: ProcessProtocol, // Tcp or Udp
    pub client_local: SocketAddr,
    pub client_remote: SocketAddr,
}

pub enum ProcessProtocol {
    Tcp,
    Udp,
}
```

The trait is blocking and bounded. `xudao-core` calls it through
`spawn_blocking` or a dedicated resolver thread with a timeout, before
`Engine::select`. It must never perform `/proc` or netlink I/O on the runtime
thread, and must never hold a lock across `.await`.

### Resolution procedure

1. If the compiled rule set needs neither UID nor process metadata and
   `find-process-mode` is not `always`, return `None` without any syscall. Add
   `Engine::metadata_requirements()` to `xudao-rules` so this is a precomputed
   flag, including inside logical `AND`/`OR`/`NOT` rules.
2. Issue an exact SOCK_DIAG query for the client tuple:
   - TCP: request `idiag_src`/`idiag_sport` = `client_local`, and
     `idiag_dst`/`idiag_dport` = `client_remote`; exclude listening and
     half-open states; accept only a non-zero inode and an established/closing
     state.
   - UDP: request `idiag_src`/`idiag_sport` = `client_remote`, and
     `idiag_dst`/`idiag_dport` = `client_local`; include connected and
     unconnected states.
   - IPv4 and IPv6 use the same layout with the appropriate address family.
3. If the lookup fails, is denied, or is ambiguous (a listener, a wildcard
   collision, multiple plausible inodes), cache a negative result and return
   `None`. Never query the accepted proxy socket's tuple for UID/process: its
   UID is xudao's UID, not the client's. This was confirmed in the local
   REDIRECT test, where the accepted socket belonged to the root proxy while
   the client socket had uid 1000.
4. `idiag_uid` is the UID result. `idiag_inode` identifies the socket.
5. If only UID rules exist, return `ProcessMetadata { uid, pid: None, name:
None, path: None }` and stop. No `/proc` access is needed.
6. If PROCESS-NAME/PROCESS-PATH rules exist and the inode is not cached, run
   the bounded `/proc` scan in the blocking worker. On a match, read `comm`
   (trim the newline; at most 15 bytes) and the `exe` symlink, and fill
   `pid`/`name`/`path`. If the scan is denied, times out, or exceeds a limit,
   return the UID-only metadata (or `None`) and cache the negative result.
7. Continue rule evaluation with the available metadata when attribution fails.
   A matching rule can still select `REJECT`.

### Cache and limits

- Two cache levels: tuple to `(inode, uid)` with a short TTL (about 5 seconds),
  and inode to `ProcessMetadata` with a longer TTL (about 30 seconds). Positive
  and negative entries are both bounded.
- Suggested bounds: 4096 entries per level, 4096 PIDs and 16,384 fd symlinks
  per scan, one soft deadline of about 10 ms per scan, and at most 2
  concurrent scans. The measured uncached scan is 5-13 ms, so a 10 ms deadline
  will sometimes return UID-only; that is preferable to unbounded setup
  latency. Tune with benchmarks.
- Use sharded mutexes and do not hold a lock while reading `/proc` or waiting
  on netlink. A single-flight entry for an inode is optional; duplicate scans
  for the same inode should be coalesced.
- Inode and PID reuse are real. Keep TTLs short, store the UID and inode
  together, revalidate on a new tuple, and treat any mismatch as unavailable.
  Process metadata is not a security decision.
- `uid` is available without `/proc`, so UID rules keep working when the
  process scan is denied, timed out, or skipped under load.

### Path wiring

- **TPROXY and local REDIRECT:** `tproxy::handle_connection` already computes
  the original destination with `original_dst` (TPROXY local address or
  `SO_ORIGINAL_DST` for REDIRECT). Put that value in
  `ConnectionMeta.client_remote` before calling the handler. For forwarded
  TPROXY the tuple `(peer, original)` has no local socket and the lookup
  misses by design; for local REDIRECT it finds the client socket.
- **Mixed/SOCKS/HTTP inbound:** `inbound::serve` sets `client_remote` to the
  accepted socket's local address, which is the proxy listener address the
  client connected to. The reverse tuple finds the client socket.
- **TUN UDP:** `spawn_flow` sets `client_remote` to `key.target`, the original
  destination from the packet. Resolve once when the flow is created, before
  relaying the first payload; later datagrams use the flow's metadata and do
  no lookup.
- **Future TUN TCP:** use the original destination parsed from the packet.
- **Android VpnService:** the TUN netstack supplies the original 5-tuple; the
  Kotlin UID provider returns the UID for API 29+. Process name/path remain
  `None`.
- **Do not resolve for forwarded/container traffic** when the query has no
  socket in the proxy's netns. The connection proceeds; process/UID conditions
  are false.

### Rule semantics and configuration

- A process or UID condition whose datum is unavailable evaluates to false,
  exactly as the current `Rule::matches` already does for `None`. The resolver
  must never fabricate a name, path, or UID.
- Warn at load time when a rule uses metadata that the selected datapath or
  platform cannot supply (for example, process rules on forwarded-only TPROXY
  or unrooted Android), and expose a rate-limited metric for runtime misses.
  The current unconditional warning in `docs/config.md` should be narrowed when
  this lands.
- Wire the already-parsed mihomo `find-process-mode` setting. Verify mihomo's
  default and exact semantics against the reference before enabling it; this
  ADR does not change the native TOML schema; config docs are a follow-up.
  - `off`: resolver disabled; process/UID rules always false.
  - `strict`: resolve only when `Engine::metadata_requirements()` is non-empty
    (the mihomo-compatible "when needed" behavior).
  - `always`: resolve for every new connection/flow, still subject to the
    budget and caching.
- `PROCESS-NAME` uses `comm` (truncated to 15 characters). `PROCESS-PATH` uses
  the raw `/proc/<pid>/exe` target, including a ` (deleted)` suffix. Scripts
  report the interpreter. Both are advisory and spoofable; UID from the socket
  is the stronger signal.
- A future strict policy may reject or punt connections whose required metadata
  is unavailable. That is deliberately not part of this decision; the default
  remains "condition false, connection continues, warn and count".

### Hot-path constraints

- Resolution happens once per TCP connection or once per UDP flow, on the first
  datagram, never per packet or byte.
- The SOCK_DIAG query is cheap (median about 3.4 us). The `/proc` scan is not
  (5-13 ms uncached), so it runs only when process rules require it, in a
  bounded blocking worker, with a deadline and a negative fallback.
- No `/proc` scan, blocking I/O, netlink call, formatted logging, DNS, or
  rule-provider I/O occurs on the packet path.
- Metadata is allocated once per connection/flow and shared as
  `Arc<ProcessMetadata>`; cloning `ConnectionMeta` does not copy strings.
- No contended lock is held on the packet path; cache shards are accessed only
  at setup. No lock is held across `.await`.
- Every failure returns `None`/UID-only metadata; the connection is never
  failed because attribution failed.
- Resolver code follows the error rules: no `unwrap()`/`expect()` on runtime
  paths, no panic on malformed kernel/netlink/proc data, and contextual errors;
  every unsafe block carries a `// SAFETY:` comment (netlink buffers and
  `sockaddr` parsing).

## Consequences

- UID rules become usable for local-origin TCP and UDP on Linux without
  `/proc`, including sockets owned by other UIDs (verified with a root-owned
  client socket).
- PROCESS-NAME and PROCESS-PATH become usable for local sockets whose process
  `/proc` entry is readable: same UID by default, or other UIDs when xudao runs
  as root/CAP_SYS_PTRACE. Forwarded clients, separate container netns, and
  unrooted Android do not get process metadata.
- Unrooted Android API 29+ can supply per-connection UID through
  `getConnectionOwnerUid`; process name/path and API < 29 remain unavailable.
  Rooted Android eBPF can supply local UID/PID/comm later.
- The UID path is cheap and reliable for local traffic. The process path is
  best-effort and may be skipped under load; process rules are not a security
  boundary.
- The datapath gains unsafe netlink code and a `/proc` scanner; both need
  `// SAFETY:` comments, bounded state, tests, and cleanup on all exits.
- No native TOML schema change is made here. Existing configs keep working.
  `find-process-mode` is wired through the mihomo frontend; warnings, metrics,
  and translations beyond `docs/config.md` remain follow-up work.
- Cache staleness, inode/PID reuse, wildcard binds, `SO_REUSEPORT`, and
  permission errors can produce a false negative. They must not produce a
  guessed identity; ambiguous results are discarded.
- **Implementation status:** Linux local TCP and TUN UDP flows are attributed
  through `NETLINK_SOCK_DIAG`; a bounded `/proc` scan supplies process name/path
  only when a loaded rule requires it or `find-process-mode = always`. The
  TPROXY, TUN, and mixed paths populate `client_remote`, and `xudao-core`
  resolves once per connection/flow and wires `find-process-mode`. Android
  `getConnectionOwnerUid` is implemented with a bounded lookup queue and reuses
  the result within a flow, and the Linux netns IPv4/IPv6 attribution coverage,
  including the IPv6 e2e fixture, has passed. Android device qualification, eBPF
  metadata, runtime warnings/metrics, and benchmarks remain pending.

### Validation plan

- Unit tests for the netlink request layout, TCP and UDP orientation, state
  masks, inode parsing, and IPv4/IPv6.
- Netns e2e tests: local REDIRECT TCP with a `UID,1000` and
  `PROCESS-NAME` rule; forwarded TPROXY from another netns (no metadata, the
  connection still succeeds); mixed SOCKS/HTTP; local UDP first datagram and
  IPv4/IPv6; forwarded UDP; a second run with no process rules asserting that
  the `/proc` scan is not invoked.
- Negative cases: different netns, hidepid, unreadable `/proc`, timeout/queue
  full, inode/PID reuse, wildcard-bound UDP, `SO_REUSEPORT` ambiguity.
- Benchmarks: SOCK_DIAG lookup, uncached and cached `/proc` scan, connection
  setup p99, and confirmation that the packet path performs no metadata I/O.
- Android instrumentation: API 29+ UID lookup for TCP and UDP, `INVALID_UID`
  and exception fallback, API < 29 degradation, no `/proc` dependency, and
  SELinux behavior on a real device.
- Quality gates from `AGENTS.md`: `cargo fmt`, `cargo clippy -D warnings`,
  unit/integration/e2e tests, `cargo deny`, and docs updates.

## Implementation checklist

- [x] `xudao-proxy`: add `ProcessMetadata`, `client_remote`, and `process` to
      `ConnectionMeta`; set `client_remote` in `inbound::serve`; update all
      constructors and tests.
- [x] `xudao-rules`: expose `Engine::metadata_requirements()` covering logical
      rules; test it.
- [x] `xudao-datapath`: add a `process` module with the `ProcessResolver` trait
      and a SOCK_DIAG implementation for TCP/UDP IPv4/IPv6, including exact
      lookup, state masks, and the TCP/UDP orientation difference. The dump
      fallback is still pending.
- [x] `xudao-datapath`: add the bounded `/proc` inode scanner, cache, limits,
      blocking worker, and error handling; no `unwrap()`/`expect()` on runtime
      paths.
- [x] `xudao-datapath`: set `client_remote` in the TPROXY/REDIRECT accept path
      from `original_dst`, and in the TUN UDP `spawn_flow` path from the target.
- [x] `xudao-core`: own/inject the resolver, resolve before `Engine::select`
      for TCP and UDP, pass the fields into `Flow`, skip work when no rule needs
      metadata, and wire `find-process-mode`.
- [x] Integration tests for SOCKS TCP UID attribution, `find-process-mode`, and
      the Linux netns local-REDIRECT/forwarded-no-metadata cases.
- [ ] Warnings and metrics for rules that cannot be satisfied by the selected
      datapath/platform; the config-load warning still needs narrowing. The new
      process/UID documentation has a `zh-CN` pending marker.
- [x] Linux netns IPv4/IPv6 attribution coverage: local UID attribution
      passes; the forwarded case covers only the fallback path and does not
      prove that original metadata is unavailable.
- [ ] Benchmark coverage listed in the validation plan remains pending.
- [x] `xudao-android`: Kotlin `getConnectionOwnerUid` provider (API 29+), JNI
      bridge, bounded lookup queue with per-flow reuse, runtime guard, and
      host-side coverage; no `/proc` dependency.
- [ ] Android device instrumentation and real-device qualification for UID owner
      lookup remain pending. API 24/API 34 service and traffic smoke coverage
      does not complete this qualification.
- [ ] `xudao-ebpf` follow-up: socket-cookie/4-tuple metadata maps, current
      UID/PID/comm helpers, cgroup/TC integration, and a GKI 6.1-compatible
      profile. Not a prerequisite for the SOCK_DIAG `/proc` stages.

## Alternatives

- **`SO_PEERCRED` for TCP:** rejected. It returns `pid=0, uid=-1` for TCP
  accepted, listening, and client sockets on Linux 7.3.7. It only works for
  `AF_UNIX`; keeping it for the control API is fine, but it cannot attribute
  TCP.
- **eBPF first:** deferred. eBPF process attribution is not implemented,
  requires BTF and privileges, does not solve forwarded traffic, and would delay
  correct UID rules for local traffic. It remains the scalable future path and
  should replace the `/proc` scan for local traffic once validated.
- **`/proc` only, or parsing `/proc/net/tcp`:** rejected. A tuple maps to an
  inode via SOCK_DIAG directly, including UID; parsing text files is racier and
  still needs the inode-to-PID scan. `/proc` cannot map a tuple to an inode on
  its own.
- **Run `ss`/`lsof` as a subprocess:** rejected. It spawns a process, parses
  unbounded text, duplicates the scan, and is unsuitable for setup-time
  attribution and tests.
- **Use the accepted socket's tuple or UID:** rejected. The accepted socket
  belongs to xudao; its UID is the proxy's UID and its peer credentials are
  empty. The resolver must query the client's original tuple.
- **nftables `meta skuid`/socket cgroup matching:** rejected as the primary
  mechanism. It can match UID for some local paths in the kernel, but it has no
  process name/path, is backend-specific, and would bypass the single userspace
  rule model. It can be revisited as an eBPF-adjacent optimization.
- **Android `NetworkStatsManager`/`TrafficStats`:** rejected. They provide
  aggregate per-UID usage, not the owner of a specific connection. Use
  `getConnectionOwnerUid` on API 29+.
- **Strict reject on missing metadata:** deferred. Rejecting connections when
  attribution is unavailable would make process rules fail closed but could
  break otherwise valid traffic and does not match current rule semantics.
  The selected behavior is condition false, connection continues, with warnings
  and metrics.
- **A global `/proc` monitor or inotify:** rejected. `/proc` is not inotify-able
  in a useful way, and a background full scan is more expensive and racier than
  a per-connection bounded lookup. BPF iterators/cgroup hooks are the eBPF-era
  alternative.

## References

- `sock_diag(7)`, `unix(7)` (`SO_PEERCRED`), `proc(5)` (`hidepid`), and
  `<linux/inet_diag.h>`.
- Android `ConnectivityManager.getConnectionOwnerUid`:
  <https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid(int,%20java.net.InetSocketAddress,%20java.net.InetSocketAddress)>
- `bpf-helpers(7)`: current PID/UID/comm helpers, socket cookie, and socket
  lookup helpers.
- Related decisions: [0002](0002-hybrid-linux-datapath.md) and
  [0005](0005-ipv6-tcp-transparent.md).
