# 0011: Unrooted Android VpnService vertical slice

> [ADR 0077](0077-android-14-minimum.md) supersedes the provisional Android
> minimum and test targets below Android 14 (API 34). The original test plan
> and results remain here for historical context.

- Status: proposed
- Date: 2026-12-08
- Deciders: xudao maintainers
- The Kotlin `:vpn` service establishes the TUN, registers socket protection and starts the Rust TCP/UDP/DNS forwarder through JNI. The host controls reload, stats and stop. Android device qualification is pending. [Packet forwarder](../android-forwarder.md) · [Service library](../android-service.md) · [Native integration](../android-native.md)
- Related: [0002](0002-hybrid-linux-datapath.md),
  [0005](0005-ipv6-tcp-transparent.md),
  [0007](0007-zero-downtime-reload.md),
  [0008](0008-process-metadata.md),
  [0010](0010-ebpf-fast-path.md), [architecture](../architecture.md),
  [engineering](../engineering.md), [config](../config.md),
  [licensing](../licensing.md)

## Context

### Design baseline on 2026-12-08

The proposal assumed the following workspace and platform capabilities.

- Android Gradle modules, the `xudao-android` and `xudao-netstack` crates,
  and a userspace TCP stack were planned components.
- `xudao-core` exposes `Engine` and `RunningServer`. `TrafficHandler` is
  implemented by `Engine` for TCP and UDP
  ([engine.rs](../../crates/xudao-core/src/engine.rs)).
- `xudao-proxy` already defines `AsyncStream` and `BoxedStream`, but
  `TrafficHandler::handle_tcp` and sniffing currently require a
  `tokio::net::TcpStream` ([inbound.rs](../../crates/xudao-proxy/src/inbound.rs),
  [sniff.rs](../../crates/xudao-proxy/src/sniff.rs)).
- The existing TUN code is Linux-specific. It creates `/dev/net/tun`, installs
  nftables state, and parses only UDP; it has no TCP netstack
  ([tun.rs](../../crates/xudao-datapath/src/tun.rs)). It cannot consume an
  Android `VpnService` descriptor as-is.
- `xudao-dns` already starts UDP and TCP listeners on the same loopback or
  configured address and supports fake-IP/resolver snapshots
  ([server.rs](../../crates/xudao-dns/src/server.rs)).
- ADR 0007 defines in-process snapshot reload and the topology changes that
  require a restart. ADR 0008 defines per-connection UID attribution, including
  `ConnectivityManager.getConnectionOwnerUid` on Android API 29+. ADR 0010
  defines the separate rooted eBPF fast path, which is not part of this
  decision.

The architecture requires the unrooted Android path to be a `VpnService`, the
main app never to assume root, Kotlin to own the VPN lifecycle and TUN
descriptor, every outbound socket to be protected, and native libraries to be
16 KB page compatible ([architecture.md](../architecture.md), sections 2.2 and
5.1; [engineering.md](../engineering.md), sections 11 and 12; `AGENTS.md`
rule 8). Correctness comes before speed: when the netstack cannot classify or
parse a packet confidently, it must fail closed or drop it, never silently
misroute it.

### Toolchain evidence

This ADR was written in an environment without an Android SDK, NDK, Gradle,
JDK, Kotlin compiler, emulator, or device. The following was observed on
2026-12-08; nothing was fabricated or inferred from a build:

```text
$ for t in gradle sdkmanager adb ndk-build clang javac java kotlinc cargo-ndk rustup; do
    printf '%-12s ' "$t"; command -v "$t" || echo 'NOT FOUND'; done
gradle       NOT FOUND
sdkmanager   NOT FOUND
adb          NOT FOUND
ndk-build    NOT FOUND
clang        /usr/bin/clang
javac        NOT FOUND
java         NOT FOUND
kotlinc      NOT FOUND
cargo-ndk    NOT FOUND
rustup       NOT FOUND

$ env | grep -E '^(ANDROID_HOME|ANDROID_SDK_ROOT|ANDROID_NDK_HOME|ANDROID_NDK_ROOT|JAVA_HOME|NDK_HOME)='
(no output)

$ ls -d /opt/android* /usr/lib/android* /usr/local/android* "$HOME/Android" "$HOME/android-sdk"
none

$ cargo --version
cargo 1.100.1 (3acc79c0c 2026-11-05) (Arch Linux rust 1:1.100.1-1)
$ rustc --version
rustc 1.100.1 (20ddd0171 2026-11-25) (Arch Linux rust 1:1.100.1-1)
$ clang --version
clang version 23.1.5
Target: x86_64-pc-linux-gnu

$ cargo metadata --no-deps --format-version 1
packages: xudao, xudao-api, xudao-common, xudao-config,
          xudao-core, xudao-datapath, xudao-dns, xudao-proxy, xudao-rules
```

`clang` is the host system compiler, not an Android NDK toolchain: its target
is `x86_64-pc-linux-gnu`, and there is no `ANDROID_HOME`, NDK, sysroot, or
Android target installed. At the time of this survey the workspace MSRV was
Rust 1.85. `smoltcp` 0.12 requires Rust 1.80 and uses the 0BSD license.
Versions 0.13 and 0.14 require Rust 1.91. Subsequent host and cross-target
checks are recorded in the [native descriptor build guide](../android-native.md#integrated-native-library).

### Prior art reviewed

- `netstack-smoltcp` 0.2.5 demonstrates the key smoltcp pattern for
  transparent TUN traffic: enable AnyIP, and for every TCP SYN create a
  listening socket whose local endpoint is the packet's original destination
  before injecting the packet. It also requires Rust 1.91 and is not adopted
  as a dependency; the small pattern is reimplemented in `xudao-netstack`.
- `ipstack` 1.0.1 (used by current `tun2proxy` releases) exposes arbitrary
  TCP/UDP flows from a TUN fd as `AsyncRead`/`AsyncWrite` streams. It describes
  itself as unstable, uses unbounded channels and `unwrap()` on runtime paths,
  and would put correctness and backpressure outside this project's control.
  It is not adopted.
- The Android platform documents `VpnService`, `Builder.establish`, per-app
  allow/deny lists, foreground service types, and `VpnService.protect`. The
  WireGuard Android manifest uses
  `android:exported="false"` on its VPN service, confirming that the platform
  can bind a non-exported service protected by `BIND_VPN_SERVICE`.

### What this ADR does not establish

- No Android SDK/NDK/Gradle/JDK was available. This ADR does not establish that
  the app, Rust cdylib, JNI, Gradle project, or 16 KB packaging builds.
- No emulator or device was available. No `VpnService` was established, no
  packet was forwarded on Android, no JNI callback was exercised, and no
  per-app or always-on behavior was verified.
- No 16 KB page-size device or image was available. Alignment is designed and
  has a verification command, but it is untested.
- No performance, throughput, memory, battery, or wake-lock measurement exists.
  The first netstack is a correctness bring-up, not a production performance
  claim.
- This ADR does not implement rooted Android, eBPF, the root helper, or the
  GKI 6.1 eBPF variant; ADR 0010 covers that separate path.
- It does not lock the production netstack (lwIP or gVisor) or promise that
  smoltcp survives benchmark comparison.
- It does not define the final application ID, UI stack, Play policy for
  package visibility, subscription UX, or always-on/lockdown certification.
- It does not enable remote provider fetching, the control API, QUIC sniffing,
  ICMP, IP fragmentation, IPv6 extension headers, or full-cone UDP on Android.
- It does not claim Android API behavior beyond the documented contracts.
  Emulator and device tests in the checklist close those gaps.

## Decision

### 1. Scope of the first vertical slice

The first slice is unrooted Android only. It proves that device traffic can
enter a `VpnService`, be parsed in userspace, be routed by the existing rule
engine, reach DIRECT and proxy outbounds through protected sockets, and return
replies with the original source address and port.

| In the first slice                                           | Out of the first slice                            |
| ------------------------------------------------------------ | ------------------------------------------------- |
| Android app, Rust `xudao-android` cdylib, and Gradle project | Rooted Android, root helper, eBPF, TPROXY         |
| IPv4 and IPv6 TCP and UDP from the `VpnService` fd           | ICMP, IPv4 fragments, IPv6 extension headers      |
| Original-destination preservation for TCP, UDP, and DNS      | Full-cone UDP NAT; UDP fragments are dropped      |
| DNS capture for UDP/53 and TCP/53 with fake-IP support       | QUIC sniffing; DoH/DoT interception is normal TCP |
| Existing `Engine` rules, groups, outbounds, tracker, stats   | Local mixed/SOCKS/HTTP inbounds and control API   |
| Foreground service, permission flow, notification            | Full UI, quick-settings tile, Play packaging      |
| Per-app allow or deny list (never both)                      | Package-picker UX and `QUERY_ALL_PACKAGES` policy |
| API 29+ per-connection UID through `getConnectionOwnerUid`   | Process name/path, `/proc`, API < 29 UID          |
| In-process snapshot reload where ADR 0007 allows it          | TUN/topology changes without a VPN restart        |
| 16 KB-compatible native build design                         | 16 KB device certification                        |
| Socket protection for every Rust-created socket              | Remote HTTP provider fetch (fail closed)          |

### 2. Components and ownership

| Component        | Location                                                | Owns                                                                                                                                                                              |
| ---------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Android app      | `android/app`, package `io.xudao.android` (provisional) | `VpnService` lifecycle, `ParcelFileDescriptor`, permission flow, foreground notification, per-app lists, wake lock, UI state                                                      |
| `xudao-android`  | `crates/xudao-android` (cdylib, `libxudao_android.so`)  | JNI surface, Tokio runtime, config load/normalize, embedded engine, netstack start/stop, socket-protector adapter, UID resolver, event delivery                                   |
| `xudao-netstack` | `crates/xudao-netstack` (new)                           | Borrowed-fd duplication, fd poll loop, smoltcp device, IPv4/IPv6 packet parse/build, TCP/UDP flow adapters, flow limits, netstack stats                                           |
| `xudao-core`     | existing                                                | `Engine`, embedded start mode, immutable snapshots, reload, DNS/health/provider tasks                                                                                             |
| `xudao-proxy`    | existing                                                | `TrafficHandler`, `PeekableStream`/`BoxedStream`, sniffing, relay, dialer, outbounds                                                                                              |
| `xudao-common`   | existing                                                | `SocketProtector` trait and process-wide protector slot                                                                                                                           |
| `xudao-datapath` | existing, Linux-only                                    | Linux nftables/TPROXY/TUN; reuses `xudao-netstack` packet helpers. Android does not call its Linux datapath code; it remains a transitive dependency of `xudao-core` (see below). |
| `xudao-config`   | existing                                                | bounded config loading, mihomo YAML frontend, validation; network-fetch policy for Android                                                                                        |

Dependency direction for this slice:

```text
xudao-android -> { xudao-core, xudao-config, xudao-netstack, xudao-proxy,
                   xudao-common, jni }
xudao-netstack -> { smoltcp, tokio, thiserror, tracing, libc }
xudao-core -> { xudao-config, xudao-rules, xudao-dns, xudao-proxy, xudao-datapath }
xudao-proxy -> { xudao-common }
xudao-dns -> { xudao-common, xudao-rules }
xudao-datapath -> { xudao-netstack, xudao-proxy }
```

This refines the architecture sketch's `xudao-android -> core + datapath (tun
only) + jni` line: the VpnService descriptor is not `/dev/net/tun`, and the
Linux datapath module is built for the CLI, not for the Android path. The fd
adapter therefore lives in `xudao-netstack`, and `xudao-datapath` consumes the
shared packet helpers rather than the reverse. `xudao-core` still carries
`xudao-datapath` as a dependency, so the crate is compiled on Android for now;
`Engine::start_embedded` never calls its nftables, TPROXY, or Linux TUN code.
If binary size or compile time makes that undesirable, a default-on
`linux-datapath` feature on `xudao-core` can remove it from Android builds. The
important boundary is preserved: `xudao-proxy` does not depend on
`xudao-datapath`, and the datapath does not depend on protocol implementations.
`xudao-proxy` also does not need a dependency on `xudao-netstack` for this
slice: the `PeekableStream` newtype lives in `xudao-android`, so the proxy stays
testable with in-memory streams.

### 3. First TUN packet path

#### 3.1 Descriptor ownership and device loop

Kotlin creates the interface with `VpnService.Builder.establish()` and owns the
returned `ParcelFileDescriptor` for its whole lifetime. Rust never closes,
detaches, or otherwise takes ownership of that descriptor.

1. Kotlin passes `pfd.fd` and the MTU to `nativeStart`.
2. Rust validates the config first, then duplicates the descriptor with
   `F_DUPFD_CLOEXEC`. The duplicate is an `OwnedFd` owned by
   `xudao-netstack`; the original remains owned by Kotlin.
3. `xudao-netstack` runs a dedicated OS thread. It calls `poll(2)` on the
   duplicate plus a Rust-owned self-pipe (`pipe2(O_CLOEXEC |
O_NONBLOCK)`). It does not use `fcntl` to set `O_NONBLOCK` on the shared
   file description: `O_NONBLOCK` is a file-description flag, so changing it
   would mutate Kotlin's descriptor too. `poll` plus `read`/`write` is used
   instead; `EAGAIN` is treated as no work.
4. The thread reads one IP packet per `read` into a preallocated buffer,
   dispatches it, and writes replies with `write`. The self-pipe wakes `poll`
   on stop and on new egress work.
5. On stop, Rust writes the self-pipe, joins the thread, and closes only its
   duplicate. Kotlin calls `nativeStop` before `pfd.close()`.

Android's VpnService fd delivers raw IP packets without the 4-byte Linux TUN
packet-information header. `packet_information` is therefore false. Rust must
tolerate `EAGAIN`, `EINTR`, and short-lived read errors; it must not spin.
The fd may be closed by `onRevoke` before Kotlin calls `nativeStop`; reads then
fail with `EBADF` or EOF, and the netstack must shut down without panicking.

A test-only `FdTun` can be built over one end of an
`AF_UNIX`/`SOCK_SEQPACKET` socketpair, which preserves packet boundaries and
lets host tests verify duplication, poll behavior, stop, and descriptor
ownership without a real TUN device.

#### 3.2 TCP

`xudao-netstack` uses pinned `smoltcp` 0.12 behind a small `NetStack` trait.
The first implementation is `SmoltcpNetStack`; future lwIP or gVisor
implementations must satisfy the same contract.

The smoltcp interface is configured for IP medium with dummy local addresses
and default routes, then `Interface::set_any_ip(true)` is enabled. AnyIP makes
the interface accept packets addressed to arbitrary original destinations.
The dummy addresses/routes are only plumbing; they are never used as the
outbound source.

For TCP, a packet is minimally parsed before injection:

1. Reject fragments, IPv6 extension headers, truncated headers, and non-TCP
   transport types; count the drop.
2. For a SYN without an existing flow, allocate a `tcp::Socket` with bounded,
   preallocated receive and transmit buffers, call `listen(original_dst)`
   with the packet's destination, add the socket to the `SocketSet`, and only
   then offer the packet to smoltcp.
3. Create a `TcpFlow` handle for the dispatcher. Its reader/writer are bounded
   channels serviced by the netstack thread; it implements `AsyncRead`,
   `AsyncWrite`, and `poll_peek`. The peek buffer allows the existing
   TLS/HTTP sniffer to run without consuming bytes.
4. Smoltcp performs the handshake, sequence/ack handling, retransmission, and
   FIN/RST handling. Replies use the listening socket's local endpoint, which
   is the original destination, as the source.
5. If the flow table or socket set is full, send a reset to the client rather
   than accepting a flow that cannot be served. If a non-SYN packet arrives
   for an unknown flow, send a reset.

TCP MSS is clamped to the TUN MTU minus the IPv4/IPv6 and TCP header sizes.
The first slice does not implement full-window SACK tuning, TCP Fast Open, or
GSO; smoltcp's supported subset is the contract. Flow removal happens on
graceful close, reset, timeout, or stop; removal reclaims the socket slot and
closes the adapter channels.

The dispatcher in `xudao-android` receives `TcpFlow` events and calls
`TrafficHandler::handle_tcp` with the original destination as `Target`, the
client address as `source`, `client_remote` as the original destination, and
inbound name `vpn`. `ConnectionMeta.process` is filled by the UID resolver in
phase 4.

The existing proxy stream contract is widened so netstack flows do not need a
real `TcpStream`: `xudao-proxy` adds a `PeekableStream` trait that extends
`AsyncRead + AsyncWrite + Unpin + Send` with a `poll_peek` method, implements
it for `tokio::net::TcpStream`, and changes `TrafficHandler::handle_tcp` and
`sniff_tcp` to take `BoxedStream`/`&mut dyn PeekableStream`. The TPROXY and
mixed-inbound paths, plus their tests, wrap their `TcpStream`; `xudao-android`
wraps `TcpFlow` in a newtype that implements `PeekableStream`. Sniffing then
works without consuming bytes and without exposing a kernel socket.

#### 3.3 UDP, DNS, and fake-IP

UDP is handled outside smoltcp:

1. Parse IPv4/IPv6 and UDP headers, validate lengths and checksums where
   applicable, and reject fragments or extension headers.
2. Key a bounded flow table by `(client, original_destination)`.
3. Deliver payloads to the existing
   `TrafficHandler::handle_udp` through bounded channels; pass the original
   destination as `UdpFlow.target` and `client_remote`.
4. Build replies with the original destination as source, the client as
   destination, TTL/hop limit 64, and correct checksums. The packet
   parse/build helpers are extracted from the existing Linux TUN module into
   `xudao-netstack::packet` and reused by both paths.

DNS is captured by destination port, not by the VPN's advertised DNS address:
every UDP/53 and TCP/53 flow is forwarded to the running `DnsService`
loopback listener. This matches the Linux `dns-hijack` behavior and covers
apps that ignore the VPN DNS server and query `8.8.8.8` directly.

- The embedded engine binds `DnsService` on `127.0.0.1:0`; the actual ephemeral
  address is read from `RunningServer::addresses()`.
- UDP DNS uses a protected per-flow UDP socket connected to the DNS listener;
  each request payload is sent and its reply is written back with the original
  source tuple.
- TCP DNS uses a protected TCP stream to the DNS listener and relays bytes;
  the DNS listener already handles the two-byte length framing.
- The engine's resolver, fake-IP allocator, rule evaluation, domain map, and
  DNS policy are unchanged. A fake-IP destination from DNS is mapped back to a
  domain by `Engine::map_target`, so rules and outbounds never see the fake IP.
- If `dns.enable` is false, port 53 is not special-cased and follows the normal
  UDP/TCP rule path.

#### 3.4 Original destination and unsupported traffic

| Input                                                                       | First-slice behavior                                                                                    |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| TCP SYN to any IPv4/IPv6 destination                                        | Terminate with a per-flow listener bound to the exact destination; preserve it as the source of replies |
| TCP data/FIN/RST for a known flow                                           | Smoltcp state machine; data relayed through `TrafficHandler`                                            |
| TCP for an unknown flow, or flow table full                                 | Reset; never silently forward                                                                           |
| UDP to any IPv4/IPv6 destination                                            | Flow table plus `TrafficHandler::handle_udp`; synthesize original source                                |
| UDP/TCP port 53 when DNS is enabled                                         | Forward to the loopback `DnsService`; synthesize original source                                        |
| IPv4 fragment, IPv6 extension header, truncated packet, bad length/checksum | Drop and count; no reassembly                                                                           |
| ICMP, IGMP, non-IP, unknown transport                                       | Drop and count; no ICMP replies in the first slice                                                      |
| Packet larger than MTU or receive buffer                                    | Drop and count; no GSO/fragmentation in userspace                                                       |

The original destination is always recovered from the IP header. There is no
`/proc` lookup, no netlink request, no transparent socket, and no `SO_MARK` on
Android. If the original destination cannot be parsed, the packet is dropped.

#### 3.5 Limits, backpressure, and hot-path rules

The first slice is correctness-first but still respects the hot-path rules:

- Hard caps: maximum TCP flows, maximum UDP flows, maximum new flows per
  second, per-flow socket buffers, bounded packet queues, and idle timeouts.
  The exact constants are configuration constants with conservative defaults
  and are documented in code; they are not read from the network.
- New-flow setup may allocate socket buffers and flow state. The steady-state
  packet path uses preallocated buffers and bounded channels; no allocation is
  required per byte. The existing `TrafficHandler::handle_udp` contract takes
  `Vec<u8>`, so the first slice inherits the Linux TUN path's known per-datagram
  allocation; a pooled-buffer UDP contract is a follow-up, not a hidden claim.
- No `/proc` scan, DNS query, rule-provider I/O, formatted per-packet log, or
  blocking work happens on the netstack or engine packet path.
- No contended lock is held across `.await`; flow tables are sharded or owned
  by the netstack thread and the dispatcher as appropriate.
- Drops are visible in netstack counters with reasons; they are not silently
  discarded.

### 4. JNI and ABI

#### 4.1 Library and class

- Rust package: `xudao-android`; `crate-type = ["cdylib"]`; library name
  `xudao_android`, producing `libxudao_android.so` for every Android ABI.
- Kotlin helper: `io.xudao.android.NativeBridge` (provisional package and
  application ID). It loads the library with `System.loadLibrary("xudao_android")`.
- `JNI_OnLoad` returns `JNI_VERSION_1_6`, caches the `JavaVM`, and caches
  global references and method IDs for the callback methods below. Every Rust
  thread that calls Java attaches with `attach_current_thread` and detaches
  on exit.
- `xudao-android` is one of the crates allowed to use `unsafe`; every
  `unsafe` block has a `// SAFETY:` comment, and every extern function is
  wrapped in `catch_unwind`.

#### 4.2 Function surface

The table records the design surface. The service implementation adds a process-unique
`Long` generation to management calls and terminal events. Preflight and start take
the Context-derived private directory independently of the profile path. The Kotlin
service exposes its sanitized last lifecycle error through `XudaoVpnControl.status`.
The host chooses when to reconnect after a restart-required reload. [Implemented service API](../android-service.md)

| Kotlin declaration                                                                                                                | JNI symbol suffix                                | Direction      | Threading                            | Contract                                                                                                |
| --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | -------------- | ------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `external fun nativeStart(configPath: String, tunFd: Int, mtu: Int): Int`                                                         | `Java_io_xudao_android_NativeBridge_nativeStart` | Kotlin -> Rust | Caller executor, never the UI thread | Validates config, duplicates the fd, starts the embedded engine and netstack, and returns an error code |
| `external fun nativeStop(): Int`                                                                                                  | `..._nativeStop`                                 | Kotlin -> Rust | Caller executor                      | Idempotent; wakes and joins the netstack, stops the engine, closes only the Rust duplicate              |
| `external fun nativeUpdateConfig(configPath: String): Int`                                                                        | `..._nativeUpdateConfig`                         | Kotlin -> Rust | Caller executor                      | Loads, normalizes, and reloads or returns restart-required; old config remains on failure               |
| `external fun nativeStats(): String`                                                                                              | `..._nativeStats`                                | Kotlin -> Rust | Any thread                           | Bounded JSON aggregate; no per-flow list, payload, host, or secret                                      |
| `external fun nativeLastError(): String`                                                                                          | `..._nativeLastError`                            | Kotlin -> Rust | Any thread                           | Last sanitized English error; empty after a clean start                                                 |
| `@JvmStatic fun onNativeEvent(code: Int, message: String)`                                                                        | cached static method                             | Rust -> Kotlin | Any Rust thread                      | State/error events; Kotlin posts to its main handler; no secrets                                        |
| `@JvmStatic fun protectFd(fd: Int): Boolean`                                                                                      | cached static method                             | Rust -> Kotlin | Socket-creation thread               | Calls `VpnService.protect(fd)` on the active service; must be synchronous                               |
| `@JvmStatic fun lookupConnectionOwnerUid(protocol: Int, localIp: String, localPort: Int, remoteIp: String, remotePort: Int): Int` | cached static method                             | Rust -> Kotlin | Blocking resolver thread             | API 29+ only; returns `-1` when unavailable; never called per packet                                    |

`nativeStart` validates the config before duplicating the descriptor, so a
bad config never consumes or closes the caller's fd. It returns only after the
DNS listener and netstack are ready, with a bounded startup timeout. If start
fails after duplication, Rust closes its duplicate and reports the error; the
Kotlin fd remains open.

`lookupConnectionOwnerUid` receives `OsConstants.IPPROTO_TCP` (6) or
`OsConstants.IPPROTO_UDP` (17); Kotlin converts the address strings and calls
`ConnectivityManager.getConnectionOwnerUid`, catching
`IllegalArgumentException`, `SecurityException`, and `Process.INVALID_UID` as
"unavailable".

`nativeStop` returns after a bounded join. On `E_SHUTDOWN_TIMEOUT` the native
management owner keeps the cancelling generation until its worker terminates
and joins it before accepting a successor. Kotlin revokes its registrations,
closes its `ParcelFileDescriptor` and stops the foreground service.

#### 4.3 Error codes

Codes are stable across releases and are mirrored by Kotlin constants.

| Code | Name                 | Meaning                                                            |
| ---- | -------------------- | ------------------------------------------------------------------ |
| 0    | `OK`                 | Success                                                            |
| 1    | `E_INVALID_ARGUMENT` | Null/oversized/invalid UTF-8 argument, bad MTU, invalid fd         |
| 2    | `E_CONFIG`           | Config read, parse, or validation failed; old config remains       |
| 3    | `E_ALREADY_RUNNING`  | `nativeStart` called while running                                 |
| 4    | `E_NOT_RUNNING`      | Operation requires a running instance                              |
| 5    | `E_TUN_FD`           | fd duplication, poll, read, or write failed                        |
| 6    | `E_NETSTACK`         | Netstack start or runtime failure                                  |
| 7    | `E_RESTART_REQUIRED` | Topology change; old config remains; Kotlin restarts the VPN       |
| 8    | `E_PROTECT`          | `protectFd` returned false or threw; the socket was closed         |
| 9    | `E_INTERNAL`         | Caught panic or internal invariant failure                         |
| 10   | `E_UNSUPPORTED`      | Feature is unsupported on this platform/API/config                 |
| 11   | `E_IO`               | File, JNI, or thread I/O failure                                   |
| 12   | `E_SHUTDOWN_TIMEOUT` | Stop exceeded its join budget; resources were released best effort |

`nativeStop` on an already stopped instance returns `OK`; `nativeUpdateConfig`
on a stopped instance returns `E_NOT_RUNNING`. `nativeLastError` and
`onNativeEvent` carry a stable code plus an English
message. Messages are sanitized: no config secrets, proxy credentials, URLs
with userinfo, payload bytes, or DNS query contents.

#### 4.4 JNI safety and lifecycle

- Every extern function body is `catch_unwind(AssertUnwindSafe(...))`;
  a panic maps to `E_INTERNAL`, is logged without secrets, and never unwinds
  across FFI.
- No `unwrap()` or `expect()` on runtime paths. Untrusted strings are length
  limited before conversion. Local reference counts are bounded; no global
  reference is created per call.
- Callback exceptions are cleared and treated as callback failure. A failed
  `protectFd` fails the socket; a failed event callback never fails a
  connection.
- The Android release profile must keep `panic = "unwind"` for
  `xudao-android`; `catch_unwind` cannot catch a `panic = "abort"` build.
  Other crates may choose their own panic strategy.
- The netstack thread has its own panic boundary. A panic stops the netstack,
  reports `E_INTERNAL`, and makes `nativeStop` safe.
- The lifecycle is `STOPPED -> STARTING -> RUNNING -> STOPPING -> STOPPED`,
  with `ERROR` as a terminal state until the next start. Concurrent
  `nativeStart` calls return `E_ALREADY_RUNNING`; `nativeStop` is idempotent.

### 5. Configuration and reload

#### 5.1 Config source and validation

Kotlin passes an absolute path to a config file in app-private storage. Rust
canonicalizes it, rejects non-regular files and symlinks, enforces a size limit
(for example 4 MiB), and checks that group/world permission bits are clear.
The UI writes updates atomically (temporary file, fsync, rename); it never
edits the live file in place. Native TOML remains canonical; the mihomo YAML
frontend still maps into the same model. Unknown keys warn; security-sensitive
keys fail closed, as they do on Linux.

Android normalization happens after parsing and before `Engine::new`:

| Field                                                                                         | Android treatment                                                                                                           |
| --------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `tun.enable`                                                                                  | Forced to `false`; an Android TUN is the VpnService. Other `tun` fields are preserved for validation and reload comparison. |
| `tun.mtu`                                                                                     | Must be absent or equal to the `mtu` passed to `nativeStart`; a mismatch is `E_CONFIG`.                                     |
| `tun.device`, `stack`, `auto-route`, `auto-redirect`, `auto-detect-interface`, `strict-route` | Ignored with a warning; Android owns routing.                                                                               |
| `tun.route-exclude-address`                                                                   | Non-empty is `E_UNSUPPORTED`; silently ignoring an exclusion would misroute traffic.                                        |
| `tun.dns-hijack`                                                                              | Implicit: all UDP/TCP port 53 is captured. Entries are accepted with a warning; `tcp://` is covered by TCP DNS forwarding.  |
| `inbounds`                                                                                    | Cleared with a warning; no local mixed/SOCKS/HTTP listeners are started.                                                    |
| `api`                                                                                         | Cleared with a warning; no control API is started in the first slice.                                                       |
| `dns.listen`                                                                                  | Forced to `127.0.0.1:0`; the actual port is read from the running `DnsService`.                                             |
| `dns.enable`                                                                                  | Honored. If false, port 53 follows normal rules.                                                                            |
| Remote proxy/rule-provider `url`                                                              | Rejected with `E_UNSUPPORTED`; local file providers are allowed. No unprotected `ureq` fetch may run on Android.            |
| `find-process-mode`                                                                           | UID-only on API 29+; process name/path remain unavailable.                                                                  |
| `mode`, rules, outbounds, groups, geo data, sniffer                                           | Honored. TCP HTTP/TLS sniffing uses `PeekableStream`; QUIC sniffing remains pending.                                        |

The forced `tun.enable=false` and the cleared inbound list are required for more
than tidiness: `outbound_mark_for` returns `xudao_datapath::OUTBOUND_MARK`
whenever `tun.enable` is true or a transparent inbound exists. An unprivileged
Android app cannot set `SO_MARK`; leaving the mark enabled would make every
outbound socket fail with `EPERM`. The normalized config must therefore have
no outbound mark, and `Dialer::mark()` must be `None`.

`ConfigLoadOptions { allow_network: false }` is added to `xudao-config` and
used by `xudao-android`. A remote provider with no usable local file fails
closed. This is a first-slice restriction until a protected HTTP fetcher is
designed; it is not a silent fallback to an unprotected socket.

#### 5.2 Embedded engine

`xudao-core` gains an embedded start mode:

- `Arc<Engine>::start_embedded()` starts health loops and the file-provider
  refresh worker. When `dns.enable` is set, it binds DNS on TCP and UDP at the
  same kernel-assigned `127.0.0.1` port. The caller passes the normalized config
  to `Engine::new` with an empty `inbounds` list and no API or Linux capture
  settings.
- `RunningServer::engine()` returns the `Arc<Engine>` used as the
  `TrafficHandler` by the Android dispatcher.
- `RunningServer::addresses()` exposes the actual DNS listener address.
- `RunningServer::reload(config)` remains the single reload path. The Android
  normalization is applied to every reloaded config before comparison, so
  `tun.enable`, `inbounds`, and `dns.listen` do not spuriously force restarts.
- The Linux `Engine::start` behavior and `RunningServer` type remain unchanged
  for the CLI; embedded mode is additive.

`xudao-android` holds the `RunningServer` in a management task. It owns the
Tokio runtime for engine/outbound tasks, the netstack OS thread, and the
dispatcher `JoinSet`. Stop cancels the dispatcher, stops the netstack, drops
the server, and shuts down the runtime within a bounded budget.

#### 5.3 Reload and restart behavior

| Change                                                                                              | Behavior                                                                                                                                                                                                                                                   |
| --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rules, outbounds, groups, DNS nameservers/policies, sniffer, mode, geo data                         | In-process snapshot swap through ADR 0007. Existing flows keep their old snapshot; new flows use the new one.                                                                                                                                              |
| Invalid config or reload                                                                            | `E_CONFIG`; the old config and established connections stay live.                                                                                                                                                                                          |
| `tun` topology, `dns.enable`, DNS listener topology, or any topology the existing validator rejects | `E_RESTART_REQUIRED`; the old config stays live. Kotlin performs a VpnService restart: stop the service, call `nativeStop`, close the PFD, rebuild the interface with the new plan, and call `nativeStart` again. Flows are dropped and clients reconnect. |
| Per-app list, TUN address/route, MTU, or DNS server address change                                  | Kotlin-only restart; Rust sees a fresh `nativeStart` with a new fd.                                                                                                                                                                                        |
| `log_level`, API, or control-plane topology                                                         | Not applied on Android; `log_level` is installed at startup and a change requires a process/service restart.                                                                                                                                               |

`nativeUpdateConfig` never closes the descriptor and never stops the service
by itself. Returning `E_RESTART_REQUIRED` is a request for Kotlin to restart;
the old engine and netstack keep serving until it does.

### 6. Socket protection

Every outbound socket created by Rust is protected before it is bound,
connected, or used. `VpnService.protect(int)` protects the socket without
closing it; it fails if the service is not prepared or has been revoked.

#### 6.1 Protector abstraction

`xudao-common` gains a small `net` module:

- `SocketProtector` trait with a synchronous `protect(RawFd)` method.
- A process-wide `OnceLock<Arc<dyn SocketProtector>>` installed once by
  `xudao-android`. On non-Android platforms the slot is absent and `protect`
  is a no-op.
- The Android implementation calls the cached `NativeBridge.protectFd(fd)`
  method, which delegates to the active `VpnService.protect(fd)`.
- If protection fails, the caller closes the socket and returns a stable
  error. A socket is never used unprotected after a failure.

#### 6.2 Call sites

| Path                                            | Socket creation                      | Protection point                                           |
| ----------------------------------------------- | ------------------------------------ | ---------------------------------------------------------- |
| Proxy TCP dials                                 | `xudao-proxy` `Dialer::connect_addr` | Immediately after `socket2::Socket::new`, before `connect` |
| Proxy UDP dials                                 | `Dialer::bind_udp`                   | Immediately after `Socket::new`, before `bind`/`connect`   |
| DNS upstream UDP                                | `xudao-dns` `Resolver::query_udp`    | Immediately after `Socket::new`                            |
| DNS upstream TCP                                | `Resolver::connect_tcp_direct`       | Immediately after `Socket::new`                            |
| Netstack DNS forwarding                         | `xudao-android` dispatcher           | Immediately after UDP/TCP socket creation                  |
| Health probes, DIRECT dials, proxy-server dials | Existing `Dialer`                    | Covered by the dialer hooks                                |
| Remote provider fetch                           | Not permitted in the first slice     | Fail closed at config validation; no socket                |
| Control API / local inbounds                    | Not started on Android               | Not applicable                                             |

The app also calls `addDisallowedApplication(packageName)` for its own package
when the VPN routes all apps. That is a second barrier against loops, not a
replacement for `protect`: a future socket path that forgets protection must
still be safe by construction where possible, and the missing `protect` must
be treated as a bug and counted.

Per-app modes interact with the disallowed list: allowed and disallowed lists
cannot be mixed in one builder. In allowlist mode the app's own package is not
in the allowed list and therefore bypasses the VPN; in all-apps or denylist
mode the app adds itself to the disallowed list.

#### 6.3 Network changes and failure behavior

- Protected sockets use the system default network. The first slice does not
  call `Network.bindSocket` or set an underlying network; `setUnderlyingNetworks`
  is left at its default. When the default network changes, existing flows may
  fail and reconnect; the VPN interface and netstack remain up.
- If `protectFd` returns false or throws, the socket is closed and the
  connection fails with `E_PROTECT`/a typed proxy or DNS error. A rate-limited
  counter records the failure; no payload or address is logged.
- If the service is revoked, protect fails for new sockets and Kotlin stops the
  service through `onRevoke` rather than leaving a zombie VPN.

### 7. Kotlin lifecycle, permission, and power

#### 7.1 Establish and start

1. The user taps connect. The activity calls `VpnService.prepare(context)`.
   If it returns an intent, the activity launches the system consent screen
   through Activity Result; a denial stops the flow.
2. `prepare` is called on every connect attempt, not once at install. Another
   VPN may have taken the grant since the last attempt.
3. On consent, the activity starts `XudaoVpnService` with
   `startForegroundService`.
4. `onStartCommand` immediately creates the notification channel (if needed)
   and calls `startForeground`, before slow config loading. On API 34+ it uses
   `FOREGROUND_SERVICE_TYPE_SPECIAL_USE`; older APIs use the two-argument call.
5. The service builds the interface on an executor:

| Builder setting | First-slice value                                                                         |
| --------------- | ----------------------------------------------------------------------------------------- |
| Session         | `xudao`                                                                                   |
| Addresses       | `10.111.0.1/32` and `fd00:111::1/128` (provisional)                                       |
| Routes          | `0.0.0.0/0` and `::/0`                                                                    |
| DNS servers     | `10.111.0.1` and `fd00:111::1` (capture is by port 53, so these are the advertised stubs) |
| MTU             | `1500` by default; must match the config and `nativeStart` argument                       |
| Per-app         | all apps except xudao, or an allowlist, or a denylist; never both                         |
| `allowBypass`   | not enabled in the first slice                                                            |
| Blocking mode   | not relied on; Rust uses `poll` and handles `EAGAIN`                                      |

6. `establish()` returns the `ParcelFileDescriptor`. A null result means the
   grant was revoked or the service is not prepared; close the notification,
   report the error, and stop.
7. Call `nativeStart(configPath, pfd.fd, mtu)`. On success, acquire the wake
   lock and update the notification to the running state. On failure, close
   the PFD, release resources, and stop the foreground service.

#### 7.2 Stop, revoke, and process death

- User stop, notification action, or always-on toggle loss calls
  `nativeStop` on an executor, then closes the PFD, releases the wake lock,
  stops the foreground notification, and stops the service.
- `onRevoke` may run off the main thread. It performs the same idempotent
  cleanup and must not attempt to re-establish the interface.
- Process death or a native crash closes both descriptors with the process;
  Android restores the network automatically. The first slice does not install
  a crash-restart loop. Always-on VPN may start the service again; the service
  reads the persisted config and repeats the establish flow.
- `onStartCommand` returns `START_STICKY` when `isAlwaysOn()` is true so the
  system can restart an always-on service; otherwise it returns
  `START_NOT_STICKY`. A null intent on restart is handled by loading persisted
  state, or by stopping with a user-visible notification if no config exists.

#### 7.3 Foreground service, notification, and wake lock

- The service is a foreground service with an ongoing, low-importance
  notification. The notification has a content intent to the app and a
  disconnect action through an immutable `PendingIntent`; it never contains
  config secrets.
- The manifest declares `android:foregroundServiceType="specialUse"` with the
  `android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE` value `vpn`, and requests
  `FOREGROUND_SERVICE_SPECIAL_USE`. API 34+ start calls pass the matching
  type; older calls omit it.
- `POST_NOTIFICATIONS` is requested on API 33+. If the user denies it, the VPN
  still runs as a foreground service, but the app must explain that the
  notification may be hidden by the system.
- A non-reference-counted `PARTIAL_WAKE_LOCK` named `xudao:vpn` is held only
  while the VPN is established, because a sleeping CPU would stall userspace
  forwarding. It is released on every stop path. It is not acquired for the
  UI, and no `ACQUIRE_CAUSES_WAKEUP` flag is used. The battery tradeoff is
  documented; idle optimization is future work.
- The app does not autostart on boot by itself. Always-on VPN is the supported
  system mechanism, and the service tolerates being started by the system.

#### 7.4 Per-app routing

- Mode ALL: add every app except the xudao package; `addDisallowedApplication`
  is called for xudao itself.
- Mode ALLOWLIST: call `addAllowedApplication` for the user list; the app's own
  package must not be in the list, so it bypasses the VPN by construction.
- Mode DENYLIST: call `addDisallowedApplication` for the user list plus xudao.
- The app validates package names against `PackageManager`; a missing package
  is reported, not silently ignored.
- Changing the mode or list requires a new interface and a VpnService restart.
  The first slice does not request `QUERY_ALL_PACKAGES`; package-picker UX and
  Play policy are follow-ups. The plumbing accepts package names from the app's
  own settings.

### 8. Security

| Area                   | Decision                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Exported components    | The VpnService is `android:exported="false"` and is protected by `BIND_VPN_SERVICE` plus the `android.net.VpnService` intent filter. Receivers and the tile service, if added later, are not exported or are system-bound with a signature permission. The single MAIN/LAUNCHER activity is the only necessarily exported component; it accepts only the launcher intent, performs no privileged operation from untrusted extras, and still requires an in-app user gesture before starting the VPN. |
| VPN service protection | `android.permission.BIND_VPN_SERVICE`; intent filter `android.net.VpnService`; system-only binding.                                                                                                                                                                                                                                                                                                                                                                                                  |
| Backups                | `android:allowBackup="false"` and data-extraction rules exclude config and secret files.                                                                                                                                                                                                                                                                                                                                                                                                             |
| Config files           | App-private storage, mode `0600`, atomic replacement, size limit, regular-file/symlink checks, no external-storage path.                                                                                                                                                                                                                                                                                                                                                                             |
| Secrets                | Proxy passwords and credentials are redacted from logs, events, stats, and errors. No telemetry. No per-packet or per-domain info logging at normal levels.                                                                                                                                                                                                                                                                                                                                          |
| Untrusted config       | Bounded size/depth/alias expansion in `xudao-config`; unknown keys warn; security-sensitive keys fail closed.                                                                                                                                                                                                                                                                                                                                                                                        |
| Untrusted packets      | Bounded parsers; malformed/fragmented/extension-header packets are dropped and counted; no panic on packet input. The netstack packet parser gets a fuzz target.                                                                                                                                                                                                                                                                                                                                     |
| fd ownership           | Kotlin owns the VpnService fd. Rust duplicates it, owns only the duplicate, and never closes or detaches the original. `ParcelFileDescriptor.detachFd()` is forbidden.                                                                                                                                                                                                                                                                                                                               |
| SELinux                | Unprivileged app domain. No root, no eBPF, no raw sockets, no netlink route/`SOCK_DIAG`, no `/proc` scans, no `IP_TRANSPARENT`, no `SO_MARK`. UID lookup uses the API 29+ Binder API only.                                                                                                                                                                                                                                                                                                           |
| seccomp                | No `io_uring`, `bpf`, `perf_event_open`, `ptrace`, or `process_vm_readv`. The first slice uses `poll`, `read`/`write`, `dup`, `pipe2`, sockets, and JNI/Binder calls that the app domain permits.                                                                                                                                                                                                                                                                                                    |
| JNI                    | No dynamic class loading, no shell commands, no untrusted class/method names. Callback exceptions are cleared. String and array arguments are bounded.                                                                                                                                                                                                                                                                                                                                               |
| Native packaging       | No executable data files; native library is loaded from the APK's library directory. Release builds are not debuggable.                                                                                                                                                                                                                                                                                                                                                                              |
| Cleartext              | The app's own Android network security config disables cleartext for platform HTTP stacks. Proxy protocols use Rust sockets under their own documented security policy, not the app's HTTP client.                                                                                                                                                                                                                                                                                                   |

The app requests only `INTERNET`, `WAKE_LOCK`, `FOREGROUND_SERVICE`,
`FOREGROUND_SERVICE_SPECIAL_USE`, and `POST_NOTIFICATIONS`. It does not request
`QUERY_ALL_PACKAGES`, `ACCESS_NETWORK_STATE`, boot receivers, or battery
optimization exemptions in the first slice.

### 9. Build, ABI, and 16 KB compatibility

#### 9.1 Workspace and Gradle changes

- Add `crates/xudao-netstack` and `crates/xudao-android` to the workspace.
- Add `android/` with a Gradle wrapper, `app` module, Kotlin sources, manifest,
  resources, and `jniLibs` output directory.
- `xudao-android` is a `cdylib` with `jni`, `tokio`, `serde_json`, `thiserror`,
  `tracing`, and the xudao crates. `xudao-netstack` uses `smoltcp` 0.12
  (`medium-ip`, `proto-ipv4`, `proto-ipv6`, `socket-tcp`, `std`), tokio
  synchronization/I/O, `thiserror`, `tracing`, and `libc` for the fd/poll
  boundary. `smoltcp` is 0BSD; `jni` and `serde_json` are
  MIT/Apache-2.0; all are allowed by [licensing.md](../licensing.md).
- `xudao-proxy` and `xudao-dns` add `xudao-common` for `SocketProtector`.
  `xudao-config` adds the bounded `allow_network` load option.
- `xudao-datapath` adds `xudao-netstack` for the shared packet helpers. Android
  does not call the Linux nftables/TPROXY/TUN code, but `xudao-core` still
  carries `xudao-datapath` as a transitive dependency until a feature gate
  removes it from Android builds.

#### 9.2 Android settings

- `minSdk` 24 provisional; `compileSdk`/`targetSdk` current stable at
  implementation time. Newer APIs are runtime-guarded; `minSdk` is not raised
  to simplify code.
- `ndkVersion` r27 or newer; arm64-v8a is the primary ABI, x86_64 is required
  for the emulator, and armeabi-v7a is built where practical. The first slice
  may ship arm64-v8a and x86_64 if armeabi-v7a dependencies are unavailable,
  but CI should attempt all three.
- `packaging.jniLibs.useLegacyPackaging = false` and
  `android:extractNativeLibs="false"` so the loader maps the library directly
  from the APK.
- Android Gradle Plugin 8.5.1 or newer for 16 KB page packaging.

#### 9.3 Build commands

These are targets for the implementation; none was run here because Gradle,
the SDK, the NDK, `cargo-ndk`, and a JDK are absent.

```sh
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o android/app/src/main/jniLibs build -p xudao-android --release
./gradlew :app:assembleRelease
./gradlew :app:testDebugUnitTest
./gradlew :app:connectedDebugAndroidTest
```

The Android-target Rust flags include
`-C link-arg=-Wl,-z,max-page-size=16384` (and, where supported,
`-C link-arg=-Wl,-z,common-page-size=16384`) for every Android target. Verify
each produced library with the NDK's `llvm-readelf -l` and require every
`LOAD` segment to have `Align 0x4000` or larger. Verify the packaged APK/AAB
with `zipalign -c -P 16 -v 4` (or the current equivalent) and install it on a
16 KB page-size system image. The library must also load on 4 KB devices;
16 KB compatibility must not be achieved by breaking 4 KB compatibility.

Host quality gates remain `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, and the relevant
tests. CI adds the Android cross-build, Gradle unit tests, an emulator
instrumentation job, and the 16 KB alignment check.

### 10. Phased implementation checklist

#### Phase 0: Scaffolding

- Add workspace members and empty crate skeletons for `xudao-netstack` and
  `xudao-android`.
- Add the Gradle project, application ID placeholder, `minSdk`, NDK/AGP
  versions, ABIs, and `jniLibs` packaging.
- Add CI cross-build and 16 KB alignment scripts.
- Acceptance: host `cargo build -p xudao-netstack` and
  `cargo build -p xudao-android` succeed; `cargo ndk` cross-build and Gradle
  assemble succeed with a stub JNI; `llvm-readelf` reports 16 KB `LOAD`
  alignment. Not run in this environment.

#### Phase 1: fd ownership and JNI skeleton

- Implement `FdTun` duplication, `poll` loop, self-pipe shutdown, and the fake
  packet fd test with `SOCK_SEQPACKET`.
- Implement `NativeBridge.nativeStart`/`nativeStop`/`nativeLastError` with the
  state machine and `catch_unwind`.
- Implement `VpnService` establish/stop, foreground notification, permission
  flow, and `protectFd`.
- Acceptance: instrumentation starts and stops a null engine; the original fd
  remains open after `nativeStop`; only the duplicate is closed; protect is
  called for a test socket; repeated start/stop is clean.

#### Phase 2: Embedded engine, UDP, DNS, and protection

- Add `Engine::start_embedded`, `RunningServer::engine()`, config
  `allow_network=false`, and Android config normalization.
- Implement `xudao-netstack` packet parse/build, UDP flow table, bounded
  channels, and reply synthesis.
- Implement DNS capture for UDP/53 and TCP/53 against the loopback
  `DnsService`, including fake-IP.
- Implement `SocketProtector` and wire it through the proxy dialer and DNS
  resolver.
- Acceptance: host tests cover packet checksums, original destinations,
  malformed/fragmented input, DNS, and protect-failure behavior; emulator
  instrumentation reaches a test HTTP/UDP server through DIRECT and a proxy;
  invalid config leaves the old config running.

#### Phase 3: TCP netstack and stream adaptation

- Implement smoltcp AnyIP/per-SYN exact-destination listeners, flow limits,
  MSS clamp, IPv4/IPv6, and RST behavior.
- Implement `TcpFlow` `AsyncRead`/`AsyncWrite`/`poll_peek`, the dispatcher, and
  the `TrafficHandler`/`sniff` `PeekableStream` refactor.
- Preserve TCP DNS and HTTP/TLS sniffing.
- Acceptance: host handcrafted TCP tests cover SYN/data/FIN/RST, IPv6, flow
  exhaustion, and stop; emulator HTTP and TLS traffic proxies transparently;
  original destinations and rule matches are asserted.

#### Phase 4: Reload, stats, UID, and product hardening

- Wire `nativeUpdateConfig`, in-process reload, and `E_RESTART_REQUIRED` with
  Kotlin VpnService restart.
- Implement `nativeStats` and `onNativeEvent`; add aggregate engine/netstack
  counters without per-flow details.
- Implement the API 29+ JNI UID resolver and `Engine` process-resolver
  injection; API < 29 returns unavailable.
- Implement per-app modes, always-on handling, wake lock, notification actions,
  config file security, manifest hardening, and fuzzing.
- Acceptance: reload/invalid/restart tests pass; UID rules work on API 29+;
  per-app allow/deny works; manifest has no unexpected exported components;
  secrets are absent from logs/stats; the 16 KB check passes on all ABIs.

The ADR remains `proposed` until at least Phase 2 and Phase 3 pass on an
emulator and the 16 KB verification is recorded. Acceptance requires the
device matrix in section 11.

### 11. Test plan

None of these tests was run in this environment. The plan defines what must
pass before this ADR can move to `accepted`.

#### 11.1 Host Rust tests

- `xudao-netstack` unit tests: IPv4/IPv6 TCP/UDP parse and build, checksums,
  original-destination preservation, MSS, fragments, extension headers,
  truncated packets, bad lengths, unknown transports, flow-table limits, and
  stop/restart.
- Fake fd integration: `AF_UNIX`/`SOCK_SEQPACKET` packet endpoint, duplicate
  ownership, `poll` wake/stop, read/write errors, and original fd liveness
  after netstack drop.
- TCP state tests with handcrafted packets: SYN/SYN-ACK/ACK, data both ways,
  FIN half-close, RST, retransmission, timeout, and flow exhaustion.
- Dispatcher tests with in-memory `PeekableStream` and the proxy handler:
  DIRECT, REJECT, proxy selection, fake-IP mapping, sniffing, and reload
  snapshots.
- Fuzz targets for the packet parser and config/JNI string boundaries.
- Allocation and no-lock guard on the steady-state path where the first-slice
  buffer contract permits it; record the inherited `Vec<u8>` UDP allocation
  explicitly.

#### 11.2 Kotlin unit and instrumentation tests

- Unit tests: VPN state machine, error-code mapping, config path validation,
  notification/channel construction, per-app mode validation, and protect
  callback delegation.
- Instrumentation: `VpnService.prepare` flow, `establish`/null result,
  foreground notification, `onRevoke`, start/stop idempotence, PFD close order,
  protect callback for a test socket, API 29+ UID lookup, and 16 KB library
  loading.
- End-to-end instrumentation through the VPN: DNS A/AAAA via UDP and TCP,
  fake-IP, HTTP/TLS through a local proxy, DIRECT and REJECT rules, IPv4 and
  IPv6, UDP echo, per-app allow and deny, invalid config, safe reload, and a
  restart-required reload.
- Failure injection: protect false/throw, closed fd, config unreadable, engine
  start failure, netstack panic boundary, low-memory trim, and repeated
  start/stop.

#### 11.3 Emulator and device matrix

| Target                              | Purpose                                             |
| ----------------------------------- | --------------------------------------------------- |
| API 24, x86 (or armeabi-v7a)        | Provisional minimum; no UID API                     |
| API 29, x86_64                      | `getConnectionOwnerUid`; scoped storage             |
| API 34, x86_64                      | Foreground service type and notification permission |
| API 35/36, arm64 16 KB system image | 16 KB page loading and packaging                    |
| At least one physical arm64 device  | Vendor SELinux, real radio/Wi-Fi, always-on         |

The 16 KB image must report `PAGE_SIZE=16384`, install the release APK, load
`libxudao_android.so`, establish the VPN, and pass the TCP/UDP/DNS smoke tests.
The APK must also install and run on a 4 KB device to prove backward
compatibility.

#### 11.4 Security and cleanup checks

- Dump the manifest and assert the VpnService, receivers, and non-launcher
  components are not exported; assert `BIND_VPN_SERVICE` and the intent filter.
- Dump the APK and assert `allowBackup=false`, no cleartext platform traffic,
  no debuggable release, and 16 KB-aligned native libraries.
- Scan logs, events, stats, and errors for proxy credentials, URLs with
  userinfo, DNS names, and payload bytes.
- Stop/revoke/crash tests: only the Rust duplicate closes; Kotlin's PFD remains
  valid until Kotlin closes it; no thread, task, socket, or wake lock leaks.
- Reload tests: invalid config keeps old behavior; safe changes keep existing
  flows; restart-required changes leave the old engine live until Kotlin
  restarts the VPN.

## Consequences

### Positive

- The first Android slice is unrooted and uses the project's existing engine,
  rules, DNS, tracker, and outbounds instead of a separate proxy stack.
- Kotlin keeps the `VpnService` lifecycle and descriptor ownership; Rust owns
  only duplicated file descriptors and bounded userspace state.
- The fd adapter and smoltcp live in `xudao-netstack`, keeping the Android path
  from calling Linux nftables code and giving future lwIP/gVisor
  implementations one contract to satisfy.
- Original destinations are preserved for TCP, UDP, and DNS; domain rules work
  through fake-IP and sniffing; unsupported packets fail closed.
- The JNI surface, error codes, reload behavior, and socket-protection paths
  are small enough to test independently.

### Negative and limitations

- smoltcp is a bring-up stack. Its TCP feature set and throughput are below
  the production target; no performance or battery claim is made.
- The first slice performs no IP reassembly, no ICMP, no QUIC sniffing, no
  full-cone UDP, and no IPv6 extension-header handling. These are explicit
  drops, not silent misroutes.
- The existing `Vec<u8>` UDP handler contract carries a per-datagram
  allocation. Pooled buffers and a zero-allocation UDP path are follow-ups.
- VpnService restarts for topology changes drop all flows. This is the same
  restart-only boundary as ADR 0007, made visible to the user.
- Remote provider fetching is disabled on Android until a protected fetcher
  exists; only local file providers are available.
- Process name/path and API < 29 UID are unavailable. UID works only on API
  29+ and only when the active VPN is permitted to observe the connection.
- 16 KB compatibility, emulator behavior, device SELinux, and always-on
  behavior are designed but unverified here.
- The Android UI, app ID, package picker, tile, Play packaging, and
  subscription UX remain future work.

### Follow-ups

- Benchmark smoltcp against lwIP and gVisor on representative arm64 traffic;
  write the production-netstack ADR and replace `SmoltcpNetStack` behind the
  same trait if needed.
- Add a protected HTTP fetcher or a protected provider-fetch path, then remove
  the remote-provider restriction.
- Add pooled buffers to the UDP and TCP adapter paths and enable an allocation
  guard.
- Add the API 29+ UID resolver end to end and narrow the load-time metadata
  warnings described in ADR 0008.
- Add QUIC sniffing, IPv6 extension-header handling, ICMP policy, and full-cone
  UDP if product requirements demand them.
- Add the rooted eBPF path through the separate root helper; do not turn the
  main app into root.
- Add the app UI, package picker, quick-settings tile, always-on/lockdown
  validation, and Play packaging.

## Alternatives

- **Vendor lwIP and implement TCP immediately.** lwIP is the architecture's
  recommended production stack, but it needs a vendored C source, a bindings
  layer, a build system, fuzzing, and an NDK environment that does not exist
  here. The first slice uses smoltcp to make the Android lifecycle, fd
  ownership, JNI, protection, and engine integration correct first.
- **Use gVisor immediately.** gVisor has a complete production netstack, but it
  introduces a Go runtime/build dependency, a larger binary, and a different
  unsafe/FFI boundary. It remains an evaluation candidate after benchmarks.
- **Adopt `ipstack`.** It offers the right arbitrary-flow API, but it is
  explicitly unstable, uses unbounded channels and runtime `unwrap()` calls,
  and would move backpressure and panic behavior outside project control. It
  is prior art, not a dependency.
- **Adopt `netstack-smoltcp`.** It validates the per-SYN exact-destination
  pattern, but version 0.2.5 requires Rust 1.91 and brings its own device and
  channel choices. The pattern is small enough to own.
- **Capture UDP and DNS only.** This would avoid a TCP stack, but a VpnService
  that black-holes TCP is not a transparent proxy and would not test the
  engine's primary path.
- **Relay TCP through a local SOCKS listener.** The VpnService still has to
  terminate arbitrary-destination TCP before it can hand bytes to the local
  listener, so it adds a hop and a second lifecycle without removing the
  netstack requirement.
- **Reuse `xudao-datapath::tun` directly.** That module creates
  `/dev/net/tun`, installs nftables state, and handles only UDP. It cannot take
  a pre-created Android fd or provide TCP termination.
- **Raise `minSdk` to 29.** It would simplify UID lookup but violates the
  locked low-`minSdk` policy. The first slice guards the API and degrades.
- **Start with rooted eBPF.** It contradicts the unrooted requirement, requires
  a root helper and SELinux/BTF validation, and is already a separate decision
  in ADR 0010.

## References

- Android `VpnService`: <https://developer.android.com/reference/android/net/VpnService>
- Android VPN developer guide: <https://developer.android.com/develop/connectivity/vpn>
- Android foreground service types: <https://developer.android.com/develop/background-work/services/fgs/service-types>
- Android 16 KB page sizes: <https://developer.android.com/guide/practices/page-sizes>
- `ConnectivityManager.getConnectionOwnerUid`: <https://developer.android.com/reference/android/net/ConnectivityManager>
- WireGuard Android manifest: <https://github.com/WireGuard/wireguard-android/blob/master/tunnel/src/main/AndroidManifest.xml>
- smoltcp 0.12: <https://docs.rs/smoltcp/0.12.0/smoltcp/>
- `netstack-smoltcp`: <https://docs.rs/netstack-smoltcp>
- `ipstack`: <https://docs.rs/ipstack>
- `tun2proxy`: <https://github.com/tun2proxy/tun2proxy>
- mihomo: <https://github.com/MetaCubeX/mihomo>
