# Android UDP and DNS packet path

The service packet path has passed Linux host tests. Android device qualification
is pending.

`xudao-android` contains the UDP half of the unrooted `VpnService` datapath
described in [ADR 0011](adr/0011-android-vpnservice.md), sections 3.3 and 3.5.
It takes the borrowed TUN descriptor from
[TUN packet I/O](android-native.md), parses raw IPv4/IPv6 UDP, dispatches
bounded flows to a [`TrafficHandler`](../crates/xudao-proxy/src/inbound.rs), and
writes the reply back with the original destination as the source.

Linux host tests drive the dispatcher through its Rust API with an injected
handler. The Kotlin service preflights the profile before TUN creation and
uses the JNI owner to run the shared TCP/UDP/DNS forwarder.
[Packet forwarder](android-forwarder.md) · [Service library](android-service.md) · [Native TUN support](android-native.md) · [Socket protection](android-socket-protection.md)

## 1. Modules

| Module | Contents |
| --- | --- |
| [`src/ip.rs`](../crates/xudao-android/src/ip.rs) | Strict raw IP/UDP parsing and reply encoding into a reusable buffer. |
| [`src/udp.rs`](../crates/xudao-android/src/udp.rs) | `UdpPacketEngine`: reader thread, writer thread, one supervisor task, flow limits, counters, DNS forwarding, cancellation. |
| [`tests/udp_engine.rs`](../crates/xudao-android/tests/udp_engine.rs) | Host tests over an `AF_UNIX/SOCK_SEQPACKET` endpoint and a real loopback `DnsService`. |
| [`tests/udp_netns.rs`](../crates/xudao-android/tests/udp_netns.rs) | Ignored end-to-end test over a real TUN device in a disposable network namespace. |

### Why the codec is standalone

The Linux TUN datapath keeps a private, more permissive parser in
`crates/xudao-datapath/src/tun.rs`: it tolerates bytes after the IP total length
and accepts IPv4 options. Android framing needs the opposite default, and the
Linux helpers are not public. Sharing would loosen these checks or change Linux
behavior, so the codec lives beside `FdTun` and reimplements the proven
ones-complement fold. No new crate and no ownership change are involved.

## 2. Ingress rules

One `read` from the descriptor is one IP packet. Anything else is a typed
`UdpPacketError` and a counter, never a silent accept:

| Input | Result |
| --- | --- |
| IPv4/IPv6 UDP, lengths consistent with the buffer | Served |
| IPv4 UDP with a zero checksum | Served (zero means "not computed" on IPv4) |
| IPv6 UDP with a zero checksum | `Malformed::UdpChecksum` |
| Bad IPv4 header checksum or bad UDP checksum | `Malformed` |
| Truncated header, IP/UDP length mismatch, trailing bytes | `Malformed` |
| Source or destination port zero | `Malformed` |
| IPv4 reserved flag set | `Malformed::ReservedFlag` |
| TCP, ICMP, other transports | `Unsupported::NotUdp` |
| IPv4 fragment (MF or offset), IPv4 options | `Unsupported::Fragment`, `Unsupported::Ipv4Options` |
| IPv6 extension headers or any non-UDP next header | `Unsupported::ExtensionHeader` |
| Packet longer than the MTU | `TooLarge` |
| One read longer than the reader's `mtu + 1` buffer | `PacketRead::Oversized` |

Replies set TTL/hop limit 64 and the IPv4 don't-fragment bit. A computed UDP
checksum of zero is encoded as `0xffff`, because zero would mean "no checksum"
on IPv4 and is invalid on IPv6. A reply larger than the MTU is dropped and
counted instead of being fragmented.

The configured MTU must be between 28 (an IPv4 plus UDP header) and the current
packet limit.

## 3. Threads, supervisor, and limits

The engine runs three pieces of work:

1. A dedicated OS reader thread polls the packet fd, validates one packet, and
   reserves a bounded ingress slot with `try_reserve` **before** it copies the
   payload into the `Vec<u8>` that `TrafficHandler::handle_udp` requires. A full
   queue drops the datagram without allocating.
2. One Tokio supervisor task on the caller's runtime owns the
   `HashMap<FlowKey, row>` of live flows and a `JoinSet` of handler tasks. It is
   the only writer of flow state, so the per-datagram path takes no lock. Each
   row stores the task's `AbortHandle` (whose `Id` identifies it), the bounded
   packet sender, and an atomic last-activity tick. A task that ends or panics
   is matched back by task id, so it can neither leak a flow nor remove another
   one.
3. A dedicated OS writer thread receives `(original key, payload)` from a
   bounded queue and is the only place that builds packets, reusing one scratch
   buffer. Reply construction allocates nothing once that buffer is warm.

A flow is keyed by `(client, original_destination)` and owns two bounded Tokio
channels: client payloads to the handler and handler replies back to the writer
queue. The engine passes the original destination as `flow.target` and
`ConnectionMeta::client_remote`, the client as `ConnectionMeta::source`, and the
caller-supplied inbound name and port. A registered Android UID resolver can
supply `ConnectionMeta::process` on admission. [Connection owner UID](android-owner-uid.md)

| Limit | Default | Effect |
| --- | --- | --- |
| `max_flows` | 1024 | New flows beyond the cap are dropped and counted. |
| `flow_queue` | 16 | Client payloads buffered per flow; a full queue drops datagrams. |
| `reply_queue` | 16 | Handler replies buffered per flow; a full queue applies async backpressure. |
| `write_queue` | 128 | Replies waiting for the writer thread; a full queue drops replies. |
| `ingress_queue` | 256 | Validated datagrams waiting for the supervisor; a full queue drops reads. |
| `new_flows_per_second` | 512 | One-second admission window for new flows. |
| `idle_timeout` | 60 s | Flows without accepted ingress or reply activity expire. |

Every value is validated against a finite upper bound (65536 flows or new
flows per second, 8192 per queue, 24 hours) before any channel or task exists,
so an invalid limit cannot panic Tokio or reserve excessive state. `UdpLimits`
never reads from the network.

Last activity is updated only when a datagram is accepted into a flow or a reply
is accepted into the writer queue. The supervisor sweeps idle flows on its own
Tokio timer, which is polled ahead of a continuously ready ingress queue, so
expiry does not depend on the writer draining or on ingress ever going quiet: a
writer blocked on a full socket cannot keep a flow alive. Sweeping aborts the
handler task and keeps the flow slot counted in `retiring` until that task's
join completes, which bounds the number of aborted-but-unfinished tasks. The
same tuple can be reopened immediately after the row is removed.

Counters (`UdpStats`) are monotonic atomics: ingress, forwarded, and egress
counts; oversized reads; drops for unsupported, malformed, MTU, flow limit,
admission, per-flow queue, ingress queue, reply queue, and post-shutdown; flows
opened, closed, idle, and failed; and handler/DNS error counts.
`UdpPacketEngine::stats()` returns a plain snapshot for `nativeStats`. Terminal
failures (`FlowFailure::Unsupported`, `Handler`, `Dns`) are also reported to an
injected `FailureObserver`, so an unsupported handler surfaces as a typed status
rather than only a counter - and never as a fabricated reply.

Errors are classified truthfully: an explicit `ProxyError::Unsupported` is an
unsupported flow, any other handler error (including a timeout, because the
supervisor owns idle detection) is a handler error, a panicking task is a
handler error, and a closed reply channel is not a success. A handler may drop
its reply sender before returning an error; the task keeps polling the handler,
then closes the reply channel and drains only the replies already queued, so a
cloned sender cannot extend the drain.

## 4. DNS forwarding

UDP/53 forwarding is opt-in and disabled by default. With it enabled, every UDP
flow whose original destination port is 53 is relayed to a loopback
`DnsService` listener instead of the handler; with it disabled, port 53 follows
the normal rule path, matching ADR 0011 section 3.3.

```rust
pub trait DnsSocketFactory: Send + Sync {
    /// Create a connected UDP socket to `target`. Android implementations must
    /// protect the socket here, before binding, connecting, or sending.
    fn connect(&self, target: SocketAddr) -> io::Result<std::net::UdpSocket>;
}

pub struct DnsForwarding {
    pub listen: SocketAddr,
    pub factory: Arc<dyn DnsSocketFactory>,
}
```

The factory contract is protect-before-bind/connect/use: this trait cannot
verify protection, so the Android implementation owns that step. `listen` must
be loopback with a non-zero port; an unspecified address is normalized to
loopback of the same family, as the Linux TUN does. The engine rejects any other
address at startup and rejects a factory socket whose `peer_addr` is not the
requested listener. Socket creation, connection, and relay failures are counted
as DNS errors. Replies keep the original destination (`8.8.8.8:53`) as the
source, so fake-IP mapping and the existing DNS policy are unchanged.

## 5. Cancellation and lifecycle

`UdpPacketEngine::start` borrows the caller's descriptor only for
`F_DUPFD_CLOEXEC`; the caller keeps ownership, flags, and the requirement that
the fd is nonblocking and carries raw IP packets. The engine never closes the
original.

One small latch holds the existing `StopHandle` and an atomic stopped flag. The
first cause wins; dropping the handle wakes both blocking `poll` calls,
including a write that is waiting for a full socket, and a Tokio `Notify` wakes
the supervisor as the first biased `select!` branch. A stop, EOF, or fault
therefore ends the supervisor immediately: queued ingress is dropped, no new
flow is admitted, and the hot paths only read an atomic instead of taking the
latch mutex. `Drop` closes the latch and joins both OS threads, so the duplicate
and its threads are released even if no runtime is currently polled; it then
aborts the supervisor task.

`UdpPacketEngine::stop().await` closes the latch, joins both threads on the
blocking pool, and then awaits the supervisor, which aborts every remaining
flow and awaits every task join before it returns. No task is detached, no flow
is admitted after shutdown, and nothing survives the call. A flow is only ever
inserted and spawned by the single supervisor, so there is no
inserted-before-attached race.

## 6. Tests

```sh
cargo fmt --all -- --check
cargo clippy -p xudao-android --all-targets -- -D warnings
cargo test -p xudao-android
cargo test -p xudao-android --tests -- --ignored
```

The host suite covers IPv4 and IPv6 tuple preservation and `ConnectionMeta`,
unsupported and malformed packets (no reply, counted), a handler without UDP
(typed failure, no reply), a handler that closes its replies and then fails, a
panicking handler that releases its flow, flow and admission limits, a full
per-flow queue, a full reply queue with a saturated socket followed by a prompt
stop, idle expiry and reopening of the same tuple, idle expiry while the writer
is blocked on a saturated socket, EOF teardown, an oversized read, original
descriptor ownership after stop, duplicate release on drop, MTU and DNS
validation, DNS forwarding through a real `DnsService` with a mock upstream, and
a failing DNS factory. The ignored namespace tests send a datagram from a kernel
UDP socket through a real TUN, expect the echoed reply with the original
destination as its source, and check the counters. They need `/dev/net/tun`,
`unshare --user --map-root-user --net`, `ip`, and `timeout`; `ethtool` is used
when present to turn off checksum offload.

## 7. Prerequisites to enable this on a device

- The service starts the shared Rust forwarder through JNI. The forwarder loads
  the private profile, uses `RunningServer::engine()` for ordinary UDP flows
  and sends captured DNS to the bound listener in `RunningServer::addresses()`.
  [Private VPN configuration](android-private-config.md) · [Embedded lifecycle](android-native.md#embedded-core-lifecycle)
- Kotlin lends the nonblocking raw-IP descriptor from `VpnService.Builder.establish()`
  and owns its original `ParcelFileDescriptor`. Rust owns one duplicate. On stop
  the service requests native shutdown before releasing its callbacks and original
  descriptor. The native owner handles a worker that exceeds the join deadline.
  [Service teardown](android-service.md#management-and-teardown)
- Eligible proxy and resolver sockets call the registered protector before
  bind or connect. The embedding supplies a `DnsSocketFactory` with the same
  guarantee for loopback DNS forwarding. In host tests, callback refusal or
  revocation reports a DNS flow failure and sends no datagram. [Protection limits](android-socket-protection.md#socket-paths)
- **Routing and MTU.** A VPN routes by selected apps and IP prefixes.
  `VpnService.Builder` must add the UDP routes for both IPv4 and IPv6 and
  advertise the same MTU given to `start`; a mismatch shows up as `TooLarge`
  drops. A UDP-only development build needs controlled routed apps and
  prefixes, and a production route set must handle all traffic it captures.
- The standalone UDP dispatcher drops TCP, ICMP, fragments, and IPv6 extension
  headers. The unified forwarder sends raw IPv4 and IPv6 TCP packets to the
  TCP adapter and UDP packets to the dispatcher. [Packet forwarder](android-forwarder.md) · [TCP adapter](android-tcp.md)
- Protected mode blocks remote provider downloads. Use local provider data.
- Build the three JNI libraries for Android 14 (API 34). CI checks the APK
  signature and 16 KB ELF and ZIP alignment. Traffic smoke and service
  instrumentation tests run only on the API 34 x86_64 emulator. Loading and
  instrumentation on a 16 KB page system still need separate validation.
  [Build and verification](android-native.md#build-and-verify)

**Historical verification.** The three earlier API 24 shared libraries passed
the 16 KB ELF alignment check. That result applies to those builds only.

Simplified Chinese translation pending.
