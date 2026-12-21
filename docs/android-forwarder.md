# Android VPN packet forwarder

`xudao_android::AndroidForwarder` runs the embedded proxy and DNS service over one nonblocking raw-IP TUN from `VpnService`. It accepts IPv4 and IPv6 TCP and UDP. The management interface is synchronous and owns its worker thread and Tokio runtime. The Kotlin VPN service starts it through the generation-scoped JNI owner. [Host app entry and teardown](android-service.md) · [ADR 0011](adr/0011-android-vpnservice.md)

## Rust interface for JNI

```rust
impl AndroidForwarder {
    pub fn start(
        private_dir: &Path, path: &Path, packet: BorrowedFd<'_>, mtu: i32,
        options: ForwarderOptions,
    ) -> Result<Self, ForwarderError>;
    pub fn reload(&mut self, path: &Path) -> Result<(), ForwarderError>;
    pub fn stats(&self) -> Result<ForwarderStats, ForwarderError>;
    pub fn dns_listener(&self) -> Option<SocketAddr>;
    pub fn termination(&self) -> watch::Receiver<Option<Result<ForwarderReport, ForwarderError>>>;
    pub fn stop(&mut self) -> Result<ForwarderReport, ForwarderError>;
}
```

Keep one handle in the serialized service owner. Register the socket protector and optional owner-UID callback before constructing `ForwarderOptions::default()` on Android. The UID registration carries the exact IPv4 and IPv6 host addresses assigned by the builder. Linux embedders supply `OutboundSockets::protected(slot)` in `ForwarderOptions::sockets` and can pass `OwnerUidRegistry::current()` in `owner_uid`. Start requires an active mandatory socket policy. [Socket protection](android-socket-protection.md) · [Owner UID](android-owner-uid.md)

- **Start** on the service executor with the independently trusted app-private directory, absolute configuration path, borrowed PFD and the established MTU (1280–65535). Kotlin keeps its PFD open with `O_NONBLOCK` set and reserves packet I/O for the worker. Rust loads the operator's TOML or mihomo YAML offline, normalizes the VPN topology, builds the routing snapshot and validates the limits before `F_DUPFD_CLOEXEC`. Start acknowledges registration of the duplicate, stop pipe, dispatchers and configured DNS listener. A startup error releases the worker's resources. [Private configuration](android-private-config.md)
- **Reload** uses the directory descriptor opened at startup and the established MTU. Replacing the directory at its original path cannot redirect profile or provider reads. The loader checks directory permissions on each open. Success acknowledges publication by `RunningServer::reload`. A rejected profile leaves existing forwarding active. Code 7 requests a service restart for a topology change. The bound DNS port stays stable across an in-process reload.
- **Observe** `termination()` independently of the service executor. Check the current watch value, then await `changed()` for completion. `ForwarderReport` contains the first terminal reason and final counters. `Stopped` maps to 0 and descriptor EOF or fault maps to 5. `ForwarderError::code()` and its English display message are suitable for JNI. `stats()` snapshots TCP admissions/drops, UDP flow and queue counts, packet counts, oversized reads and unhandled headers. All fields are aggregate numbers.
- **Stop** closes the Rust stop-pipe writer, wakes the packet loop, releases the duplicate, cancels and joins the TCP/UDP flow tasks, retires the embedded services and joins the worker. A repeated stop returns the final result. Keep the handle if the five-second join deadline returns code 12 so the service can observe completion or retry the join. Kotlin owns closing the original PFD and revoking its callback registrations. At the JNI boundary, a start while a handle is running maps to code 3 and stop with an empty handle slot succeeds.

## Packet and socket ownership

The worker registers the TUN duplicate and the read end of the stop pipe with Tokio. One loop calls `read` and `write` on the packet fd. Its reusable ingress buffer has one extra byte to detect oversize packets. The IP version and transport byte select the existing checked UDP parser or smoltcp TCP adapter. Fragments, unsupported headers and malformed packets contribute to drop counters.

Smoltcp owns the intercepted TCP endpoints and supplies the original destination as the source of its replies. On a full TCP reply queue the pump holds the current input, pauses reads and retries those exact bytes after a successful TCP write. UDP admission, per-flow queues, reply drops and idle expiry use the UDP supervisor. The writer alternates between ready TCP and UDP packets. Writability, ingress, stream notifications, stack deadlines and cancellation can each wake the loop. [TCP adapter](android-tcp.md) · [UDP flow limits](android-udp.md)

Ordinary flows reach `RunningServer::engine()` with inbound `vpn`, the client endpoint and the original remote endpoint. Owner attribution is attempted once per eligible handler flow. TCP peeking and first-datagram UDP sniffing run through the configured core sniffer. The core's resolver and fake-IP mapping belong to the running configuration.

With `dns.enable`, every UDP/53 and TCP/53 destination uses the actual ephemeral loopback address bound by the embedded DNS service. UDP replies reverse the intercepted tuple. TCP relays the byte stream, including its two-byte DNS length prefix, through the original smoltcp endpoints. With DNS disabled, port 53 follows the ordinary routing rules. Both loopback dials, resolver upstreams, DNS bootstrap and regular outbounds use the required protection policy before bind or connect. Refusal or revocation during approval closes the new socket before it can connect. Optional SSH uses the protected TCP dialer with pinned host keys. Hysteria2 uses a protected UDP socket for every new QUIC connection and reuses it across port hops. TUIC v5 uses one protected UDP socket per peer address attempt for both TCP and UDP relays. A protection failure stops retries. [Socket protection](android-socket-protection.md#socket-paths)

## Host fixtures

The local packet-socket tests and the opt-in dual-stack TUN fixture call `AndroidForwarder::start` with an operator profile. The namespace test requires Linux user and network namespaces, `/dev/net/tun`, `unshare`, `ip` and `timeout`. Run the fixtures serially on a build host.

```sh
cargo test --locked -j 1 -p xudao-android --test forwarder -- --test-threads=1
cargo test --locked -j 1 -p xudao-android --test forwarder -- --ignored --test-threads=1
cargo test --locked -j 1 -p xudao-android --features ssh --test forwarder -- --test-threads=1
```

Simplified Chinese translation pending.
