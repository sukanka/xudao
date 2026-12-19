# Android userspace TCP bring-up

`xudao-netstack` uses smoltcp 0.12 to terminate IPv4 and IPv6 TCP from raw IP
packets. The Android `TcpAdapter` delivers established connections to
`TrafficHandler::handle_tcp`. The target and `client_remote` are the original
destination, `source` is the client endpoint, and the inbound is `vpn`.
Smoltcp generates replies with the original destination as their source. The
stream supports independent read and write shutdown. The proxy exposes
`sniff::sniff_tcp` for a shared Tokio socket reference and `sniff::sniff_stream`
for a mutable `PeekableStream`. Both leave inspected bytes available for the
relay. Android's service-scoped UID resolver can look up the exact tuple
once per established connection. [ADR 0011 §3.2](adr/0011-android-vpnservice.md#32-tcp) · [UID lookup](android-owner-uid.md)

## Packet pump integration

`AndroidForwarder` supplies the embedded engine to `TcpAdapter::new`. Its shared
pump passes raw TCP packets from the TUN duplicate to `TcpAdapter::receive`. Drive `poll` after input, after a `ready` wake, and
after draining egress. Send `packet()` through the shared writer and call
`consume_packet()` only after the writer accepts it. If `receive` reports
`Backpressured`, retain that input in the pump's bounded storage and retry it
after draining egress. Continue polling the adapter for timers and stream
activity when the packet writer has space. On stop, stop ingress, cancel and
join the pump's descriptor workers, and await `TcpAdapter::stop` to join
remaining handler tasks. [Descriptor ownership](android-native.md)

By default, one adapter allows 256 socket rows and 128 admissions in a rolling
second. An Android private profile can set `general.max_tcp_connections` or
`max-tcp-connections` from 1 through 1024 to override the live-flow cap. Values
above 1024 fail validation, and changing the effective cap requires a restart.
The new-flow rate and timeouts remain 128 per second, 10 seconds for the
handshake, and 120 seconds for idle established sockets. Each socket has 16 KiB
receive and transmit buffers. Each stream bridge has 16 KiB per direction and a
16 KiB receive reserve for draining on close. The egress queue holds 32 MTU-sized
packets. Congestion in the handler's receive direction leaves bytes in the TCP
receive buffer, so smoltcp advertises the available window. TCP checksums, IPv4
header checksums and exact packet lengths are verified. Fragments, IPv6
extension headers, and unsupported transports are dropped. Valid unmatched TCP
input follows smoltcp reset handling, including rejection at the flow and
admission caps. A task error resets its connection. Stop cancels local flows and
discards remaining egress.

With embedded DNS enabled, the forwarder relays TCP/53 to the local DNS listener
through a protected socket, preserving DNS length framing. With DNS disabled,
TCP/53 follows ordinary routing. The Kotlin service starts the forwarder through
JNI. Dual-stack forwarding has been exercised with kernel clients on Linux.
Android device qualification is pending. [Packet forwarder](android-forwarder.md) · [VPN service library](android-service.md)

## Validation

Run these commands serially from the workspace root. The ignored fixture
requires Linux with `/dev/net/tun`, user and network namespaces, `unshare`,
`ip`, and `timeout`. Kernel TCP clients connect through a dual-stack TUN. The
fixture checks the original tuple and UID lookup, then the embedded core uses
the sniffed HTTP host and UID to select DIRECT. A loopback server checks the
request bytes and observes both client half-close and cancellation on stop. The
host tests also check private-profile TCP limit mapping, the 1024-flow boundary,
and restart behavior for an effective limit change.

```sh
cargo fmt --all -- --check
cargo clippy --locked -p xudao-netstack -p xudao-android --all-targets -- -D warnings
cargo test --locked -p xudao-netstack -p xudao-android -- --test-threads=1
cargo test --locked -p xudao-android --test tcp_netns -- --ignored --test-threads=1
```
