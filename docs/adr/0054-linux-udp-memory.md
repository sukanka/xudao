# 0054. Bound queued memory for Linux transparent UDP

- Status: accepted
- Date: 2026-12-13
- Related: [0040](0040-peak-memory.md), [0048](0048-ebpf-udp-socket.md),
  [0051](0051-linux-admission.md)

## Context

The [TUN relay](../../crates/xudao-datapath/src/tun.rs) also serves
[transparent sockets](../../crates/xudao-datapath/src/tun/socket.rs). At
`f424002`, filling 8,192 ingress queues with 256 datagrams of 1,200 bytes
would retain 2,516,582,400 payload bytes (2.34 GiB). The handler-to-flow
reply channels had the same slot count **before** the shared 1,024-packet
writer. That writer alone could hold nearly 64 MiB at maximum datagram size.
Each hijacked UDP DNS flow also kept a 65,536-byte receive vector even while
idle (512 MiB across 8,192 sessions). These are capacity estimates. Actual
occupancy and daemon RSS depend on the workload and allocator.

## Decision

Keep one `UdpQueues` per Linux daemon [`Engine`](../../crates/xudao-core/src/engine.rs),
outside the reloadable `EngineState`. Share two independent budgets across both
address families, local and forwarded traffic, captured DNS and either UDP
backend, including fallback. Retain the 8,192-flow limit, both 256-packet
channels per flow, the 1,024-packet writer, the 60-second idle timeout and
existing datagram limits. The byte limits are fixed.

| Budget  |  Limit | Charge per datagram           | Release on successful receive         |
| ------- | -----: | ----------------------------- | ------------------------------------- |
| Ingress | 32 MiB | `max(64, payload.len())`      | First dequeue by the sniffer or relay |
| Replies | 16 MiB | `max(64, payload.capacity())` | Dequeue by the TUN or socket writer   |

At 1,200 bytes with exact-sized buffers, ingress can hold three packets per
flow at full population (28.125 MiB). Replies can hold one per flow plus a
full writer (10.55 MiB). Separate limits let replies drain under ingress
pressure. The 64-byte minimum bounds even empty datagrams to 524,288 ingress
and 262,144 reply reservations. These are shared ceilings with no preallocation
or per-flow guarantee. A burst can still crowd out other flows, including DNS.

The 48 MiB ceiling bounds charged storage only, including pending reply sends,
reply vector spare capacity and transfers between queues. It excludes channel
blocks, inline guards, allocator overhead, flow tables, tasks, sockets, kernel
buffers, protocol state, receive and encoding scratch, and payloads outside
the queues. In particular, a sniffed first packet or pending outbound send can
still retain a dequeued payload per flow. A session allocates its reply before
admission. Measure these costs separately from queue occupancy.

A plain `mpsc::Receiver<Vec<u8>>` gives the sender no callback when a packet
leaves the queue. Free slots cannot tell us how many bytes were released.
Carry the reservation with each packet so cancellation needs no second queue
or cleanup scan.

## Queue ownership

[`Queued<T>`](../../crates/xudao-proxy/src/udp/queues.rs) owns the payload and
one non-cloneable inline guard. A relaxed atomic compare-exchange reserves
bytes unless the sum overflows or exceeds the limit. Moving the packet keeps
its charge. Consuming or dropping it releases the bytes exactly once, without
an extra allocation, lock or waiter for accounting.

`UdpRelay::new` calls the Linux-only [`TrafficHandler::queued_udp`](../../crates/xudao-proxy/src/inbound.rs)
once. The daemon's `Engine` implements `QueuedUdpHandler`, supplies the shared
budgets and selects the routing snapshot once per flow. The plain and charged
variants of `InboundPackets` and `OutboundReplies` share
[`run_queued`](../../crates/xudao-proxy/src/udp.rs) and preserve the existing
`UdpSession` and first-packet behavior. Android and SOCKS inbounds keep plain
channels. For handlers using the default `None`, per-flow channels remain
outside the byte limits. The relay then uses local budgets for captured DNS
and the writer, charging plain replies at writer handoff.

- On **ingress**, `FlowEntry::enqueue` reserves a slot, then bytes, before
  copying into an exact-sized `Box<[u8]>`. `UdpRelay::admit` keeps a spare empty
  channel for new keys. Only a successful first enqueue replaces that channel,
  registers the flow and allows a task to start. Dequeue reuses the allocation
  as a `Vec<u8>`. A sniffed packet is replayed first, once, without recharging.
- For **replies**, the relay charges the full capacity of each valid vector
  from `UdpSession::recv` before waiting for a per-flow slot. The normal and
  final drains of `ActiveFlow::drive` move the same guard with the original `FlowKey`
  through `writer.try_send`. `WriterReplies::recv` releases the charge before
  either writer encodes the reply or waits for I/O.
- Under **pressure**, a byte refusal or a full nonblocking queue drops only
  the arriving datagram. No flow is evicted or rerouted. Failed
  sends, dropped futures and discarded queues release their own reservations.
  `ActiveFlow` owns the registration before spawn, so even an abort before
  first poll removes the sender. Replies already handed to the writer stay
  charged until dequeued or discarded. Reader and writer stop each other on
  exit, and `writer.closed()` stops producers.
- For **captured DNS**, `DnsForwardSession` calls `recv_connected` to borrow the
  65,535-byte thread-local scratch for one poll and return an owned reply.
  Connected peer filtering, the bypass mark and original reply tuple remain
  intact. The DNS listener retains its own [admission limits](0051-linux-admission.md).

## Observability and validation

The Linux [controller](../../crates/xudao-api/src/live.rs) includes `udpQueues`
alongside `tcpAdmission` in every HTTP and WebSocket
[`/connections` snapshot](../config.md#58-control-api-compatibility), even when
idle. Both objects use the endpoint's access controls.

`ingress` and `replies` each report `limitBytes`, `chargedBytes`, `peakBytes`
and cumulative `byteDrops`. `flowDrops`, `ingressSlotDrops` and
`writerSlotDrops` count table and queue exhaustion
separately. Channel closure does not count as pressure. The controller samples
fields independently. Reservations, peaks and counters survive reloads.

[Engine tests](../../crates/xudao-core/src/engine/tests/udp_queues.rs) cover
reload and cancellation. [Controller tests](../../crates/xudao-api/src/live/tests.rs)
check idle values, HTTP and WebSocket snapshots and access controls. The
[pressure fixture](../../tests/netns/linux_udp_capacity.py) requires these
fields unless `--baseline` is set for an older build.

[Budget tests](../../crates/xudao-proxy/src/udp/queues.rs) check exact fit,
overflow, minimum charges, spare capacity and concurrent reservations.
[Proxy tests](../../crates/xudao-proxy/src/udp/queued_tests.rs) cover first-packet
order, stalled sends, cancellation and reuse. [Datapath tests](../../crates/xudao-datapath/src/tun/tests/relay.rs)
cover refusals, plain handlers, captured DNS, both reply drains, cancellation
before first poll and writer shutdown. In [Linux namespaces](../engineering.md#opt-in-linux-tests),
check both backends, IPv4/IPv6, forwarded DNS, original endpoints, authenticated
counters, reload under pressure and recovery to zero charged bytes.

## Pending measurements

Compare release builds against `f424002` in at least three paired runs on the
same host, MTU, worker count and offered load. Verify the captured path and
echoed sequences for one and 4,096 flows, 64- and 1,200-byte bursts, plus idle
forwarded DNS sessions. Record delivered packets/s, loss, p99 RTT, CPU per
delivery, allocations, queue peaks and drops, idle/peak RSS and RSS after
expiry. Follow the [performance methodology](../engineering.md#14-performance-methodology)
and explain regressions above 5%.
