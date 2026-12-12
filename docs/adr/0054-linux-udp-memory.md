# 0054. Bound queued memory for Linux transparent UDP

- Status: proposed
- Date: 2026-12-13
- Related: [0040](0040-peak-memory.md), [0048](0048-ebpf-udp-socket.md),
  [0051](0051-linux-admission.md)

## Context

The [TUN relay](../../crates/xudao-datapath/src/tun.rs) also serves
[transparent sockets](../../crates/xudao-datapath/src/tun/socket.rs). At
`f424002`, filling 8,192 ingress queues with 256 datagrams of 1,200 bytes
would retain 2,516,582,400 payload bytes (2.34 GiB). The handler-to-flow
reply channels have the same slot count **before** the shared 1,024-packet
writer. That writer alone can hold nearly 64 MiB at maximum datagram size.
Each hijacked UDP DNS flow also keeps a 65,536-byte receive vector even while
idle (512 MiB across 8,192 sessions). These are capacity estimates. Actual
occupancy and daemon RSS depend on the workload and allocator.

## Decision

Give each Linux daemon `Engine` two independent budgets outside the reloadable
`EngineState`. Share them across both address families, local and forwarded
traffic, captured DNS and either UDP backend, including fallback. Keep the
8,192-flow limit, both 256-packet channels per flow, the 1,024-packet writer,
the 60-second idle timeout and existing datagram limits. Add no configuration.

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

The 48 MiB ceiling covers reservations and queued payload storage, including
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

## Implementation plan

1. In [proxy UDP plumbing](../../crates/xudao-proxy/src/udp.rs), implement a
   non-cloneable `Queued<T>` holding the payload and an inline guard. Reserve
   with a relaxed `AtomicUsize` compare-exchange loop, rejecting overflow or
   a sum above the limit. Only a successful reservation creates a guard with
   `Arc<Budget>` and the charged size. Its `Drop` subtracts exactly once.
   Consuming the envelope releases the guard and returns the payload. Moving
   it preserves the charge. No extra packet allocation, lock or waiter is
   needed. The existing flow-table mutex stays out of byte accounting.
2. Add a Linux-only `queued_udp(self: Arc<Self>)` method to
   [`TrafficHandler`](../../crates/xudao-proxy/src/inbound.rs) returning
   `Option<Arc<dyn QueuedUdpHandler>>`, defaulting to `None`. Define the
   extension in `xudao-proxy` with budget access and a flow method taking
   `UdpFlow`, `InboundType`, a receiver of `Queued<Box<[u8]>>` and a sender
   of `Queued<Vec<u8>>`. [`Engine`](../../crates/xudao-core/src/engine.rs)
   returns `Some(self)` and pins the usual snapshot. Use plain and charged
   channel variants with inherent async methods to share `EngineState` routing
   and `run_with_first_packet` logic without boxing per-packet futures.
   Preserve existing public methods, `UdpSession`, Android and SOCKS inbounds.
   Select once in `UdpRelay::new`. Legacy handlers keep their plain per-flow
   channels outside the byte guarantee. Give that relay local budgets for
   captured DNS and the writer, charging plain replies at writer handoff.
3. In `UdpRelay::dispatch`, require a byte reservation and a successful
   `try_reserve` before copying. Drop either reservation if the other fails.
   For a new key, obtain bytes before creating any channel or table entry and
   enqueue the first packet before spawning.
   Copy once into an exact-sized `Box<[u8]>` and convert it to `Vec<u8>` on
   dequeue without reallocating. Release before sniffing, dialing or sending.
   Replay a sniffed packet first, exactly once, without another reservation.
4. In the charged relay, reserve reply capacity as soon as `UdpSession::recv`
   yields a valid vector. Move the envelope through the existing awaited
   per-flow send, so even a pending send is charged. In both the normal and
   final drain of `spawn_flow`, move it with the original `FlowKey` through
   `writer.try_send` with the same guard. Both writers release the guard
   immediately on receive, before encoding or waiting for I/O.
5. On byte exhaustion or a full nonblocking queue, drop only the arriving
   datagram. Never wait for bytes, evict a flow or change routes. Drop failed
   sends including returned items. On failure, timeout, API close or
   cancellation, drop pending futures and receivers with their buffered items.
   Create a table entry guard before spawning and move it into the task so
   even abort before first poll removes the sender. Keep `writer.closed()`
   shutdown. Stop producers and drop all endpoints on teardown so a send
   racing closure cannot strand a charge. Never reset a budget on reload.
6. Remove `DnsForwardSession::buffer`. Expose a narrow connected-socket helper
   around `recv_datagram(socket, None, ...)` in `xudao-proxy`. Borrow ADR 0040's
   65,535-byte thread-local scratch for one poll, return an owned reply and use
   the same charged relay. Keep peer filtering, the bypass mark and original
   reply tuple. The embedded DNS listener retains its own admission limits.

## Observability and validation

Expose `udpQueues` alongside `tcpAdmission` in the authenticated Linux
[`/connections` snapshot](../../crates/xudao-api/src/live.rs). For each budget
report `limitBytes`, `chargedBytes`, `peakBytes` and cumulative `byteDrops`.
Count flow-table, ingress-slot and writer-slot exhaustion separately from byte
refusals and channel closure. Sample atomics independently, retain counters
across reloads and avoid per-packet logging. Document the fields and limits in
English and `zh-CN` with the implementation.

- Use tiny test budgets and stalled consumers. Check exact fit, one byte over,
  overflow, empty payloads, excess vector capacity, concurrent flows and reuse
  after one receive. Check no copy or new flow on refusal, independent limits,
  both reply drains and no double charge at writer handoff.
- Cancel before first poll, during sniff/dial/send and with buffered replies.
  Exercise closed/full queues, failed setup, idle timeout, API close and writer
  failure. After teardown require zero charged bytes and no stale entries.
  Verify legacy handlers, first-packet order, DNS scratch reuse and large replies.
- Run format, Clippy and affected crate tests. In Linux 6.18+ namespaces cover
  [hybrid](../../tests/netns/udp_hybrid.sh) and [socket](../../tests/netns/ebpf_udp_socket.py)
  capture, IPv4/IPv6, forwarded DNS, original endpoints, reload under load,
  loss under pressure and recovery after drain. Check the authenticated counters.
- Compare release builds against `f424002` in at least three paired runs on
  the same host, MTU, worker count and offered load. Verify the captured path
  and echoed sequences for one and 4,096 flows, 64- and 1,200-byte bursts,
  plus idle forwarded DNS sessions. Record delivered packets/s, loss, p99 RTT,
  CPU per delivery, allocations, queue peaks and drops, idle/peak RSS and RSS
  after expiry. Follow the [performance methodology](../engineering.md#14-performance-methodology)
  and explain regressions above 5%.
