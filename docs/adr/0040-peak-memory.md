# 0040: Reducing peak daemon RSS

- Status: accepted
- Date: 2026-12-12
- Related: [0003](0003-compiled-rule-sets.md), [0004](0004-compact-dns-policies.md),
  [0007](0007-zero-downtime-reload.md), [0014](0014-proxy-provider-health.md),
  [0035](0035-managed-mihomo-geo-data.md)

## Context

Geo loading, provider rotation and per-flow UDP buffers can raise daemon RSS.
Allocation sizes alone cannot predict RSS because glibc can retain freed pages
and QUIC connections still consume memory while draining.

## Decision

- In [`xudao-config`](../../crates/xudao-config/src/geo.rs), scan the full GeoIP
  protobuf input and reject malformed wire data even in nested messages for
  unselected codes. Retain only requested entries. Compile GeoIP and GeoSite
  separately so the decoded databases never coexist. Preserve rule order,
  `Arc` sharing and DNS behavior. Keep reloads and
  [managed updates](../../crates/xudao-config/src/managed_geo.rs) atomic.
- In `xudao-proxy`, use one 65,535-byte [UDP receive buffer](../../crates/xudao-proxy/src/udp.rs)
  per worker thread for [DIRECT and SOCKS5](../../crates/xudao-proxy/src/outbound.rs)
  and [Shadowsocks](../../crates/xudao-proxy/src/shadowsocks.rs). Borrow it for
  one poll only. Replies remain owned, sockets and protocol state stay with
  each flow, and datagram limits stay unchanged.
- Keep the global limit of 16 [health probes](../../crates/xudao-proxy/src/probe.rs).
  Probes and regular TCP/UDP traffic continue to share authenticated
  [Hysteria2](../../crates/xudao-proxy/src/hysteria2.rs) QUIC clients and
  in-progress opens when dialer contexts match.
- On glibc, set `MALLOC_MMAP_THRESHOLD_=1048576` (1 MiB) only in the
  [daemon service](../../packaging/common/xudao.service) environment. This
  adds no xudao configuration key.

## Validation

The daemon and UDP loopback results below are medians of three release runs
on a Ryzen 7 4800H with 16 threads, Linux `7.3.7-zen1-1-zen`, glibc 2.44,
THP `always` and `rustc 1.102.0-nightly`. Results are specific to this host
and these workloads.

The daemon loaded 211,725 real domain rules and real geo and DNS selectors.
Each of five provider `PUT` requests rotated the order of the same 100
synthetic Hysteria2 node identities. Probes ran at concurrency 16 and
received HTTP 204.
We measured daemon RSS in MiB at idle, at peak and three seconds after
removing the nodes.

| Code | glibc threshold |  Idle |  Peak | 3 s after removal |
| ---- | --------------- | ----: | ----: | ----------------: |
| Old  | Default         | 130.0 | 648.6 |             648.6 |
| Old  | 1 MiB           |  96.0 | 145.6 |             116.7 |
| New  | Default         |  60.2 | 582.3 |             579.3 |
| New  | 1 MiB           |  50.5 | 104.6 |              71.8 |

An isolated single-thread test kept 4,096 DIRECT UDP sessions open. RSS fell
from 41.68 to 8.26 MiB with 1,200-byte replies and from 264.95 to 8.32 MiB
with 65,507-byte replies. The larger packets were used only to measure RSS.

A separate throughput sanity check used one of the 4,096 still-open sessions.
After 10,000 warm-up operations, we timed 200,000 sequential operations, each
sending, receiving and verifying a 1,200-byte loopback datagram. Throughput
went from 201,393 to 197,206 packets/s.

The offline check used a full real-world configuration with read-only access
and network isolation. With glibc defaults, median peak RSS over three runs
fell from 128.39 MiB to 61.16 MiB. With the 1 MiB threshold, the new code
peaked at a median of 58.23 MiB.

## Consequences and alternatives

A fixed threshold disables glibc's dynamic adjustment. glibc can release
large `mmap` allocations on free. The 128 KiB threshold yielded a 99.6 MiB
peak. We chose 1 MiB to limit the extra system calls from mapping smaller
allocations.

We rejected eviction after the last probe. In a single trial per variant,
five probe waves over the same 100 nodes produced 100 handshakes with reuse
and 500 with eviction. Peak RSS with glibc defaults rose from 48.7 to
322.8 MiB.
