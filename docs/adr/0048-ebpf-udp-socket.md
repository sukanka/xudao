# 0048. Deliver Linux transparent UDP to sockets without a TUN

- Status: accepted
- Date: 2026-12-12
- Related: [0002](0002-hybrid-linux-datapath.md), [0012](0012-ebpf-proxied-redirect.md),
  [0039](0039-local-output-tcp-direct.md), [0041](0041-linux-capture-health.md),
  [0044](0044-linux-capture-policy-routing.md)

## Context

The default Linux hybrid uses a TUN for UDP. Local UDP needs an ingress hook
for TPROXY because nftables cannot apply it in OUTPUT. UDP REDIRECT loses the
original destination port. Routing selected datagrams through `lo` provides
that ingress hook and preserves both endpoints.

## Decision

On Linux 6.18+, `tun.enable` remains the capture switch. With `ebpf.enable`,
[`ebpf.udp_socket`](../config.md#udp-socket-datapath) opts into transparent
UDP sockets. It defaults to false. The [engine](../../crates/xudao-core/src/engine.rs)
needs no LAN interfaces or compiled rules for this path. Requesting it disables
the TUN-only `PROXY_UDP4` shortcut even on fallback. LAN DIRECT and optional
local TCP DIRECT keep their own rule checks. TCP still uses local REDIRECT and
forwarded TPROXY.

### Object layout

Aya creates every map in a loaded ELF. The [generic Linux build](../../xtask/src/main.rs)
embeds a UDP-only ELF in `xudao_udp_elf` so the four ABI 3 classifier maps stay
independent of sockmap support. Only a UDP socket request makes the
[loader](../../crates/xudao-datapath/src/ebpf/loader.rs) validate and load the
nested program and its unpinned `XUDAO_UDP_SOCKS` sockmap. Its own
[ABI](../../crates/xudao-ebpf/src/abi.rs) (`xudao_udp_abi`, version 1) assigns
slot 0 to IPv4 and slot 1 to IPv6 when enabled. Legacy four-map objects still
support classification. Rebuild the generic object and daemon for socket mode.
The Android GKI 6.1 object remains classifier-only.

### Packet path

1. After DNS, bypass, route exclusion and QUIC checks, nftables route OUTPUT
   marks eligible local UDP `0x21`. Its low bit selects the policy rule
   `fwmark 0x1/0x1 lookup 2023` and the local default on `lo`. Socket mode
   installs no TUN, `0x2` rule or table `2024` route.
2. The [TCX ingress program](../../crates/xudao-ebpf/src/udp_socket.rs) on `lo`
   calls `bpf_sk_assign` for ordinary IPv4 or IPv6 UDP marked exactly `0x21`.
   Only success changes the mark to `0x1`. The program always returns `TCX_NEXT`.
3. [Prerouting](../../crates/xudao-datapath/src/nft/udp_socket.rs) counts assigned
   packets once. It uses TPROXY for remaining `lo` requests and eligible
   forwarded UDP. It checks the selected socket's UID against the daemon's
   effective UID before marking delivery `0x1`. A miss or UID mismatch drops
   the packet. INPUT blocks direct access to the private listener addresses.
4. The [socket reader](../../crates/xudao-datapath/src/tun/socket.rs) uses
   `recvmsg` for the client and `IP_ORIGDSTADDR` or `IPV6_ORIGDSTADDR` for the
   original destination. It drops truncated or inconsistent data. The shared
   [bounded relay](../../crates/xudao-datapath/src/tun.rs) keys flows by both
   endpoints, including ports. `IN-NAME` and `IN-PORT` retain the transparent
   inbound name and TCP listen port. The inbound type (`IN-TYPE`) stays `Tun`.
5. One unbound raw socket per family sends complete replies with `SO_MARK = 0x4`
   to bypass capture. This requires `CAP_NET_RAW`. Encoding the original address
   and port in the headers avoids binding even low service ports. Replies that
   exceed the path MTU or fail to send are dropped without a retry.

### Ownership and failure handling

Captured forwarded UDP traverses INPUT, so existing FORWARD restrictions could
be bypassed. The startup checks reject incompatible FORWARD policies or rules,
nftables packet mark writers and possible UDP destination rewrites such as
DNAT or REDIRECT in OUTPUT or PREROUTING. Existing routes or references to
table `2023` and policy rules that could divert capture or `0x4` replies also
block setup. These checks are snapshots. Later changes can interfere with
delivery, and INPUT filters can still drop assigned packets.

The [capture guard](../../crates/xudao-datapath/src/nft.rs) reserves a dormant
`inet xudao` table and installs routes before attaching the
[TCX link](../../crates/xudao-datapath/src/ebpf/udp_socket.rs). It verifies
ownership before activating the hooks. Shutdown stops capture before removing
the link and routes. Failed setup rolls back owned state. With `require = false`,
xudao logs the failure and tries the hybrid, which needs `/dev/net/tun`. With
`require = true`, failure of any requested path aborts startup.

Changing the backend requires a restart. Rule reloads retain the link, sockets
and live sessions. The periodic check covers installed nftables rules and
policy routes, the link, sockets and relay tasks. Loss of verifiable capture
causes a nonzero exit. The [namespace tests](../../tests/netns/ebpf_udp_socket.py)
exercise both standalone UDP capture and combined local TCP DIRECT.
