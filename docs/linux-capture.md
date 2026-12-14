# Linux capture

English | [简体中文](i18n/zh-CN/linux-capture.md) · [Back to README](../README.md)

## Transparent mode (Linux)

Transparent capture requires root, `nft`, and `iproute2`; hybrid UDP capture
also requires `/dev/net/tun`. For IPv4 and IPv6, forwarded TCP uses nftables
TPROXY and local TCP defaults to OUTPUT REDIRECT.
By default, `tun.enable` captures UDP through a TUN device. nftables
marks datagrams with `0x2`, policy table `2024` routes them to the TUN, and the
userspace relay reconstructs replies from the original destination. Both local
and forwarded UDP are captured. Mark `0x1` identifies TPROXY delivery or TCX
assignment (table `2023`). Mark `0x4` bypasses capture on proxy outbounds and
accepted transparent TCP sockets. Private TCP socket listeners also carry
`0x4` so the SYN-ACK sent before `accept()` bypasses capture.

With [UDP sockets](#udp-socket-datapath) or [TCP sockets](#tcp-socket-datapath)
active, `tun.enable` still controls capture. Each socket path routes its
eligible local traffic through `lo` via table `2023`. Only an active UDP
socket path removes the need for a TUN and table `2024`.

```sh
sudo target/debug/xudao run --config examples/tproxy.toml
# or start the hybrid datapath from a mihomo config with tun.enable: true:
sudo target/debug/xudao run --config /path/to/config.yaml
```

`examples/tproxy.toml` uses a placeholder Shadowsocks server and an explicit
transparent inbound. With `tun.enable`, an implicit transparent TCP listener is
started on `0.0.0.0:7893` (the next few ports are tried if it is taken) unless a
transparent inbound is configured. The implicit listener also binds a v6-only
`[::]:7893` socket on the same port, so forwarded TPROXY and local REDIRECT can
select the correct family. An explicit `0.0.0.0` listener gets the same v6-only
sibling; a specific explicit IPv4 address captures IPv4 only, and an explicit
IPv6 listener captures IPv6. The default hybrid creates `table inet xudao` and
policy-routing tables `2023` (TPROXY delivery, with local default routes for both
families) and `2024` (UDP TUN), and removes the table, rules, routes, listeners,
and TUN device on SIGINT/SIGTERM. Loopback, private, broadcast, IPv6
link-local/unique-local/multicast, and `tun.route-exclude-address` destinations
bypass ordinary capture, but not local DNS redirects. The daemon's own outbound
sockets are marked `0x4` so they skip capture without being policy-routed to
loopback.

Every 10 seconds, standalone TPROXY and hybrid capture check `inet xudao` and
the IPv4/IPv6 policy rules and default routes they installed for TCP and, in
hybrid mode, UDP. Socket paths check for firewall and routing conflicts at
startup and again during the periodic check, which also covers TCX links,
listeners and relay tasks. Basic capture checks run with eBPF off and skip
mixed-only servers.
It detects missing or unverifiable [nftables capture](adr/0041-linux-capture-health.md)
(`E_NFT_CAPTURE`) and [capture routing](adr/0044-linux-capture-policy-routing.md)
(`E_ROUTE_CAPTURE`). Earlier rules or more specific routes can still take precedence.

On either error xudao cleans up its own state and exits nonzero. The packaged
systemd unit retries with `Restart=on-failure`. Traffic can bypass capture until
recovery, and a restart interrupts active flows. Limit firewall reloads to their
own tables and resolve ownership conflicts before restarting xudao.

The eBPF fast path is enabled by default in Linux daemon builds and
accelerates eligible forwarded traffic when an explicit LAN interface list is
configured; see [eBPF fast path](#ebpf-fast-path-linux).

When an IPv6 listener is present, startup requires the IPv6
`fwmark 0x1/0x1` policy rule and `local ::/0` route for forwarded IPv6 TCP.
If IPv6 is unavailable, the implicit hybrid listener uses IPv4 only. For
redirected IPv6 connections, the datapath recovers the original destination with
`IP6T_SO_ORIGINAL_DST` at `SOL_IPV6` and closes the connection if recovery
fails.

The hybrid datapath enables UDP marking after its policy routes and rules are
installed. If IPv6 is available on an existing interface, IPv6 UDP setup
requires an empty IPv6 table `2024`. A rule at IPv6 priority `110` that
could match mark `0x2` causes startup to fail. Disjoint rules can share the
priority, and earlier rules retain their normal precedence. On IPv4-only
systems, only IPv4 UDP is marked for the TUN.

Hybrid UDP replies require reverse-path filtering to accept TUN ingress.
The datapath disables `rp_filter` on its TUN interface; if
`net.ipv4.conf.all.rp_filter` is strict (`1`), replies to LAN clients may be
dropped, so use loose mode (`2`) or disable it. UDP fragments and IPv6 extension
headers are dropped, and oversized replies rely on kernel fragmentation.

With `dns.enable`, Linux transparent capture redirects local TCP/53 and UDP/53
on IPv4 and IPv6, even without [strict DNS](config.md#strict-dns). xudao keeps
`dns.listen` and binds any missing sockets on `127.0.0.1` and `::1` at the same
port (`0` selects a shared ephemeral port). Extra binds are loopback only.
A port conflict on either loopback aborts startup. If a family is unavailable,
local DNS for that family is dropped rather than sent to the original server.

[Forwarded DNS](config.md#55-tun-datapath-mapping-linux) needs `tun.enable`
and explicit `tun.dns_hijack` entries: `any:53` for UDP and `tcp://any:53` for
TCP. Both UDP paths require same-family coverage. TCP can relay to the DNS
service across families over a marked socket. Missing UDP coverage and TCP
TPROXY misses drop selected queries. Bypass marks apply first. Local port 53
redirects precede even explicit route exclusions. Forwarded DNS still honors
LAN and user exclusions and exempts replies; UDP source port 53 alone does not
exempt a query to port 53.

Real answers are recorded in a TTL-bounded
real-IP-to-domain map so domain rules still work for transparent TCP, while
fake-IP mode maps allocated addresses back to their domains before routing and
dialing. Nameservers support bare IPs, `udp://`, `tcp://`, DoT (`tls://`),
DoH (`https://`), and DoQ (`quic://`) endpoints. The last `#` selects a proxy.
DoQ can dial directly or carry QUIC datagrams through a UDP-capable outbound.
TLS still verifies the DoQ server's hostname.
UDP answers with the truncated (TC) bit are retried over TCP through the same
outbound.

A transparent inbound with `block_quic = true` drops UDP/443 before sniffing.
The implicit listener allows QUIC by default. In mihomo
YAML, configure `sniffer.sniff.QUIC.ports` to use Initial SNI for domain rules
and tracking. Config validation requires `block_quic = false` on a transparent
inbound when a Hysteria2 server uses UDP/443, including when `443` is in its
hop set.

### Inspect Linux capture

On Linux builds with `status`, either command prints the same read-only snapshot
of the caller's network namespace without reading configuration or contacting
the daemon.

```sh
sudo xudao status
sudo xudao status --json
```

The top-level `capture` field describes the `inet xudao` table as `absent`,
`foreign`, `dormant`, `incomplete`, `active-looking` or `unknown`. The snapshot
also reports path counters, policy routes by address family and eBPF attachments.
`bpftool` is optional. Without it, attachment status is `unknown`.

A successful snapshot returns `0`, including `absent`. Only an indeterminate
primary `nft` inspection of `inet xudao` returns `1`. Even `active-looking`
cannot confirm daemon health, the active configuration or rule plan, routing
precedence or traffic delivery.

## eBPF fast path (Linux)

Linux daemon builds enable eBPF by default. Only forwarded TC requires an
explicit LAN interface list. There is no auto-detection. The fast path
requires Linux 6.18+ with BTF, root or `CAP_BPF` + `CAP_NET_ADMIN`, and an
existing capture path. See [Build](cli.md#build).

```toml
[ebpf]
enable = true                  # default on Linux; false opts out
interfaces = ["lan0", "eth1"]  # forwarded TC; empty for local-only
require = false                # true: fail startup instead of falling back
max_rules = 16384              # per-family plan limit, 1..=65536
```

The mihomo YAML frontend accepts the same settings as a documented xudao
extension:

```yaml
ebpf:
  enable: true # default on Linux; false opts out
  interfaces: [lan0, eth1] # forwarded TC; empty for local-only
  require: false
  max_rules: 16384
```

With the default `enable = true`, forwarded TC attachment requires a non-empty
`interfaces` list of 1-15 character Linux interface names. The list must name the LAN-side
ingress interfaces and must exclude `lo`, the configured TUN device, and
duplicates. TC never attaches to WAN ingress, local output, or the TUN device,
and there is no interface auto-detection; local TCP uses the separate output
admission below.

An omitted or empty list skips only forwarded TC.
[Local TCP DIRECT](config.md#local-output-tcp-direct),
[UDP socket delivery](#udp-socket-datapath) and
[TCP socket delivery](#tcp-socket-datapath) work with `interfaces = []`.
With eBPF enabled, `require = true` needs at least one requested path.
Set `enable = false` to opt out. A supplied list is then inert. An interface
list with `enable` omitted is attempted automatically.

`max_rules` bounds each address family's compiled plan; 65,536 is the hard cap.

### Forwarded TC and local-output TCP

The forwarded TC path runs `tc` `cls_bpf` on the explicit LAN ingress
interfaces, acting on forwarded traffic before capture. It does not
attach to `lo` or local output and is activated by `ebpf.interfaces`.

The local-output TCP admission is implemented in
[ADR 0039](adr/0039-local-output-tcp-direct.md) and is not part of the
forwarded TC attachment. While installed, its hook creates the private
`local_tcp_direct` chain and two jumps in xudao's `inet xudao` output NAT chain,
after the existing mark/DNS/bypass/family gates and before TCP socket selection
and REDIRECT. The trusted embedded object supplies a mark-free `SOCKET_FILTER`
program, executed through `nft_compat` `xt_bpf` revision 1 with `FD_ELF`; no pins
or arbitrary program paths are used.

| Path         | Hook                                                | Traffic               | Activated by      | Mark           |
| ------------ | --------------------------------------------------- | --------------------- | ----------------- | -------------- |
| Forwarded TC | LAN `clsact` ingress                                | forwarded             | `ebpf.interfaces` | `0x8` DIRECT   |
| Local TCP    | `inet xudao` output NAT before TCP socket selection | locally generated TCP | `ebpf.local_tcp`  | none           |
| TCP sockets  | TCX ingress on `lo` and nftables prerouting         | locally generated TCP | `ebpf.tcp_socket` | `0x1` assigned |

A DIRECT miss continues to TCP socket selection when enabled. Other captured
SYNs use REDIRECT.

`ebpf.local_tcp` is Linux-only and defaults to `false`; Linux's `enable = true`
default does not turn it on. It requires `ebpf.enable = true`; with
`enable = false` it is inert. It is independent of
`ebpf.interfaces`: `local_tcp = true` with `interfaces = []` is a valid
local-only request. A non-empty interface list does not enable local output.

`ebpf.require = true` requires every requested path to start. With only
`local_tcp = true`, local TCP admission alone is required. With `require = false`,
each unavailable path falls back independently. If DIRECT admission fails,
the configured TCP capture path still applies.

TC and local output load separate map/state instances from the same trusted
object. The map names and ABI match, but the kernel objects and IDs do not; do
not treat one `bpftool` map id as authoritative. On reload, local output stages
both new per-family inner maps into the inactive slot of its own outer map while
the old generation stays live, then writes zero to its own publication word and
drains before the userspace snapshot swap; it writes the new generation only
after the swap. TC stages and resumes its own instance independently. On a clean
validation rejection before any staging mutation, the previously active scope
should remain unchanged; if staging or barrier state is uncertain, the scope
zeroes/drains and returns traffic to normal capture.

```toml
[ebpf]
enable = true
local_tcp = true
interfaces = []  # valid for a local-only request
require = true   # strict for the requested local-output scope
```

Only literal IPv4 or IPv6 destination rules whose compiled action is
unconditional DIRECT are admitted. The packet must be an ordinary initial TCP
SYN: IPv4 with IHL 5 and no options or fragments; IPv6 with the fixed header,
next header TCP, no extension header, and not IPv4-mapped or malformed. Port 53
is never admitted. UDP is untouched. Punt, Proxy, conditional TCP, domain,
process/UID, logical, translated, unknown, fake-IP, sniffing, and first-rule
barrier plans stay on the userspace path. `local_tcp` does not change the global
`mode`, fake-IP, or sniffing. IPv6 admission follows the existing IPv6 TCP
capture scope; a disabled family gate returns before it and is not re-enabled.

The admission sets no `SO_MARK` or skb mark, adds no policy route and does not
change the default route. It only returns an nft verdict for the packet.

The packaged `xudao.service` tries to load `nft_compat` and `xt_bpf` on every
start or restart, even when `ebpf.local_tcp` is off. Only the `modprobe` helper
runs privileged. If loading fails, xudao still runs and applies `ebpf.require`.
When you run xudao directly, you may need to run
`sudo modprobe -a nft_compat xt_bpf` first.

With `require = false`, a missing module or failed admission leaves capture
in place. With `require = true`, it is a startup or reload failure for the
requested scope.

Service capability check: the dedicated service profile runs the daemon as
UID/GID 65534 with exactly `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, and
`CAP_NET_BIND_SERVICE` (`0x8000003400`), `NoNewPrivileges`, no file
capabilities, and an 8 MiB memlock limit. A root-only run does not cover this
boundary.

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

With those capabilities, a load or verifier rejection is a bounded (4 KiB)
`ebpf.load.verifier` diagnostic, not the no-capability `ebpf.unavailable.cap`
fallback. Only a permission failure with no verifier log maps to
`ebpf.unavailable.cap`. Do not add capabilities, raise memlock, or weaken the
systemd unit; keep the normal optional fallback (redirect/TPROXY/userspace),
and `require = true` still fails the requested scope.

Configuration alone, a loaded socket filter, or a rule with zero packets is not
traffic proof. After traffic, inspect the private chain:

```sh
sudo nft list chain inet xudao local_tcp_direct
```

If the chain is missing, the hook is not installed; when present, it contains
exactly one rule. A positive counter (and the peer observation) shows admitted
local SYNs; zero packets means no matching SYN yet. The daemon logs
`local-output TCP DIRECT admission started` with generation and IPv4/IPv6 rule
counts, or `local-output TCP DIRECT admission unavailable` with a stable
`ebpf.local_tcp.*` code; a rejected reload logs `local-output TCP admission
rejected`, and lost prerequisites log `local-output TCP admission prerequisites
changed`. The logs and counter are the observations; do not infer traffic from
configuration or from a loaded program. This admission makes no throughput or
latency claim.

The privileged local fixture passed on this kernel with the `0f514800` binary
and fixture `2fb59c9`. It exercised IPv4/IPv6 literal DIRECT to a peer,
nonmatching v4/v6 misses through the redirect, TCP/53, UDP and UDP/53 outside
the admission, a held TCP flow across a policy-swapping reload, a later foreign
output filter, and cleanup. It runs in disposable network namespaces, not as a
host deployment, and makes no performance claim. The fixture does not load or
unload the optional modules; it requires `xt_bpf`/`nft_compat` to be preloaded
and skips in optional mode when they are absent.

The kernel plan covers a leading non-overlapping run of `IP-CIDR` or `IP-CIDR6`
rules in rule mode. The first rule after that run can add a guarded fallback
for ordinary forwarded IPv4 TCP when an exact `DST-PORT` or `NETWORK,tcp`
selects built-in `DIRECT`. CIDR DIRECT still covers TCP and UDP, and UDP
transport rules use userspace. [IPv4 TCP rules](ebpf-port-rules.md)

A terminal `MATCH,DIRECT` adds a default while preserving explicit exceptions.
Fixed UDP-capable outbounds with known IPv4 endpoint exclusions may qualify
for `PROXY_UDP4` on an explicit IPv4 prefix. A group, REJECT, proxy default,
IPv6 proxy prefix, or unsupported target punts. Sniffing and fake-IP DNS
disable compilation. Requesting `udp_socket` disables `PROXY_UDP4` even if
socket setup falls back to the hybrid.

DIRECT uses `0x8`. Eligible forwarded IPv4 UDP can request TUN delivery with
`0x10`. nftables clears the request, preserves existing DIRECT conntrack
entries, and checks ingress, conntrack, destination exclusions and ports before
setting the existing TUN mark `0x2`. TCP on a proxy prefix, DNS, QUIC, VLAN,
fragments and unsupported packet shapes follow normal capture rules. The proxy
shortcut requires IPv4 forwarding, a live TUN relay and policy route, and
exclusive use of the request bit in the network namespace.

For an eligible `rule` plan, SIGHUP stages both address families, suspends new
decisions, and publishes a single generation after installing the new userspace
snapshot. Existing DIRECT conntrack entries and relayed sessions keep their
decisions. New UDP DIRECT admissions use the userspace relay after a reload until
restart. Late capture requests use the live userspace policy for new sessions.

Changes to `[ebpf]` require restart. After restart, the forwarded TC scope logs
`eBPF fast path started` with the attached interface list, and a requested
local-output scope logs `local-output TCP DIRECT admission started` with its
generation and IPv4/IPv6 rule counts; configuration alone only makes eBPF
eligible. With `require = false`, unsupported plans or unavailable
prerequisites log `eBPF fast path unavailable` or `local-output TCP DIRECT
admission unavailable` with a stable `ebpf.*` code and use normal capture.
`require = true` rejects startup or reload when a requested scope cannot be
activated. A failure during final publication leaves the new userspace snapshot
live and logs `ebpf.reload.degraded`.

Migration: a list written while eBPF was disabled was previously inert. Under
the new default it is attempted after restart. Set `enable = false` explicitly
to keep it inert. See [configuration](config.md#41-ebpf-fast-path) and
[ADR 0012](adr/0012-ebpf-proxied-redirect.md).

### UDP socket datapath

`ebpf.udp_socket` is off by default. To enable it on a Linux desktop, merge
these TOML settings into your existing configuration and restart. Keep your
inbound, outbounds and rules. `tun.enable` remains the capture switch.

```toml
[tun]
enable = true

[ebpf]
enable = true
udp_socket = true
interfaces = []
local_tcp = false
require = false
```

UDP sockets need no LAN interface or compiled rules. Optional `local_tcp = true`
still needs a safe DIRECT plan. If UDP socket setup fails, xudao logs the reason
and retries with UDP on `/dev/net/tun`. To prevent this fallback,
set `require = true`. Every requested eBPF path must then start.

Socket mode needs `CAP_NET_RAW` for replies. Check `INPUT` filtering and the
[firewall and routing requirements](config.md#udp-socket-datapath).
Look for `eBPF UDP socket datapath started` to confirm activation.

### TCP socket datapath

`ebpf.tcp_socket` is off by default and Linux-only. To deliver local TCP
without a compiled CIDR plan on a Linux desktop, merge these settings and
restart. Keep your inbound, outbounds and rules.

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true   # optional, keeps UDP off the TUN too
interfaces = []
local_tcp = false
require = false
```

`tun.enable` is the capture switch. TOML and mihomo YAML also accept
`tcp-socket`, and an explicit TOML value including `false` overrides included
YAML. TCP sockets need no LAN interface, no compiled rule plan and no
`local_tcp` admission. TCP-only socket mode still creates the hybrid UDP TUN.
Set `udp_socket = true` as well to keep UDP off the TUN.

After optional `local_tcp` DIRECT admission, nftables sets and verifies a
[reserved conntrack label signature](config.md#tcp-socket-datapath)
before skipping REDIRECT. `ct mark 0x40` is diagnostic. Eligible local TCP
packets carry the exact skb mark `0x41` to `lo`. The TCX program `xudao_tcp_sock`
uses `bpf_sk_assign` for ordinary SYNs with no matching socket. Prerouting
TPROXY handles wildcard listener collisions, other misses and established
traffic. IPv4 options and IPv6 extension headers take REDIRECT in OUTPUT.
Both socket paths preserve the original tuple and report `IN-TYPE` as `Redir`.
SYNs require the daemon's UID. Only established non-SYNs matched by TPROXY
can proceed without socket credentials, which may be missing before `accept()`.

Look for `eBPF TCP socket datapath started`. With `require = false`, TCP setup
failure logs `ebpf.tcp_socket.fallback` and xudao retries with REDIRECT
independently of UDP. Losing the TCX link logs `E_TCP_SOCKET_LINK` and causes a
nonzero exit. On restart without TCP sockets, `stale_tcp` reads the labels to
block retries that could skip REDIRECT. There is no coverage while the service
is stopped.

```sh
sudo bpftool net show dev lo
sudo nft list table inet xudao
```

The nftables comments `xudao tcp socket assigned`, `xudao tcp socket fallback`,
`xudao tcp socket established` and `xudao tcp socket drop` count TCX SYNs,
TPROXY SYNs, established non-SYNs delivered by TPROXY and rejected requests.
Later filters can still drop packets.
