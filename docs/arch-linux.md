# Arch Linux daily operation and readiness

[Chinese (Simplified)](i18n/zh-CN/arch-linux.md)

## Choose what to capture

- **Individual apps.** The [mixed proxy example](../examples/minimal.toml) serves
  apps configured for HTTP or SOCKS5 on `127.0.0.1:7890`. Its API uses `127.0.0.1:9090`.
  Both examples use `DIRECT` until you add a proxy outbound and a rule for it.
- **Desktop.** Start with the [hybrid example](../examples/tun.toml). `tun.enable`
  uses REDIRECT for local TCP, TPROXY for forwarded TCP and a TUN for UDP.
  Leave `ebpf.interfaces` empty. With `tun.auto_detect_interface = true`, new
  default-routed proxy and DNS sockets follow uplink changes after a refresh.
  Existing sockets keep their device. Linux chooses the route by default.
- **Gateway.** Verify hybrid capture and LAN forwarding first. Linux defaults to
  `ebpf.enable = true`, but TC attaches only on explicitly listed LAN ingress
  devices in `ebpf.interfaces`. Keep WAN, loopback and the TUN out of the list.
  Eligible DIRECT traffic can stay in the kernel. Selected IPv4 UDP proxy flows
  still use the TUN relay. Sniffing or fake-IP DNS disables plan compilation.

## Prepare the packaged service

Run `packaging/arch/build-arch.sh` as a regular user to build from committed sources
and verify the embedded eBPF object. Pacman hooks create the `xudao` account and
private directories. First install leaves the service disabled.

Seed a missing `/etc/xudao/config.toml` from `/usr/share/xudao/config.toml.example`
(`xudao:xudao`, `0600`). Consult the [installed TOML references](../INSTALL.md#prepare-the-service-configuration)
for optional settings; edit only your private copy.
The [unit](../packaging/common/xudao.service) has read-only access
to `/etc/xudao`. Relative HTTP provider caches and profile state use `/var/lib/xudao`.

For local access, you can keep the controller on loopback. On other addresses,
xudao warns (`[api-secret-blank]`) if the secret is missing, empty or consists
only of whitespace. With a missing or empty secret, anyone who can reach the
API can change routing. A strong secret protects only the API.

Keep proxy ports on loopback. YAML `allow-lan` defaults to false.
With proxy listeners, active `authentication`, `lan-allowed-ips` or
`lan-disallowed-ips` fail validation. Before removing them, enforce equivalent
[access controls](config.md#controller-and-proxy-access) externally.

## Check locally before transparent capture

Use Linux 6.18+. Repeat these read-only checks after kernel upgrades.
Keep logs, network details, subscription URLs and backups private.

```sh
uname -r
ls -d "/usr/lib/modules/$(uname -r)"
pacman -Q nftables iproute2
ls -l /dev/net/tun
ss -lntu
ip -4 rule show && ip -6 rule show
ip -4 route show table all && ip -6 route show table all
sudo nft list tables
```

If the running kernel's module directory is missing, boot the matching installed
kernel and recheck. eBPF needs BTF at `/sys/kernel/btf/vmlinux`. Only the opt-in
`ebpf.local_tcp` hook needs `xt_bpf` and `nft_compat`. Check availability with
`modinfo -F filename xt_bpf nft_compat` and loaded modules with
`ls -d /sys/module/xt_bpf /sys/module/nft_compat`. Built-ins need no loading.
The packaged unit tries to load both on each start and restart with a
privileged helper. A direct run only needs them preloaded when `ebpf.local_tcp`
is used. Keep `ebpf.require = false` for hybrid fallback. Never grant the
daemon `CAP_SYS_MODULE`.

Check other VPNs and firewalls for conflicts with `inet xudao`, the default TUN
`xudao0` and both families' policy rules. TCP uses `0x1` (priority 100, table 2023)
and UDP uses `0x2` (priority 110, table 2024). `0x4` bypasses capture. TC uses
`0x8` and `0x10`. Resolve overlaps with the owner. Leave foreign rules intact and
limit firewall reloads to the firewall's own tables.

## Start, verify and recover

Plain `check` may download providers and geo data and update caches. The
read-only check below fails on missing required data or configuration load warnings.

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml &&
    sudo systemctl start xudao.service
systemctl status xudao.service --no-pager
sudo journalctl -b -u xudao.service -n 40 --no-pager
```

- In the [Arch KVM tests](#arch-validation-results), systemd logged `Started` about 3 s
  before the daemon was ready. After each start or restart, verify listeners and
  test actual direct and proxied traffic at a controlled peer.
  For hybrid, inspect `sudo nft -t list table inet xudao` and recheck routing.
  For TC, match `eBPF fast path started` to the intended LAN interface. For local
  TCP, run `sudo nft list chain inet xudao local_tcp_direct` and check that the
  counter rises on an eligible IPv4 or IPv6 SYN to a literal DIRECT destination.
- Test TCP/53 and UDP/53 over IPv4 and IPv6 from the host and LAN. With DNS
  enabled, local redirects need a listener accepting that family's loopback.
  For forwarded [DNS](config.md#55-tun-datapath-mapping-linux), `tun.dns_hijack`
  uses `any:53` for UDP and `tcp://any:53` for TCP. UDP needs a matching family.
  Check exclusions, `resolvectl status` if using systemd-resolved, and the actual
  upstream. App DoH bypasses port 53 interception.
- Inspect [provider status](provider-live-updates.md) via `GET /providers/proxies`
  and `GET /providers/rules`. A missing `RULE-SET` body lets the next rule run.
- For rule changes, run `sudo systemctl reload xudao.service` and verify the
  journal. Rejected reloads keep the old policy. Listener, API secret, TUN, eBPF
  or binary changes need `sudo systemctl restart xudao.service`, interrupting flows.
- Every 10 seconds standalone TPROXY and hybrid check [nftables](adr/0041-linux-capture-health.md)
  (`E_NFT_CAPTURE`) and [capture routing](adr/0044-linux-capture-policy-routing.md)
  (`E_ROUTE_CAPTURE`), even with eBPF off. For a routing error, check the affected
  family's protocol 242 rule and default route. TCP needs `local default dev lo`
  in table 2023. Hybrid UDP needs `default dev <tun>` in table 2024. Earlier
  rules or more specific routes can still override these entries. Missing or
  unverifiable state triggers cleanup and a nonzero exit. The unit retries with
  `Restart=on-failure`. Traffic may bypass capture until recovery.
- Before [upgrading](packaging-linux.md#4-arch-package), keep the old package and
  back up `/etc/xudao` and `/var/lib/xudao`. Run the candidate's `check --offline`
  as `xudao`. This read-only check fails if required local files or caches are missing.
- To roll back, stop the unit, restore compatible state, validate with the old
  binary, reinstall its package and restart.

## Arch validation results

On 2026-12-12, offline Arch KVM guests tested the unsigned local package
`0.1.0-3` built from `754220e`. The packaged systemd unit ran in hybrid
TPROXY/TUN mode with eBPF disabled. The service recovered from all 42 faults.
Traffic probes confirmed recovery **16.923–18.331 s** after injection.
**Traffic bypassed capture during recovery.** These short tests cannot establish
long-term reliability.

| Arch kernel | `uname -r`         | Recoveries | Time to verified recovery |
| ----------- | ------------------ | ---------- | ------------------------- |
| `linux`     | `6.18.0-arch1-1`   | 14/14      | 17.000–18.144 s           |
| `linux-lts` | `6.18.67-1-lts`    | 14/14      | 16.923–18.331 s           |
| `linux-zen` | `7.3.8-zen1-1-zen` | 14/14      | 17.178–18.188 s           |

- **Packages and boot.** On each kernel, pacman installed `0.1.0-1`, upgraded
  to `0.1.0-3` with the service running, rolled back to `0.1.0-1` and removed it.
  The sysusers and tmpfiles hooks ran. Configuration and state survived.
  Switching binaries required an explicit restart. After a fresh `0.1.0-3`
  install, enabling the unit before power-off let it start automatically on a
  cold boot from the same disk without manual module loading.
- **Recovery.** Tests deleted `inet xudao`, flushed `output_udp` or removed
  individual TCP/UDP policy rules and default routes for IPv4 and IPv6. Each
  fault caused one nonzero exit and one automatic restart. xudao rebuilt its
  table, TUN and eight routing entries, preserving foreign tables, rules and routes.
- **Traffic.** On each kernel, ten cases and one cold-boot repeat checked both
  IP families using local TCP listeners, an isolated UDP echo peer and TUN
  counters. Three repeats probed TCP only. Valid reloads switched between
  `DIRECT` and `REJECT` in place. An invalid reload kept the active policy.
- **6.18 without systemd.** Both kernels passed [all seven fixtures](linux-618.md)
  and [capture health](../tests/netns/capture_health.py). The seven fixtures
  include eBPF lifecycle, forwarding and port rules.
  `df5b44b` changed only the [eBPF forwarding fixture](../tests/netns/ebpf_direct.sh).
  That fixture alone ran again and passed on both kernels with the same binary.
- **HTTP subscriptions.** The packaged binary passed 180 cycles in 180 s in a
  separate [offline loopback test](linux-soak.md). It kept the cache and routing
  policy during outages and malformed updates, then applied the next valid update.

## Remaining work, in priority order

1. **Recovery and readiness.** Shorten the window when traffic can bypass
   capture. Signal readiness to systemd once capture can handle traffic.
2. **Laptop use.** Switch between Wi-Fi and Ethernet on a physical laptop.
   Check DNS and egress for leaks after each switch and after suspend and resume.
3. **72-hour soak.** Track RSS, open FDs and stale flows during repeated
   provider updates and outages.
4. **mihomo v1.19.34 migration.** Replay real profiles and dashboard actions.
   Its [TUN implementation](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/sing_tun/server.go)
   exposes [stack and strict routing](https://wiki.metacubex.one/config/inbound/tun/).
   xudao ignores `stack` and does not enforce `strict-route`. The upstream
   [parser](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/parser.go) accepts
   WireGuard and MASQUE, both absent from [xudao outbounds](../crates/xudao-config/src/model.rs).
5. **dae v2.1.3 gateway coverage.** Its [example](https://github.com/daeuniverse/dae/blob/v2.1.3/example.dae)
   supports automatic WAN selection for local traffic. Its [routing guide](https://github.com/daeuniverse/dae/blob/v2.1.3/docs/en/configuration/routing.md)
   describes kernel domain lookup. xudao's [TC compiler](../crates/xudao-rules/src/fast_path.rs)
   handles leading CIDRs and limited IPv4 TCP conditions. Domain and process rules
   stay in userspace. Repeat [measurements](ebpf-port-rules.md#benchmark) on real
   NICs with path counters, forwarding CPU, throughput, loss and p99 latency.
