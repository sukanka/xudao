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
(`xudao:xudao`, `0600`). The [unit](../packaging/common/xudao.service) has read-only access
to `/etc/xudao`. Relative HTTP provider caches and profile state use `/var/lib/xudao`.

Keep proxy ports and the controller on loopback. Off-loopback controllers require
a non-blank secret that protects only the API. YAML `allow-lan` defaults to false.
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
Keep `ebpf.require = false` for hybrid fallback. Never grant the daemon `CAP_SYS_MODULE`.

Check other VPNs and firewalls for conflicts with `inet xudao`, the default TUN
`xudao0` and both families' policy rules. TCP uses `0x1` (priority 100, table 2023)
and UDP uses `0x2` (priority 110, table 2024). `0x4` bypasses capture. TC uses
`0x8` and `0x10`. Resolve overlaps with the owner. Leave foreign rules intact and
limit firewall reloads to the firewall's own tables.

## Start, verify and recover

Plain `check` may download providers and geo data and update caches. For mihomo
imports, `check --offline --strict` fails on any warning during configuration loading.

```sh
sudo -u xudao /usr/bin/xudao check -d /etc/xudao -f /etc/xudao/config.toml &&
    sudo systemctl start xudao.service
systemctl status xudao.service --no-pager
sudo journalctl -b -u xudao.service -n 40 --no-pager
```

- Verify listeners and test direct and proxied flows at a controlled peer.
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

## Remaining work, in priority order

1. **Daily reliability.** Extend [guest tests](linux-618.md) to package upgrades,
   reboots and rollback on `linux`, `linux-lts` and `linux-zen`. Switch between
   Wi-Fi and Ethernet on a laptop, suspend and resume. Check DNS and egress for
   leaks. Track RSS, open FDs and stale flows over 72 h of provider churn and outages.
2. **mihomo v1.19.34 migration.** Replay real profiles and dashboard actions.
   Its [TUN implementation](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/sing_tun/server.go)
   exposes [stack and strict routing](https://wiki.metacubex.one/config/inbound/tun/).
   xudao ignores `stack` and does not enforce `strict-route`. The upstream
   [parser](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/parser.go) accepts
   WireGuard and MASQUE, both absent from [xudao outbounds](../crates/xudao-config/src/model.rs).
3. **dae v2.1.3 gateway coverage.** Its [example](https://github.com/daeuniverse/dae/blob/v2.1.3/example.dae)
   supports automatic WAN selection for local traffic. Its [routing guide](https://github.com/daeuniverse/dae/blob/v2.1.3/docs/en/configuration/routing.md)
   describes kernel domain lookup. xudao's [TC compiler](../crates/xudao-rules/src/fast_path.rs)
   handles leading CIDRs and limited IPv4 TCP conditions. Domain and process rules
   stay in userspace. Repeat [measurements](ebpf-port-rules.md#benchmark) on real
   NICs with path counters, forwarding CPU, throughput, loss and p99 latency.
