# Offline Linux soak test

[Chinese (Simplified)](i18n/zh-CN/linux-soak.md)

Use the [Python harness](../tests/soak/linux.py) to exercise a trusted, prebuilt
`xudao` before deployment. The short run checks the setup. The 72-hour example
covers the reload and provider part of [Arch daily reliability](arch-linux.md#remaining-work-in-priority-order).

## Run in a fresh namespace

Use a regular account on Linux 6.18+ with unprivileged user and network
namespaces, `unshare`, `ip`, Python 3.9+ (standard library only) and access to
the child process's `/proc` entries, including `smaps_rollup`. Run from the
repository root. Set `--daemon` to the binary you want to test, for example
`target/debug/xudao` or `usr/bin/xudao` extracted from a verified Arch package
into a private directory. No installation or running service is required.

The default run exercises the daemon for five seconds, starting a cycle every
second. Only bring up `lo` inside `unshare`. Do not use `sudo`.

```sh
unshare -Urn -- sh -ec '
  ip link set dev lo up
  exec python3 -I -B -S tests/soak/linux.py --daemon target/release/xudao
'
```

For 72 hours with a cycle every 30 seconds, choose a fresh output file and
keep the machine awake. Both options take positive integer seconds with
`--interval` at most `--duration`. Timing uses a monotonic clock. The harness
finishes a cycle already in progress.

```sh
unshare -Urn -- sh -ec '
  ip link set dev lo up
  exec python3 -I -B -S tests/soak/linux.py --daemon target/release/xudao \
    --duration 259200 --interval 30
' >target/soak-72h.jsonl
```

Before opening listeners, the harness requires a single UID mapping from
namespace root to a nonzero parent UID, a network namespace owned by this
user namespace and `lo` as the only interface. It uses a private directory
under `target/` for the generated configuration, home and cache. The daemon
gets a clean environment with the packaged `MALLOC_MMAP_THRESHOLD_=1048576`.
All traffic uses IPv4 loopback literals. No user profile, real provider,
proxy environment variable or external DNS service is needed.

## What a cycle checks

- A SOCKS5 request to `127.0.0.1` follows a rule that switches between
  `DIRECT` and `REJECT` on SIGHUP. A second reload attempts the opposite rule
  with an unknown outbound. The harness waits for each reload result in the
  daemon log and checks that the invalid configuration left the policy intact.
- HTTP CONNECT to `127.0.0.2` follows a [rule provider](provider-live-updates.md).
  The harness seeds a synthetic cache, then issues authenticated controller
  PUTs against a loopback HTTP origin. An outage (503) and a malformed CIDR
  must return 502 and 422 respectively and preserve the cache and routing.
  Recovery must return 204 and switch between 4,096 and 4,097 prefixes.
- After each operation the harness probes both routes, checks that rejected
  requests never reach an upstream and exchanges tagged bytes on the same
  original HTTP tunnel. Only that connection ID may remain in `/connections`.

## Read the result

Standard output is JSON Lines. Compare `rss_kib` and `fds` at idle, with the
original tunnel open, during the run and after release. `cycles` counts fully
verified cycles. At most 4,096 periodic samples are printed. Daemon logs are
consumed in bounded chunks and discarded. The last `PASS` record and exit
status 0 require an empty connection tracker after release, graceful SIGTERM
exit and both daemon TCP ports refusing connections. An interruption or a
failed check invalidates the run.

Review sustained growth and unreleased descriptors separately. Samples can
miss peaks and there is no automatic RSS or FD threshold. A short pass cannot
establish long-term stability. This synthetic workload excludes scheduled
refresh, remote DNS and TLS, sustained traffic, transparent capture, eBPF,
systemd, upgrades, network changes and suspend/resume.
