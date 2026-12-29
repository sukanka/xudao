# xudao CLI reference

[README](../README.md) · [Installation](../INSTALL.md) · [Simplified Chinese](i18n/zh-CN/cli.md)

The examples use paths relative to the repository root.

## Build

```sh
cargo build --workspace
cargo test --workspace
```

The Linux daemon build enables the eBPF fast path by default. Build and verify
the object before a release binary:

```sh
cargo xtask ebpf build            # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify           # checks all three ELFs, including BTF
cargo build --locked --release -p xudao
# Android GKI 6.1 object variant:
cargo xtask ebpf build --gki      # target/ebpf/xudao-ebpf-gki.o
cargo xtask ebpf verify --gki
```

For UDP or TCP sockets, rebuild any legacy four-map object and then the daemon.
A developer build that skips the object still compiles. The loader reports
`ebpf.unavailable.object` and optional paths fall back to TPROXY/TUN. The lean CLI build
(`cargo build --release -p xudao --no-default-features`) omits `aya`, the
loader, and the object and keeps the workspace Rust 1.88 baseline. The default
daemon graph needs Rust 1.98+ for `aya`, and the `ssh` graph needs Rust 1.89+.
The eBPF object build needs a nightly cargo/rustc with matching `rust-src` and
`bpf-linker`; `rustup` is not required. `crates/xudao-ebpf/build-ebpf.sh` is an
equivalent script for the generic object, and `XUDAO_EBPF_OBJECT` overrides the
embedded object path at host build time.

## Benchmarks

Criterion microbenchmarks cover rule matching, fast-path compilation, native
TOML and mihomo YAML parsing, and the relay primitives. They are deterministic
and need no network, root, or kernel features:

```sh
cargo xtask bench          # cargo bench --workspace
cargo xtask bench --no-run # compile the benchmark targets only
```

`tests/netns/ebpf_bench.py` measures forwarded traffic through hybrid TPROXY/TUN
and eBPF in private Linux network namespaces. Run
`python3 tests/netns/ebpf_bench.py --smoke` for an unprivileged harness check.
ABI 3 is experimental. Its 5% performance regression gate remains open pending
dedicated-host repeats, forwarding CPU measurements and physical NIC validation.
The historical ABI 2 comparison can be reproduced with its original binaries.
[ABI 3 results and limits](ebpf-port-rules.md#benchmark) · [Historical ABI 2 comparison](ebpf-benchmarks.md#measured-three-mode-run)

## Packaging

The distribution helpers build Debian, Arch, and RPM packages. The Debian and
RPM helpers package a prebuilt `target/release/xudao` and require the exact
trusted generic eBPF object (`target/ebpf/xudao-ebpf.o`), or point them at
another object with `--ebpf-object PATH` / `XUDAO_EBPF_OBJECT`; they verify the
object and its embedded bytes offline without executing the binary. The Arch
package builds and verifies the object from clean source. The manual
installation guide covers systemd capabilities and provider cache permissions.
[Package builders](packaging-linux.md) ·
[Arch Linux daily operation and readiness](arch-linux.md) ·
[Manual installation](../packaging/README.md) · [Service unit](../packaging/common/xudao.service) ·
[glibc `mmap` threshold and opt-out](../packaging/README.md#glibc-mmap-threshold)

## Run

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

`run` starts the [profile writer](cli-profile.md) after all configured
listeners bind. If the controller port is busy, startup fails without
overwriting saved selections or Fake-IP state.

Validate TOML or mihomo YAML without starting listeners. For a read-only
import check, combine `--offline` with `--strict`.

```sh
cargo run -p xudao -- check --offline --strict -f examples/full.toml
cargo run -p xudao -- check --offline --strict -f examples/minimal.yaml
cargo run -p xudao -- check --offline --strict -d /var/lib/mihomo -f /var/lib/mihomo/config.yaml
cargo run -p xudao -- check --offline --summary -f examples/minimal.toml
```

`-f/--config` selects the file. `-d/--directory` defaults to its parent and
sets the data directory for providers, geo discovery and CLI profiles.
Ordinary `check` can download and publish missing provider and geo data.
See [Geo data](#geo-data) for when a cold `run` can continue after a failed
download.

- `--offline` reads local files, direct and routed HTTP provider caches,
  matching managed geo data and enabled profile snapshots. It makes no remote
  requests and writes no caches or profile state. Missing provider bodies or
  required geo data, including DNS-only GeoSite, fail the check. Supply the
  files or deliberately seed caches with a trusted online load first.
- `--strict` prints every configuration load warning to stderr and exits
  nonzero before publishing caches, even with `log-level: error` or
  `RUST_LOG=off`. This includes unknown keys, ignored settings, skipped
  proxies, deferred providers, unreadable selector snapshots and validation
  warnings. Later engine logs, including stale choices and fake-IP restore
  warnings, do not count. `--strict` alone still allows downloads.
- `--summary` prints a concise overview to stderr after a successful validation
  and publication. It reports configured rule, outbound, group, proxy-provider,
  rule-provider and load-warning counts, the offline/online mode, and a
  `--strict` hint when warnings exist. It prints no names, URLs or values and
  does not change the normal `configuration is valid` line on stdout. Outbound
  counts include the built-in `DIRECT` and `REJECT` outbounds. Rule counts
  reflect the loaded configuration after classical rule-set expansion rather
  than the raw file.

If `run`, `check` or a SIGHUP reload encounters a parse error, the CLI reports
`[config-parse]` and the format. It includes the TOML byte offset or YAML line
and column when available and omits the input values.

Unknown keys in a standalone native TOML `[general]` or `[api]` table warn like
overlay keys; `--summary` counts them and `--strict` rejects them.

A nonzero top-level `routing-mark` in mihomo YAML warns because xudao manages
its own capture marks. **Review profiles with `dns.respect-rules: true`**:
this previously ignored setting now routes untagged upstreams by server
endpoint, including each expanded `system` address, not by query name. Even
without `dns.strict`, exhaustion returns `SERVFAIL`. The CLI's `--strict` does
not turn on [strict DNS](config.md#strict-dns); set `dns.strict` in the configuration.
See the [Arch upgrade procedure](packaging-linux.md#install-upgrade-roll-back-and-remove).

The example listens on `127.0.0.1:7890` and allows both SOCKS5 and HTTP CONNECT:

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

The inbound has no authentication and binds to loopback. Do not expose it to an
untrusted network.

## Isolated exec and named networks (Linux, experimental)

`xudao exec` runs one command and its children in a private network namespace
that reaches the outside world only through a selected proxy path. It needs no
root. A one-shot launch is disposable. A named network retains the same private
environment between commands.

```text
xudao exec -f FILE [-d DATA] --proxy NAME [--dns IP] -- PROGRAM ARGS...
xudao exec -f FILE [-d DATA] --policy NAME [--dns IP] -- PROGRAM ARGS...
xudao netns create NAME -f FILE [-d DATA] (--proxy NAME | --policy NAME) [--dns IP]
xudao netns list
xudao netns delete NAME
xudao exec --netns NAME -- PROGRAM ARGS...
```

`-f` selects a TOML or mihomo YAML profile. `-d` sets the data directory like
`check` and `run`. `--proxy` pins one exit by naming a proxy or a `select`
group. Nested `select` groups use a saved choice when `profile.store-selected`
is on, otherwise the default or first member.
`--policy` opts into constrained selection from a native TOML `[policy.NAME]`
table. It is mutually exclusive with `--proxy`. Ordinary daemon routing and
mihomo YAML behavior stay unchanged.

The example profile keeps one UDP-capable SOCKS5 proxy behind a selector. Its
listener is validated offline and never bound. Replace the reserved example
addresses with the proxy, DNS server and target you use.

```yaml
mixed-port: 7890
proxies:
  - { name: Japan, type: socks5, server: 203.0.113.10, port: 1080, udp: true }
proxy-groups:
  - { name: Edge, type: select, proxies: [Japan] }
rules: ["MATCH,DIRECT"]
```

```sh
xudao exec -f profile.yaml --proxy Edge --dns 192.0.2.53 -- curl https://example.com
xudao netns create work -f profile.yaml --proxy Edge --dns 192.0.2.53
xudao exec --netns work -- curl https://example.com
xudao netns list
xudao netns delete work
```

Define a policy with a native TOML `[policy.NAME]` table. The
[configuration reference](config.md#isolated-path-policies) shows a complete
example. Pass its name to `--policy` on `exec` or `netns create`. For
`--policy`, only the candidate pool is frozen when the environment starts.
Each new flow still selects from it.

```sh
xudao exec -f xudao.toml --policy work --dns 192.0.2.53 -- curl https://example.com
xudao netns create work -f xudao.toml --policy work --dns 192.0.2.53
```

The example `192.0.2.53` is reserved. Replace it with a DNS server reachable
through the policy.

The command runs as the same unprivileged login user in private user, mount
and network namespaces. The launch creates a nonpersistent TUN carrying the only
external IPv4 and IPv6 default routes and brings up `lo`. The child sees a
read-only `/etc` with a private `/etc/resolv.conf` and `/etc/nsswitch.conf`,
which normally needs OverlayFS support and falls back to bind mounts when the
host `/etc` has submounts. A private `/run` keeps `/run/user` for the desktop
session but hides other `/run` services, including the system bus. All external
TCP and UDP, including DNS, goes through the selected path with the original
destination. Host routes, firewall rules and the host resolver stay unchanged.
The child runs with `no_new_privs` and no capabilities.

A named network keeps its supervisor and TUN alive after a command exits. Create
it once, run any number of commands in it, and delete it when finished. A name
has 1–64 ASCII letters, digits, `.`, `_` or `-` and starts with a letter or
digit. A duplicate name is rejected without disturbing the live environment.
`netns list` reports live names. Names do not survive reboot. The control
directory is `$XDG_RUNTIME_DIR/xudao-netns`. `XDG_RUNTIME_DIR` must be an
absolute canonical directory owned by the login user with mode `0700`, and the
control directory uses mode `0700`. Both peers require the same UID. Commands
in one environment share loopback and can reach each other's local services.
They trust other processes of the same user. This is not a sandbox for hostile
code.

Deletion or supervisor loss removes the TUN and cuts external connectivity for
existing processes without killing them. Neither case falls back to host routes
or DNS. Joining a named environment reuses its selection, private DNS and
resolver mounts without reloading the profile. The join keeps the caller's
UID/GID and argument vector. A changed working-directory identity is refused.

A one-shot launch gives the foreground command ownership of the lifetime.
Ctrl-C, `SIGTERM` and `SIGHUP` are forwarded to it, and a signal exit maps to
`128 + signal`. Detached grandchildren lose networking when the foreground
command exits. In a named network, command exit leaves the environment running.

Choose `--dns` as an external literal that the selected path can reach, or let
xudao use the first usable plain nameserver from the profile whose literal is
on port 53. Loopback, link-local, multicast and reserved addresses do not
qualify. Pass `--dns` when no configured nameserver qualifies. Named joins use
the DNS stored at creation.

`--policy` expands the allowed paths once from the offline snapshot and freezes
one candidate pool after applying region and cost constraints. Every new TCP or
UDP flow, including DNS, selects one leaf from that pool. Selection never
re-expands groups or re-applies constraints per flow. Automatic groups expand in
configured order and `select` groups use their saved or default choice. The
launch sends no test requests. Only demonstrated setup or transport failures
start a 10-second cooldown. Idle expiry and cancellation are neutral. A new
flow is refused when every eligible leaf is cooling down. Observations stay in
memory for the environment and expire after 5 minutes. TCP timings measure
proxy setup and UDP timings measure the first successful send to the first
reply. Neither is network RTT. Region and cost labels do not verify location or
billing. There is no direct fallback. See
[path policies](config.md#isolated-path-policies) and
[ADR 0064](adr/0064-isolated-policy.md).

Several limits apply.

- `--proxy` must resolve to a named proxy with a literal IP, a nonzero port
  and UDP support. `DIRECT`, `REJECT`, automatic groups (`url-test`,
  `fallback`, `load-balance`), hostname endpoints and TCP-only proxies are
  refused. A missing, cyclic or stale saved choice fails the launch, and
  selecting a proxy does not wait for unrelated explicit nodes.
- `--policy` requires configured node or group names in `allowed_paths`.
  `DIRECT`, `REJECT` and their aliases are refused. Automatic groups expand as
  candidate lists. Traversal is bounded to 16 nested groups and 4096 visits,
  and the frozen pool holds at most 64 eligible proxies. Every expanded leaf
  needs isolated TCP and UDP support, a literal IP and a nonzero port. A
  missing member, stale selection, cycle, limit violation, invalid constraint
  or empty eligible set fails the launch. The launch neither resolves proxy
  hostnames nor refreshes its snapshot.
- `exec` and `netns create` refuse a node with `udp: false` or `udp=false`.
  A `select` group on the chosen `--proxy` path or any group reached by
  `--policy` aborts launch with `[exec-proxy-udp]` if it sets `disable-udp: true`.
  Unselected `select` branches do not trigger this check.
- `xudao netns create` is refused inside either isolated mode.
- A run has no provider downloads, daemon settings, health checks or rule
  switching. The profile's `mode` and `rules` do not apply.
- The child has its own loopback. Services on the host loopback are not
  reachable, and host processes cannot reach the child's loopback. Separate
  named environments have separate loopbacks.
- This isolates network routes and resolver mounts, not arbitrary programs.
  The child keeps the host filesystem except for those mounts, so host
  filesystem IPC remains available and a browser may hand off to an existing
  instance. Existing host capture can still intercept supervisor traffic.
- The child needs unprivileged user namespaces, network and mount namespaces,
  `/dev/net/tun` and a trusted `iproute2` `ip`. Root or elevated capabilities
  are rejected, and socket-backed standard input, output or error is refused.
- An isolated SOCKS5 UDP relay reply must give a peer IP or an unspecified
  address. Losing the control connection closes the association.
- A proxy or leaf failure stops the affected flows. Losing the supervisor
  removes the TUN. Neither case falls back to a direct path.

See [ADR 0062](adr/0062-linux-isolated-exec.md),
[ADR 0063](adr/0063-named-linux-netns.md) and
[ADR 0064](adr/0064-isolated-policy.md).

## Configuration

- [Minimal TOML](../examples/minimal.toml) starts a loopback proxy with `DIRECT` routing.
- [Full TOML](../examples/full.toml) is an annotated reference with optional settings commented out. [Installed copies](../INSTALL.md#prepare-the-service-configuration) are not the service config.
- [Minimal YAML](../examples/minimal.yaml) uses the mihomo-compatible frontend. To [include a local YAML file](config.md#including-one-mihomo-yaml-file), omit TOML `rules` unless replacing all YAML rules.
- [Hybrid TUN](../examples/tun.toml) and [explicit TPROXY](../examples/tproxy.toml) are [Linux capture](linux-capture.md) examples.
- On Linux, set `interface_name` under `[general]` in TOML or top-level
  `interface-name` in YAML to [pin outbound proxy and DNS sockets](config.md#linux-outbound-interface).
  Pin changes apply to new flows on reload, even without a TUN.
- Schema and compatibility notes: [`docs/config.md`](config.md).
- The mihomo compatibility corpus lives in `tests/compat/mihomo/` and covers
  the documented frontend subset, including `hosts` maps. Run it with
  `cargo xtask compat --suite mihomo`. Fixtures are self-contained (HTTP
  provider caches are committed) and need no network, root, or eBPF support.

Health-checked groups accept optional `url`, `interval` (seconds or a duration
string such as `"5m"`), `timeout` (milliseconds), `expected-status`,
`max-failed-times`, `lazy`, and `tolerance` (milliseconds, `url-test` only) for
`url-test`, `fallback`, and `load-balance`. Defaults are the mihomo health-check
URL, 300 seconds, a 5000 ms timeout, any 2xx status, a failure threshold of 1,
and 50 milliseconds.

`max-failed-times` counts consecutive failures per member and resets on success;
`fallback`, `url-test`, and `load-balance` skip members that reached the
threshold. `lazy: true` approximates mihomo: the group stays idle until route
resolution or an API query first uses it, then runs an immediate check and polls
normally. A group without a `url` inherits unset health-check fields from the
first enabled provider in its `use:` list.

A proxy provider's `health-check` schedule applies to all its nodes. Lazy
providers begin on first route or health query, including use of a group that
shares their checks. Groups reuse provider results when the URL, timeout, and
expected status match and the provider schedule covers the group's cadence and
activation. A group that needs a separate check uses its own result for routing.
See [Configuration reference](config.md#5-mihomo-yaml-frontend).

HTTP and file providers refresh at their configured positive `interval`, with a
60-second minimum. A missing or zero interval leaves manual PUT available.
Each update validates the named provider against active peers. Changed HTTP
content replaces its cache atomically with mode `0600` after validation. A
failed fetch or validation preserves the last good cache and routes.

Set `proxy` to choose the download route. Cold startup can download a missing
cache through a static outbound or through nested `select` groups that
initially select one. With `dns.strict`, omitting `proxy` keeps downloads direct
but uses engine DNS. Preseed the cache if safe bootstrap is unavailable.
File providers poll modification time and length. The scheduler watches up to
512 files and checks at most 64 per iteration.
[Live provider updates](provider-live-updates.md) · [HTTP provider download routing](provider-fetch-routing.md)

Native TOML rule providers support `type = "http"` with `url`, `interval`
(seconds or a duration such as `30s`, `5m`, or `1h`), `proxy`, and `header`
(a map of header names to strings or lists), in addition to `type = "file"`.
`path` is the cache path for HTTP providers.

Both frontends configure Linux attribution with `find-process-mode` (or
`find_process_mode` under `[general]` in native TOML). `off` disables
attribution; `strict` (the default) resolves only when a loaded rule needs UID
or process metadata. `always` resolves every TCP connection and transparent UDP flow,
while the `/proc` scan still runs only when process rules exist. Both
frontends support `UID`/`PROCESS-*` rules. UID works for local TCP
and transparent UDP. Process name/path are best-effort and require `/proc` readability
(same UID, or root/`CAP_SYS_PTRACE`). Forwarded or container traffic and SOCKS
UDP have no attributable tuple, so those conditions evaluate false and the
connection continues. See
[`docs/config.md`](config.md#56-process-and-uid-attribution-linux).

## Geo data

Native TOML can specify the standard V2Ray databases used by `GEOIP` and
`GEOSITE` rules.

```toml
[general]
geoip_path = "/path/to/geoip.dat"
geosite_path = "/path/to/geosite.dat"
```

For mihomo YAML, you can prepare trusted local copies of `GeoIP.dat` and
`GeoSite.dat` (or lowercase `geoip.dat`/`geosite.dat`) in the `-d` data
directory or the working directory. By default, `-d` is the configuration
file's parent directory. Explicit native TOML paths and the environment
variables `XUDAO_GEOIP_PATH` / `XUDAO_GEOSITE_PATH` take precedence over
data-directory discovery.

`GEOIP,LAN` and `GEOIP,PRIVATE` use built-in private ranges. GEOSITE supports
exact, suffix, keyword, and regex entries; `GEOSITE,code@attr` filters entries
by attribute before compilation. Regex entries use Rust regex syntax and are
bounded per code and attribute selection (512 entries, 2 KiB per pattern,
64 KiB combined). Invalid, unsupported, or oversized selections fail
configuration validation with `E_GEOSITE_REGEX` and the affected code; a failed
reload preserves the active snapshot. Each configured code has a compact matcher
shared across references. [Geo data configuration](config.md#geo-data) · [ADR 0017](adr/0017-bounded-geosite-regex.md)

On Linux, file-backed mihomo profiles, including YAML loaded from native TOML,
can use `geodata-mode: true` and `geodata-loader: standard` to fetch missing
databases from `geox-url.geoip` and `geox-url.geosite`. Readable local files
and caches matching the source URL take precedence.

With `dns.strict` on, `run`, `check` and SIGHUP require a local file or a
source-matching cache for every required managed database, including DNS-only
GeoSite. Missing data fails the load (`[dns-strict-geo]`); there is no initial
download or deferred retry. Scheduled direct updates use the active engine's
DNS for the origin and redirects. This is independent of the CLI `--strict` flag.

With `dns.strict` off:

- A cold `run` makes one direct attempt per missing database with a configured
  source, allowing up to five seconds each. On timeout, connection failure or
  HTTP error status, xudao logs `[geo-download-deferred]` and continues startup.
  Once listening, it immediately retries through the outbound selected by the
  active mode, even with `geo-auto-update` disabled.
- Online `check` (including `--strict`) and SIGHUP can download and cache
  data directly. A download error stops validation without a deferred retry.

With either DNS setting, `check --offline` only reads local files and matching
caches. It fails if required data is missing, even when only DNS needs GeoSite.

For deferred downloads, if a `geox-url` host needs a proxy, route retries
through a working outbound that does not depend on geo data. In `rule` mode,
you can place an explicit `DOMAIN` or `DOMAIN-SUFFIX` rule for each source
host before the final fallback and any broader rule that would match first.
For example, placing `DOMAIN,geo-origin.example.net,Proxy` before `MATCH,DIRECT`
routes retries for that host through an existing `Proxy` outbound.

**While a download is pending**, xudao skips each dependent top-level rule in
full, including nested `AND`, `OR` and `NOT` conditions. Traffic can reach a
later rule such as `MATCH,DIRECT` and bypass the proxy. The resolver skips
dependent `geosite:CODE` patterns in `nameserver-policy` and `fake-ip-filter`
and keeps the other DNS patterns. Once the download passes validation, new
flows use the restored rules and DNS patterns without a restart.

Without a local file, matching cache or configured source, the loader warns
and leaves dependent routing rules unexpanded. Both `check` and a cold `run`
reject those rules. If only DNS needs the missing GeoSite database, `run`
warns and skips those entries. An unreadable explicit path, malformed data or
a certificate verification failure still stops the load when the database is
required. [Automatic acquisition on Linux](config.md#automatic-acquisition-on-linux) · [ADR 0056](adr/0056-deferred-managed-geo.md)

## Reload

Send SIGHUP to validate and reload the configuration:

```sh
kill -HUP "$(pidof xudao)"
```

The daemon loads and validates the new file, builds and validates a complete new
routing snapshot, and publishes it atomically without re-executing or restarting
the process. New TCP connections and UDP flows use the new snapshot; established
flows keep the snapshot they started with. Rules, outbounds, proxy groups, DNS
nameservers and policies on the same listen address, sniffer settings, mode, geo
data, provider definitions, and the eBPF rule-map plan apply in process.
Connection tracking, health history, real-IP associations and valid selector
choices survive.

When both configurations use fake-IP with the same IPv4 network and prefix
length, the Linux daemon keeps eligible mappings, the allocation cursor and
unexpired address reservations. `profile.store-fake-ip` controls disk persistence only.
Provider-only and scheduled geo updates share the live allocator. [Reload details](config.md#57-in-process-reload)

Reload pauses new forwarded TC and local TCP DIRECT decisions before publishing the
userspace snapshot. Only `rule` mode can activate an eligible kernel plan.
UDP socket delivery stays active across [rule reloads](config.md#57-in-process-reload).
The [fast path section](linux-capture.md#ebpf-fast-path-linux) describes
eligibility, degraded publication and flow retention.

Invalid reloads keep the previous snapshot and log the error. Restart the daemon
to change `max_tcp_connections` or any of the following settings.

- the set, names, listen addresses, or protocols of non-transparent inbounds;
- the set, names, listen addresses, or `block_quic` of transparent inbounds;
- any `tun` change;
- any `[ebpf]` change (`enable`, `interfaces`, `require`, `max_rules`,
  `local_tcp`, `udp_socket`, or `tcp_socket`);
- enabling/disabling the DNS listener or changing its listen address;
- a change to the derived outbound socket mark.

API listen-address or secret changes are rejected before reload; the tracing
log-level filter is installed once, so a `log-level` change is reported through
the [API](control-api.md) but takes effect only after a process restart.

Provider updates serialize with SIGHUP. Each update uses the active provider
definitions and validates its dependent routes and groups. [Live provider updates](provider-live-updates.md)
