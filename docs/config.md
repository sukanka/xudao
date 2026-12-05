# Configuration

Status: draft. The TOML schema is not final; lock it with an ADR before treating
it as stable.

## 1. Goals

- **Native TOML is canonical** for new deployments and for xudao-specific
  features.
- **mihomo YAML is a compatibility frontend**: supported mihomo configurations
  load without manual rewriting.
- Both formats map into one canonical in-memory model. No component may branch on
  the source format.
- Validation happens before any socket, route, or eBPF state is changed.
- Reload is atomic: an invalid reload keeps the previous configuration.

"Compatible mihomo YAML subset" means the documented set of fields and semantics
implemented by xudao. It is not a promise to silently emulate unimplemented
features:

- Unknown keys produce warnings.
- A known key that requests an unsupported active feature fails with a clear
  error and the config path.
- Security-sensitive keys fail closed.

## 2. Pipeline

```text
TOML frontend ─┐
               ├─> canonical model ─> validate ─> compile rules/DNS ─> snapshot
mihomo YAML ───┘
```

The canonical model contains:

- general settings, mode, log level;
- inbounds (mixed, SOCKS, HTTP, TUN, transparent);
- outbounds and transports;
- proxy groups;
- rules and rule providers;
- DNS policy;
- API settings;
- datapath/TUN settings;
- xudao extensions.

Identifiers (proxy names, group names, rule-provider names) are preserved from
the source where possible so the API and subscriptions remain compatible.

## 3. Format selection

Planned CLI behavior:

```sh
xudao run --config xudao.toml
xudao run --config config.yaml
xudao run --config - --config-format toml
xudao config check --config config.yaml
xudao config convert --from mihomo-yaml --to toml
```

- `.toml` selects the native frontend.
- `.yaml`/`.yml` selects the mihomo frontend.
- `--config-format` overrides extension detection.
- Reading from stdin requires an explicit format.
- A future `xudao:` block may identify the format explicitly.

## 4. Native TOML

Draft shape; names and nesting may change before the schema is locked.

```toml
version = 1

[general]
mode = "rule"          # rule | global | direct
log_level = "info"

[api]
listen = "127.0.0.1:9090"
secret = "${XUDAO_API_SECRET}"

[inbounds.mixed]
listen = "127.0.0.1:7890"

[inbounds.tun]
enable = true
stack = "lwip"
mtu = 1500
auto_route = true

[inbounds.tproxy]
listen = "0.0.0.0:7891"
transparent = true

[outbounds.socks]
type = "socks5"
server = "127.0.0.1"
port = 1080

[outbounds.proxy]
type = "shadowsocks"
server = "example.com"
port = 8388
method = "2022-blake3-aes-128-gcm"
password = "${SS_PASSWORD}"

[proxy-groups.select]
type = "select"
proxies = ["proxy", "direct"]

[[rules]]
type = "domain-suffix"
value = "example.com"
target = "proxy"

[[rules]]
type = "match"
target = "direct"

[dns]
enable = true
listen = "127.0.0.1:1053"
mode = "redir-host"
nameservers = ["1.1.1.1:53", "8.8.8.8:53"]
```

`inbounds.tproxy` is Linux-only. It requires root (or the required
capabilities), `nft`, and `iproute2`. The initial implementation captures TCP;
when `dns.enable` is set, IPv4 DNS on port 53 is redirected to the xudao DNS
service, which forwards to the configured upstreams and records a TTL-bounded
IP-to-domain map. `nameservers` accepts bare IPs and `udp://` or `tcp://`
endpoints; truncated UDP answers are retried over TCP. General UDP capture,
DoH/DoT upstreams, and fake-IP are pending; `mode = "redir-host"` is the
effective behavior.

`block_quic` defaults to true for transparent inbounds and drops UDP/443 so
browsers fall back to TCP instead of bypassing the proxy. Set it to false if
QUIC should go direct. Hysteria2 uses UDP; when its server port is 443,
`block_quic` must be false or config validation fails.

Proxy groups are supported for `select`, `url-test`, `fallback`, and
`load-balance`. `url-test`, `fallback`, and `load-balance` groups run periodic
HTTP/HTTPS health checks, and `select` groups can be changed through the control
API. Health-check settings are optional:

```toml
[proxy-groups.auto]
type = "url-test"
proxies = ["proxy", "direct"]
url = "http://www.gstatic.com/generate_204"  # default
interval = "5m"                              # seconds or duration, default 300s
tolerance = 50                               # milliseconds, url-test only
```

`url-test` chooses the member with the lowest observed latency, keeping the
current member when it is within `tolerance`. `fallback` chooses the first
healthy member. `load-balance` rotates over healthy members. A group with no
healthy member falls back to its first member. `lazy` is accepted with a
warning; checks run unconditionally. Nested groups are probed through the
outbound currently resolved for each member. Health results and recent history
are exposed through `/proxies`; active connections are exposed through
`/connections`.

`GEOIP` and `GEOSITE` rules are expanded at load time from `geoip.dat` and
`geosite.dat`. Set `general.geoip_path` / `general.geosite_path`, use
`XUDAO_GEOIP_PATH` / `XUDAO_GEOSITE_PATH`, or place the files in the working
directory. Regex GEOSITE entries are skipped with a warning. File-based rule
providers are supported; remote (HTTP) providers, subscriptions, and provider
refresh are not implemented yet.

Rules:

- `version` is required for native configs; migrations are explicit.
- `${VAR}` expands environment variables. Missing variables are errors unless the
  field is optional and marked with a default.
- Secrets should come from environment variables, a secret file, or the API, not
  from world-readable config.
- Unknown tables/keys warn; misspelled security keys are errors.
- Durations use explicit units (`30s`, `5m`); sizes use bytes or IEC units.
- Addresses use `host:port`; IPv6 literals use brackets.

## 5. mihomo YAML frontend

The frontend is a typed mapping layer, not a generic YAML-to-TOML dump. It should
cover, in order of implementation:

- `mixed-port`, `port`, `socks-port`, `allow-lan`, `bind-address`, `mode`,
  `log-level`, `ipv6`;
- `proxies` and the supported proxy types;
- `proxy-groups` and their policies;
- `rules`, `sub-rules`, `rule-providers`;
- `dns` (nameservers, fallback, fake-IP, policy, hosts);
- `tun` (enable, stack, device, auto-route, route-address, DNS hijack);
- `listeners`;
- `external-controller`, `secret`, `external-ui`;
- `profile`, `geodata-mode`, `geo-auto-update`, `geox-url` where supported.

Compatibility rules:

- Preserve proxy/group names exactly.
- Preserve rule order; rule order is semantic.
- Unsupported proxy types are errors when referenced; unused unsupported entries
  may warn.
- Unsupported rule types are errors unless they can be proven unreachable; do not
  silently ignore an active rule.
- `xudao:` is the extension namespace for options with no mihomo equivalent.
- Anchors and aliases are allowed within limits; merge keys are resolved with a
  documented policy.
- Duplicate keys are errors.
- YAML tags are rejected unless explicitly supported.
- Bound file size, nesting depth, alias count/expansion, and string length.

Supported rule types are `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`,
`SRC-IP-CIDR`, `DST-PORT`, `SRC-PORT`, `IN-PORT`, `IN-NAME`, `NETWORK`, `MATCH`,
`GEOIP`, `GEOSITE`, and the logical `AND`/`OR`/`NOT` groups. Logical rules use
mihomo's parenthesized condition syntax:

```yaml
rules:
  - AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),proxy
  - NOT,((IN-NAME,lan)),proxy
  - MATCH,DIRECT
```

Native TOML expresses the same conditions with a `rules` array:

```toml
[[rules]]
type = "and"
target = "proxy"
rules = [
  { type = "domain-suffix", value = "example.com" },
  { type = "dst-port", value = 443 },
]

[[rules]]
type = "match"
target = "DIRECT"
```

`IN-NAME` matches the inbound name and `IN-PORT` matches its listen port.
`SRC-IP-CIDR` and `SRC-PORT` use the client address reported by the datapath.
`GEOIP`/`GEOSITE` are expanded at load time and are rejected inside logical
rules; process and UID rules are not implemented.

File-based rule providers are supported in both frontends. `RULE-SET` expands in
place at load time, so rule order is preserved and `/rules` shows the expanded
rules:

```yaml
rule-providers:
  ads:
    type: file
    behavior: domain
    format: yaml # yaml (default) or text
    path: ./rules/ads.yaml
rules:
  - RULE-SET,ads,REJECT
```

```toml
[rule-providers.ads]
type = "file"
behavior = "domain"
path = "./rules/ads.yaml"

[[rules]]
type = "rule-set"
provider = "ads"
target = "REJECT"
```

`behavior` is `domain`, `ipcidr`, or `classical`. Domain entries use suffix
semantics and may start with `+.` or `.`; wildcards are rejected. `ipcidr`
entries set `no-resolve`. Classical entries are full rules without a target and
must not contain `MATCH`. Paths are resolved relative to the config file. File
providers are loaded once; `interval`, `url`, and remote HTTP providers are not
implemented. Limits are 8 MiB per file, 100,000 entries, and 4096 bytes per
entry.

## 6. Canonical semantics

- **Rule order:** first match wins unless the rule type documents otherwise.
- **Proxy groups:** health checks are side-effect free and do not rewrite the
  configured member list.
- **DNS:** fake-IP and redir-host behavior is explicit in config; no hidden
  fallback that changes routing.
- **TUN:** missing privileges fail at validation/startup, not mid-traffic.
- **Transparent capture:** when the configured backend cannot preserve the
  original destination or cannot evaluate a rule type, the flow punts to
  userspace.
- **Reload:** new connections use the new snapshot; existing connections keep
  their original outbound selection unless explicitly migrated.
- **Runtime mode:** `PATCH /configs` changes `mode` for new connections through
  the control API. Existing connections keep their outbound selection, and the
  change is not written back to the configuration file.

## 7. Validation

Validation produces stable error codes and paths:

```text
E_CONFIG_PARSE       malformed TOML/YAML
E_CONFIG_SCHEMA      unknown/invalid field
E_CONFIG_SECURITY    insecure or conflicting security setting
E_CONFIG_UNSUPPORTED known mihomo feature not implemented
E_CONFIG_BOUNDS      file/depth/alias/regex limit exceeded
```

A validation report lists warnings (unknown keys, ignored deprecated keys) and
errors. Startup and reload use the same validator.

## 8. Compatibility tests

- A corpus of real mihomo configurations, including proxy groups, DNS, TUN, and
  rule providers.
- Golden canonical-model snapshots, not byte-for-byte YAML equality.
- Negative tests: unsupported active features, duplicate keys, oversized input,
  alias bombs, invalid regex.
- Wire-level interop tests against mihomo/sing-box peers for supported protocols.
- `xudao config convert` round-trip tests: mihomo YAML -> canonical -> TOML ->
  canonical must be semantically stable.

## 9. Open questions

1. Final TOML table/key naming and whether `version` is an integer or SemVer.
2. Whether `proxies`/`proxy-groups` stay map-like in TOML or become arrays with
   explicit `name` fields.
3. Exact mihomo compatibility level per release; publish a support matrix.
4. Environment-variable expansion syntax and secret-file precedence.
5. Whether YAML `profile` store/merge behavior is supported or rejected.
6. Whether the API can rewrite config or only reload it.
