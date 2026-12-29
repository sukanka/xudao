# Control API

[README](../README.md) · [Chinese (Simplified)](i18n/zh-CN/control-api.md)

Enable the API with an `[api]` block:

```toml
[api]
listen = "127.0.0.1:9090"
# secret = "change-me"
```

```sh
curl http://127.0.0.1:9090/version
curl http://127.0.0.1:9090/configs
curl http://127.0.0.1:9090/proxies
curl http://127.0.0.1:9090/group
curl http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/providers/proxies
curl http://127.0.0.1:9090/providers/proxies/subscription
curl http://127.0.0.1:9090/providers/rules
curl http://127.0.0.1:9090/providers/rules/ads
curl -X PUT http://127.0.0.1:9090/providers/proxies/subscription
curl -X PUT http://127.0.0.1:9090/providers/rules/ads
curl http://127.0.0.1:9090/rules
curl http://127.0.0.1:9090/connections
curl http://127.0.0.1:9090/memory
curl 'http://127.0.0.1:9090/dns/query?name=example.org&type=AAAA'
curl -X POST http://127.0.0.1:9090/cache/dns/flush
curl -X POST http://127.0.0.1:9090/cache/fakeip/flush
curl -X DELETE http://127.0.0.1:9090/connections
curl -X PUT -H 'Content-Type: application/json' \
  -d '{"name":"proxy"}' http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/proxies/GLOBAL
curl -X PUT -H 'Content-Type: text/plain;charset=UTF-8' \
  -d '{"name":"auto"}' http://127.0.0.1:9090/proxies/GLOBAL
curl -X PATCH -H 'Content-Type: application/json' \
  -d '{"mode":"global"}' http://127.0.0.1:9090/configs
curl 'http://127.0.0.1:9090/proxies/DIRECT/delay?url=http://www.gstatic.com/generate_204'
curl 'http://127.0.0.1:9090/group/auto/delay?url=http://www.gstatic.com/generate_204'
curl http://127.0.0.1:9090/providers/proxies/subscription/healthcheck
```

`GET /configs` reports the dashboard-relevant general settings: `mode`,
`log-level`, `port` (the HTTP inbound), the xudao `http-port` alias for the same
port, `socks-port`, `mixed-port`, `allow-lan`, `bind-address`, `ipv6`,
`unified-delay`, `tcp-concurrent`, `find-process-mode`, `interface-name`,
`routing-mark`, and `sniffing`. `secret` is never returned. `tun`,
`redir-port`, and `tproxy-port` are not reported because the engine does not
expose runtime TUN state and the hybrid transparent inbound cannot distinguish
REDIRECT from TPROXY.

`GET /group` lists the active proxy groups in a `proxies` array using declared
TOML or YAML order; group entries in `/proxies` follow the same order, and the
runtime-only `GLOBAL` is listed last. `GET /group/<name>` returns one group by
its exact name. Both routes accept a trailing slash.
`/proxies` and `/providers/proxies` report the same `alive`, `delay`, and
recent `history` for each provider node. `/proxies` includes `icon` for groups
that set one. Groups also carry `type`, `now`, `all`, `alive`, `delay`, and
`history`; `url-test` and `fallback` groups also carry `fixed`, the manually
fixed member or an empty string when automatic. `now` names the selected member
and can differ from `fixed` while health fallback applies. For nested groups,
`delay` and `history` follow the selected TCP path to its final outbound.
If that outbound has no current measurement, `delay` is `0`. Reading the
preview does not advance a `load-balance` group.
`GET /proxies/<name>` returns the same object for one
proxy or group and 404s when the name is unknown. `/providers/proxies`,
`/providers/proxies/<name>`, `/providers/rules`, and `/providers/rules/<name>`
expose Clash-compatible provider metadata, including per-node type, liveness,
delay, history, and rule counts. `/rules` returns the configured rules, not
their expanded provider entries: a `RULE-SET`, `GEOSITE`, or `GEOIP` entry is one
rule whose payload is the provider name or geo code, matching mihomo.
`GET /connections` returns a snapshot of tracked connections with byte counters,
routing metadata, and process RSS. A WebSocket upgrade streams the same snapshots
immediately and then every `interval` milliseconds (250–60,000, default 1,000).
On Linux, `tcpAdmission` reports the effective limit, occupied slots including
pending handshakes, and [admission counters](config.md#58-control-api-compatibility).
Linux snapshots also include `udpQueues` with transparent UDP queue limits,
reservations, peaks and drops.
`DELETE /connections` or `DELETE /connections/<id>` cancels tracked TCP and UDP
flows, including pending outbound setup.

On Linux, each connection's existing `metadata` fields are unchanged, and it
also carries `domainSource` and `domainStatus` as lower-case strings.
`domainSource` is one of `unknown` (default, no routing name), `explicit-proxy`,
`fake-ip`, `http-host`, `tls-sni`, `quic-sni`, `dns-question`, or
`dns-association`. `domainStatus` is one of `known`, `unknown` (default),
`ambiguous`, `consensus`, or `conflict`. The API reports one source and status
and never returns a candidate list.

When Linux domain routing selects a fallback, `rule` is `DomainConsensus`,
`UnknownDomain`, `AmbiguousDomain`, or `ConflictingMetadata`. See
[Linux domain routing](config.md#linux-domain-routing).

`/traffic` is a WebSocket that sends Clash-style
`{"up":<delta>,"down":<delta>}` messages once per second. `/logs` is a
WebSocket that streams `{"type":"info","payload":"..."}` records from the
daemon's tracing log. Each controller has eight WebSocket slots for `/traffic`,
eight for `/logs` and eight shared by `/connections` and `/memory`. Excess
upgrades return HTTP 429. A five-second write timeout closes slow streams.
All four streams answer Ping with a Pong carrying the same payload, even
when idle. A valid Close frame receives a Close reply before disconnection.

`GET /proxies/<name>/delay?url=...` runs an on-demand HTTP(S) probe through the
selected route, records a successful result, and returns `{"delay":<ms>}`.
Failures return 504. `GET /group/<name>/delay?url=...` returns a map of member
names to delays, using `0` for failed members or members the probe could not
start before the deadline. Dashboard probes share the 16-probe concurrency
limit with scheduled health checks. Both endpoints accept `timeout` in
milliseconds (1–60,000, default 5,000). A group shares one deadline across
all members, including time spent waiting for a probe slot. `expected`
accepts exact HTTP codes and inclusive ranges separated by `/` or `,`, such
as `200/204,400-404`. Use `expected=*` or `expected=` to accept any status.
Omitting `expected` accepts any 2xx status. Invalid options return 400.

`GET /providers/proxies/<name>/healthcheck` shares the same 16 probe slots.
It probes every node using the provider's health-check URL and `expected-status`.
The defaults are the standard health URL and any 2xx status. Each node's
`timeout` starts when it gets a slot. HTTP 204 means the batch finished,
even if some probes failed.

Each dashboard delay or health-check request keeps the group membership and
manual selections it started with, including while queued. Only successful
probes update history, and results from a retired configuration cannot update
the replacement's history.

Enabled providers also check all their nodes on an independent schedule.
Lazy providers start on first use. PUT on
`/providers/proxies/<name>` or `/providers/rules/<name>` waits for the named
update and returns 204 on success. [Live provider updates](provider-live-updates.md)

`GET /memory` returns one `{"inuse":<resident-bytes>,"oslimit":0}` snapshot on
Linux and Android. A WebSocket upgrade sends the first sample immediately and
then one sample per second. The controller shares process RSS samples between
`/memory` and `/connections`. When a controller secret is configured, dashboards
can pass it as a URL-encoded `token` on WebSocket upgrades. HTTP requests use
`Authorization: Bearer <secret>`.

In `global` mode, new flows use the target shown by `GET /proxies/GLOBAL`.
A configured `GLOBAL` group or outbound keeps its own policy. Otherwise xudao
creates a runtime-only `Selector` containing all other groups in declared order
then all outbounds in their existing order, including `DIRECT` and `REJECT`.
Until you choose a member or restore a valid choice, it uses the first group by
name, then the first proxy by name, then `DIRECT`.

`PUT /proxies/<name>` with `{"name":"<member>"}` changes the member of a
`select`, `url-test`, or `fallback` group without switching modes and returns
`200` with `{}`. For `url-test` and `fallback`, it also stores a fixed
preference; `DELETE /proxies/<name>` clears it, resumes automatic selection,
and returns `204`. `load-balance` groups are not selectable. A `url-test`
preference resumes when the member recovers, while a `fallback` preference is
cleared after the fixed member's health checks reach the configured
`max-failed-times` threshold. Changes apply to new flows, and existing
connections keep their member. For UDP, an automatic group honors the fixed
member only while it is healthy, UDP-capable, and not cooling; otherwise the
normal UDP fallback order applies. A `select` group uses its chosen member
as-is. When `GLOBAL` is a group, `PUT /proxies/GLOBAL` follows its configured
kind (`Selector`, `url-test`, or `fallback`); pick a name from `all` to change
the current member (`now`). `PATCH /configs` sets `rule`, `global`, or `direct`
for new flows and returns `204` even if the mode is already active. Existing
flows keep their routes and the configuration file stays unchanged.

Mode changes work after optional eBPF fallback. If the requested mode conflicts
with `ebpf.require = true` or xudao cannot switch safely, PATCH returns
`409 Conflict` and leaves active routing unchanged. `PUT` and `PATCH` accept
size-limited JSON with `application/json`, `text/plain` (as sent by
MetaCubeXD), or no `Content-Type`. Keep bearer authentication and the CORS
allowlist in place.
[Dashboard switching](config.md#dashboard-proxy-selection-and-mode-switching)

Browser dashboards can use the mihomo YAML `external-controller-cors` block:

```yaml
external-controller-cors:
  allow-origins:
    - https://dashboard.example
  allow-private-network: true
```

When configured, allowed origins receive `Access-Control-Allow-Origin` and
`Vary: Origin`, and preflight requests are answered without a secret because
browsers do not attach `Authorization` to preflight. CORS is disabled when the
block is absent, and native TOML does not expose it yet. The API never sets
`Access-Control-Allow-Credentials`.

Without a controller secret, xudao checks browser origins before upgrading
`/connections`, `/memory`, `/traffic` or `/logs`, changing modes or selections,
flushing caches, refreshing providers, closing connections, running proxy or
group delay probes, checking provider health or serving `/dns/query`.
Cross-origin requests must match an entry in `allow-origins` or its explicit
wildcard `"*"`. This includes valid custom app origins such as `app://dashboard`
and the literal lowercase `Origin: null` sent by some local files and WebViews.
To list that origin in YAML, use the quoted string `"null"`. Malformed origins
are rejected even with the wildcard.

For a same-origin HTTPS dashboard behind a reverse proxy, preserve
`Host` and `Sec-Fetch-Site: same-origin` or list its origin. Disallowed origins
and `cross-site` or `same-site` requests missing `Origin` receive `403 Forbidden`
before the operation runs. Authenticated requests, clients sending neither
`Origin` nor `Sec-Fetch-Site`, and ordinary HTTP snapshots are unaffected.

**CORS cannot replace authentication.** On a controller without a secret,
`"*"` permits any valid origin, even on loopback.

`GET /dns/query?name=example.org&type=A` returns real DNS records from the
current resolver, including its nameserver policy and cache. An in-flight
query keeps its resolver and routes through a reload. `type` defaults
to `A`. A DNS reply such as `NXDOMAIN` returns HTTP 200 with the numeric DNS
`Status`. A disabled resolver or failed exchange returns 500. Each controller
admits 16 concurrent queries with a five-second deadline. Invalid input
returns 400 and a full controller returns 429.

`POST /cache/dns/flush` clears ordinary DNS answers and returns an empty 204,
including when DNS is disabled. Live fake-IP mappings and the reservations
from an earlier fake-IP flush survive. Both flush endpoints use the same
bearer and browser-origin checks. [DNS and group API](config.md#58-control-api-compatibility)

`POST /cache/fakeip/flush` clears the current resolver’s domain-to-fake-IP and
reverse mappings and returns `204 No Content`. Established TCP connections and
UDP flows continue. Clients opening a new connection to a flushed address must
resolve the name again. The resolver reserves flushed addresses for at least
one current answer TTL and until any older A answers expire. An eligible A query returns
`SERVFAIL` while the pool has no safe address. On a secretless controller, a
cross-origin browser flush requires an allowed CORS origin. [ADR 0023](adr/0023-fake-ip-cache-flush.md)

Outside loopback, a missing, empty or whitespace-only `secret` triggers the
`[api-secret-blank]` configuration warning in both TOML and mihomo YAML.
Startup continues with the configured listen address and credentials.
With a missing or empty secret, anyone who can reach the API can change
routing without authentication. For `Authorization: Bearer <secret>`, xudao
uses the exact nonempty value, including whitespace.
[Controller access](config.md#controller-and-proxy-access)
