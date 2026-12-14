# HTTP provider download routing

[Chinese (Simplified)](i18n/zh-CN/provider-fetch-routing.md)

Set `proxy` on an HTTP proxy provider or HTTP rule provider to choose the
outbound or group used for downloads. mihomo YAML supports both provider types.
Native TOML supports HTTP rule providers.

```yaml
proxies:
  - {name: bootstrap, type: socks5, server: 192.0.2.10, port: 1080}

proxy-groups:
  - {name: downloads, type: select, proxies: [bootstrap]}

proxy-providers:
  subscription:
    type: http
    url: https://providers.example/subscription.yaml
    path: cache/subscription.yaml
    interval: 3600
    proxy: downloads

rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://providers.example/ads.yaml
    path: cache/ads.yaml
    interval: 3600
    proxy: downloads
```

```toml
[rule-providers.ads]
type = "http"
behavior = "domain"
url = "https://providers.example/ads.yaml"
path = "cache/ads.yaml"
interval = "1h"
proxy = "downloads" # A configured outbound or group
```

## Startup and reload

The loader uses existing caches offline. Use a trusted copy of the
subscription or rule set when seeding a cache, and give each provider its own
cache path. [Provider cache paths](config.md#5-mihomo-yaml-frontend)

With [strict DNS](config.md#strict-dns), omitting `proxy` keeps the HTTP(S)
connection direct but uses the engine's `DIRECT` transport for initial, scheduled
and manual downloads. Origin names follow strict target DNS. The routed client's
same-origin redirect and header limits apply even to an IP-literal URL. Explicit
selectors still win. Neither DNS nor route failure falls back to the separate
direct client. If no safe bootstrap transport is available, supply a seed cache
(`[dns-strict-provider]` for an untagged provider). With strict DNS off, omitting
`proxy` uses the separate direct downloader.

On a cold online `check` or `run`, a missing cache can be downloaded through a known
outbound, including through nested `select` groups. A valid saved selection
takes precedence over a matching `default-selected` and the first member.
The loader can use members expanded from local files, caches, and downloads
staged during the same load. It uses the configured group filters and order.
For example, a `select` group with `[DIRECT, auto, default]`
starts on DIRECT when no default is configured. The `auto` and `default`
branches can still use the subscriptions being downloaded.

A valid selector that needs live group selection or unavailable subscription
members leaves its provider pending with a `provider-route-pending` warning.
`check` validates the configuration and available bodies. `run` also tries
the pending download as soon as the provider worker starts, through the
original selector. A zero or omitted interval gives that provider one
post-start attempt and allows manual updates. A positive interval enables
retries and regular polling after recovery. An unreadable saved-selection
snapshot still requires a seed when it prevents resolving the cold route.
For an explicit selector, a missing cache with no routed bootstrap transport
reports `provider-route-cache-required`. A selected proxy uses the runtime proxy
transport and a failed route fails the download.
DIRECT origins can use hostnames, with static routes available for DNS
upstreams. [CLI profile persistence](cli-profile.md)

During a routed cold load, a DNS upstream can name a group omitted from the
startup routing table because its live selection depends on subscriptions.
That dependency can pass through other groups. A startup `select` follows only
its chosen member. A declared `empty-fallback`, including `REJECT`, remains
active in the live configuration. The bootstrap resolver skips pending routes
and can still try its other configured candidates. If those candidates only
yield no addresses, DNS refusal, or temporary transport errors, the missing
DNS route can defer the provider with `fetch-transport`. Unknown DNS selectors
and routes that explicitly select `REJECT` remain hard failures. The provider
keeps its configured download route.

Cold routed downloads use the configured TCP concurrency and keep-alive settings.
For a literal-IP origin on the selected `DIRECT` outbound, the dialer uses the
IP and the outbound socket mark. Hostname resolution uses a bootstrap resolver
that can load GeoSite DNS matchers from a local `.dat` file.
The loader opens the managed geo bundle after provider expansion, so DNS policies
that depend solely on that bundle take effect in the final engine and its provider
refreshes. [Managed geo data](config.md#automatic-acquisition-on-linux)

The loader holds cache-miss downloads in memory until it has validated the
complete configuration. The CLI also validates the engine snapshot before
publishing new seeds. Bootstrap staging is limited to 64 MiB in aggregate.
On SIGHUP, explicit routes and strict untagged downloads need existing caches,
except that `DIRECT` can still download from an IP-literal origin. This avoids
applying startup group defaults in place of live selections.

Selectors use case-insensitive outbound and group names. Validation follows
nested select defaults against expanded members. A selected provider node
adds a dependency on its supplying provider. Health-based and load-balancing
groups need an independent usable branch, which can come from a provider
that can initialize independently. Temporary empty-group fallbacks cannot
satisfy a download dependency. A live download fails if the current selection
leads through a group to its temporary empty fallback while it awaits
subscription members. The same outbound remains usable when selected through
an independent branch. Unknown selectors, unrooted dependency
cycles, empty selectors, and selectors on file providers fail validation.

With a positive `interval`, the worker retries a transient cold-start failure
through the configured route after one second. Further failures back off to a
maximum of 30 seconds. Once a body is accepted, regular polling uses the
configured interval with a 60-second minimum. [Cold-start recovery](provider-live-updates.md#startup-with-unavailable-http-provider-bodies)

## Routing and HTTP limits

The scheduler uses the current selection and health policy of the named
outbound or group. Traffic mode and rules do not select the provider download
route, but `respect_rules` can still route its DNS upstreams. A failed route
or download leaves the cache in place. For an explicit direct route, choose
`DIRECT` or select a configured DIRECT group member. The engine's
outbound socket mark and DNS policies apply. A proxied origin hostname is sent
to the outbound as a hostname. Proxy endpoint names use the proxy-server DNS
policy. DIRECT origin names use strict target DNS when enabled and the
configured direct DNS policy otherwise.

When `dns.ipv6` is enabled, a hostname-based HTTPS provider on `DIRECT` can
use either address family. A and AAAA lookups run independently under the
same target DNS policy. Both connections use the outbound socket mark. The first
connection to verify TLS for the origin carries the GET and its configured
headers. Both attempts share the download deadline. A successful DNS reply
without an address for one family leaves the other family eligible. When
neither family connects and verifies TLS, a missing family address can be
combined with a temporary failure such as DNS SERVFAIL, a refused connection,
or a TLS socket timeout to defer a cold provider. A hard error takes precedence
over a temporary failure or deadline if neither family succeeds.

Routed downloads use HTTP/1.1 over the selected outbound. HTTPS verifies the
origin with the built-in public trust roots. Each download has a ten-second
total deadline, an 8 MiB body limit, and up to ten same-origin redirects
through the same outbound. The client accepts identity content encoding and
ordinary chunked transfer framing. Use `header` for origin-specific headers
such as `Authorization` and `User-Agent`. Supply credentials through headers
or the configured outbound. Routed URLs reject user information, and the
client owns authority, connection, request framing, and encoding headers.

Temporary DNS or connection failures on a selected proxy can also defer a cold
provider. Each retry uses the configured selector and proxy-server DNS policy.
A peer closing the connection during the TLS handshake can be temporary.
Certificate, pin, and TLS protocol failures remain hard, as do incomplete HTTP
bodies, REJECT, and socket marking or protection failures. DNS refusal remains
hard when no configured DNS route is waiting on startup subscription members.

The daemon validates a changed download against the active configuration and
its peer providers. Scheduled and manual updates use the same transaction. A
rejected download preserves the previous cache and routing snapshot. Each
successful update atomically replaces changed cache bytes with mode `0600`
and publishes its snapshot for new flows. [Live provider updates](provider-live-updates.md) · [ADR 0020](adr/0020-provider-fetch-routing.md)

Android protected mode blocks remote provider downloads, including cold-start
bootstrap and scheduled routed downloads. The planned embedded forwarder must
validate local provider data before service activation. [Android socket protection](android-socket-protection.md#socket-paths)
