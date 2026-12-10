# HTTP provider download routing

[Chinese (Simplified)](i18n/zh-CN/provider-fetch-routing.md)

Set `proxy` on an HTTP proxy provider or HTTP rule provider to choose the
outbound or group used for downloads. mihomo YAML supports both provider types.
Native TOML supports HTTP rule providers.

```yaml
proxies:
  - { name: bootstrap, type: socks5, server: 192.0.2.10, port: 1080 }

proxy-groups:
  - { name: downloads, type: select, proxies: [bootstrap] }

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

On a cold `check` or `run`, a missing cache can be downloaded through a built-in
or static outbound, including through nested `select` groups. A saved selection takes precedence. A group without a saved choice uses
its configured `default-selected` if it matches an explicit member, or its
first member. For example, a `select` group with `[DIRECT, auto, default]`
starts on DIRECT when no default is configured. The `auto` and `default`
branches can still use the subscriptions being downloaded.

A group needs a seed when its saved choice, first member or configured default depends on
provider expansion, or when selection depends on health or load balancing.
A provider-derived outbound also needs a seed. The error
`provider-route-cache-required` identifies the cache path. A selected proxy
uses the runtime proxy transport and a failed route fails the download.
DIRECT origins can use hostnames and the configured direct DNS policy, with
static routes available for DNS upstreams. Providers without `proxy` keep the
existing direct download path. [CLI profile persistence](cli-profile.md)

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
On SIGHUP, explicit routes use existing caches, with literal-IP `DIRECT`
bootstrap still available. This avoids applying startup group defaults in
place of live selections.

Selectors use case-insensitive outbound and group names. Validation follows
nested select defaults against expanded members and checks possible members
of health-based and load-balancing groups. A selected provider node adds a
dependency on its supplying provider. Unknown selectors, cycles, empty
selectors, and selectors on file providers fail validation. A positive
interval schedules refresh with a 60-second minimum once a body is available.
After a transient cold-start failure, a deferred provider retries on a shorter
schedule using the same routing policy. An absent or zero interval disables
scheduled downloads. [Cold-start recovery](provider-live-updates.md#startup-during-an-http-outage)

## Routing and HTTP limits

The scheduler uses the current selection and health policy of the named
outbound or group. Providers bypass the traffic mode and rule list. A failed
route or download leaves the cache in place. For direct routing, explicitly
choose `DIRECT` or select a configured DIRECT group member. The engine's
outbound socket mark and DNS policies apply. A proxied origin hostname is sent
to the outbound as a hostname. Proxy endpoint names use the proxy-server DNS
policy, and DIRECT origin names use the direct DNS policy.

When `dns.ipv6` is enabled, a hostname-based HTTPS provider on `DIRECT` can
use either address family. A and AAAA lookups run independently through the
direct DNS policy. Both connections use the outbound socket mark. The first
connection to verify TLS for the origin carries the GET and its configured
headers. Both attempts share the download deadline.

Routed downloads use HTTP/1.1 over the selected outbound. HTTPS verifies the
origin with the built-in public trust roots. Each download has a ten-second
total deadline, an 8 MiB body limit, and up to ten same-origin redirects
through the same outbound. The client accepts identity content encoding and
ordinary chunked transfer framing. Use `header` for origin-specific headers
such as `Authorization` and `User-Agent`. Supply credentials through headers
or the configured outbound. Routed URLs reject user information, and the
client owns authority, connection, request framing, and encoding headers.

The daemon validates a changed download against the active configuration and
its peer providers. Scheduled and manual updates use the same transaction. A
rejected download preserves the previous cache and routing snapshot. Each
successful update atomically replaces changed cache bytes with mode `0600`
and publishes its snapshot for new flows. [Live provider updates](provider-live-updates.md) · [ADR 0020](adr/0020-provider-fetch-routing.md)

Android protected mode blocks remote provider downloads, including cold-start
bootstrap and scheduled routed downloads. The planned embedded forwarder must
validate local provider data before service activation. [Android socket protection](android-socket-protection.md#socket-paths)
