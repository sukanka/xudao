# HTTP provider download routing

[Chinese (Simplified)](i18n/zh-CN/provider-fetch-routing.md)

Set `proxy` on an HTTP proxy provider or HTTP rule provider to choose the
outbound or group used for scheduled and on-demand downloads. mihomo YAML supports both
provider types. Native TOML supports HTTP rule providers.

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

The loader uses existing caches offline. Relative paths resolve against `-d`
when set and against the configuration file's parent otherwise. Use a trusted
copy of the subscription or rule set when seeding a cache, and give each
provider its own cache path.

On a cache miss, `check` and `run` can bootstrap an explicitly selected
`DIRECT` origin with an IPv4 or IPv6 literal. This uses the runtime DIRECT
transport and socket mark, with the same HTTP and TLS limits as a scheduled
routed download. For a hostname, the engine's direct DNS policy can depend on
an outbound or rule supplied by a provider, so bootstrap requires an existing
seed. A named proxy or group also requires a seed. The error
`provider-route-cache-required` identifies the path to seed. Providers without
`proxy` keep the existing direct download path.

The loader holds cache-miss downloads in memory until it has validated the
complete configuration. The CLI also validates the engine snapshot before
publishing new seeds. Bootstrap staging is limited to 64 MiB in aggregate.

Selectors use case-insensitive outbound and group names. Choose a route that
is independent of the provider being downloaded. For example, a subscription
cannot select a group that uses that subscription, even if the group also has
a static member. An outbound supplied by another provider can serve as the
route when the dependencies are acyclic and the needed caches are available.
Unknown selectors, cycles, empty selectors, and selectors on file providers
fail validation. A positive interval schedules refresh with a 60-second
minimum. An absent or zero interval disables scheduled downloads.

## Routing and HTTP limits

The scheduler uses the current selection and health policy of the named
outbound or group. Providers bypass the traffic mode and rule list. A failed
route or download leaves the cache in place. For direct routing, explicitly
choose `DIRECT` or select a configured DIRECT group member. The engine's
outbound socket mark and DNS policies apply. A proxied origin hostname is sent
to the outbound as a hostname. Proxy endpoint names use the proxy-server DNS
policy, and DIRECT origin names use the direct DNS policy.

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

Android protected mode blocks remote provider downloads, including literal-IP
`DIRECT` bootstrap and scheduled routed downloads. The planned embedded forwarder must
validate local provider data before service activation. [Android socket protection](android-socket-protection.md#socket-paths)
