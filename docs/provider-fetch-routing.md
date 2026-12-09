# HTTP provider download routing

[Chinese (Simplified)](i18n/zh-CN/provider-fetch-routing.md)

Set `proxy` on an HTTP proxy provider or HTTP rule provider to choose the
outbound or group used for scheduled downloads. mihomo YAML supports both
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

Seed each explicitly routed provider's `path` with a valid provider document
before the first `check` or `run`. Resolve relative paths against `-d` when
set and against the configuration file's parent otherwise. Use a trusted copy
of the subscription or rule set and give each provider its own cache path.
The loader uses existing caches offline. A missing cache for an explicit
selector, including `DIRECT`, fails with `provider-route-cache-required` and
identifies the cache to seed. Providers without `proxy` keep the existing
direct cache-miss and scheduled download behavior.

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

A changed body replaces its cache atomically with mode `0600`. Changes in one
refresh round request a single validated reload. If the downloaded bytes are
malformed, the running engine keeps the previous snapshot and the cache
contains the downloaded bytes. Restore a valid cache or wait for a later
valid refresh before reloading.

[ADR 0020](adr/0020-provider-fetch-routing.md)
