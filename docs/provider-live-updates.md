# Updating a provider in a running daemon

[Chinese (Simplified)](i18n/zh-CN/provider-live-updates.md)

A proxy or rule provider can be refreshed on its configured interval or through
the Clash controller. Native TOML and mihomo YAML support rule providers.
Proxy subscriptions use the mihomo YAML frontend. Each operation takes the
provider definition from the active configuration. Use SIGHUP to apply edits
to the main configuration or to replace several interdependent providers together.

## Controller requests

Use PUT on the provider detail URL with an empty body. Send the controller's
configured bearer secret. Proxy and rule providers have separate namespaces, so
the same name can identify one provider of each class.

```sh
curl --fail-with-body -X PUT -H "Authorization: Bearer $XUDAO_SECRET" \
  http://127.0.0.1:9090/providers/proxies/subscription
curl --fail-with-body -X PUT -H "Authorization: Bearer $XUDAO_SECRET" \
  http://127.0.0.1:9090/providers/rules/ads
```

A `204 No Content` response means the operation finished. It also covers a
payload identical to the active one. Inspect the same URL with GET for node
membership or `ruleCount`. Rule counts describe entries expanded by configured
`RULE-SET` uses. An unreferenced rule provider reports zero.

| HTTP status | Meaning                                                                                                      |
| ----------- | ------------------------------------------------------------------------------------------------------------ |
| 401         | A configured bearer secret was missing or incorrect.                                                         |
| 404         | The requested namespace has no provider with this name (`provider-not-found`).                               |
| 409         | The generation was retired, the file changed during validation, or multiple providers share the update path. |
| 422         | The provider parser, dependent configuration, or engine rejected the candidate.                              |
| 502         | The selected route or HTTP download failed.                                                                  |
| 503         | The updater is unavailable or its 32-slot queue is full.                                                     |
| 500         | A local read, cache write, worker, or generation installation failed.                                        |

Update failures return an English `message` and a stable `code`, for example
`{"code":"provider-candidate-invalid","message":"Provider candidate failed validation"}`.
Authentication failures use the same empty 401 response as the other controller
endpoints.

## What changes

- **File providers.** PUT reads the configured file immediately, including when
  the interval is zero or absent. Scheduled refresh checks modification time
  and length, with a 60-second minimum interval, a 512-file watch limit, and
  at most 64 file checks per iteration. A manual request also picks up rewrites
  that preserve both metadata values. The daemon only reads these files. If
  validation fails, the old snapshot continues serving traffic. Correct an
  invalid operator-owned file before restarting the daemon.
- **HTTP providers.** Both triggers download through the configured `proxy`
  selector when present. The worker resolves the selector against the active
  snapshot and uses the selected outbound for the download. A failed explicit
  route fails the request. Downloads use an 8 MiB body limit. The existing
  seed, header, redirect and timeout rules apply to PUT too.
  [HTTP provider download routing](provider-fetch-routing.md)
- **Proxy subscriptions.** The loader reapplies filters, prefixes and node
  validation, then expands the groups that `use` this subscription. Surviving
  selector choices are retained. A removed choice is reconciled against the
  group's configured default and remaining members. A group with an invalid
  member or no permitted fallback rejects the update.
- **Rule sets.** Domain and CIDR matchers and classical rules occupy their
  configured positions in the rule list. Each use retains its own target.
  The candidate is also validated when the rule provider is unreferenced.

A single worker orders manual and scheduled fetches. Each changed provider
must validate against its active peers. A provider update preserves other
providers' inputs and polling deadlines and keeps the listening sockets bound.
Use a distinct path for each live-updated provider. A full configuration reload
can apply providers that share a path or must change together.

A changed payload builds a routing snapshot with the existing listeners and
unchanged outbound transports. The resolver and health plans are rebuilt, and
health loops start for the new snapshot. Active lazy checks resume. Matching
outbounds retain their health history. The resolver starts with a fresh DNS
answer cache and dials upstreams through the new routes. It shares the live
fake-IP allocator with its predecessor. Clients can open new connections with
valid cached fake IPs. A flush reserves addresses for the rest of their
quarantine, even if it occurs while the update is being prepared. Established
TCP connections and UDP flows keep their original snapshot and outbound.
A full configuration reload creates a fresh allocator.

Commit takes the same generation lock as reload. A stale download cannot write
its cache after the daemon retires its generation. The daemon stages a changed
kernel plan before committing an HTTP cache. It compares the cache with the
validated bytes, atomically replaces a changed cache with mode `0600`, and
publishes the prepared userspace snapshot. A subsequent process loads the
committed cache offline. An external edit to a provider file remains an
independent input on the next full load.

[ADR 0025](adr/0025-provider-live-updates.md) · [Fake-IP flush](adr/0023-fake-ip-cache-flush.md)
