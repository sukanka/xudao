# Updating a provider in a running daemon

[Chinese (Simplified)](i18n/zh-CN/provider-live-updates.md)

A proxy or rule provider can be refreshed on its configured interval or through
the Clash controller. Native TOML and mihomo YAML support rule providers.
Proxy subscriptions use the mihomo YAML frontend. Each operation takes the
provider definition from the active configuration. Use SIGHUP to apply edits
to the main configuration or to replace several interdependent providers together.

## Startup with unavailable HTTP provider bodies

HTTP proxy and rule providers use an existing cache first. If a provider has
no cache and its initial download fails with a classified transient transport
error, a read timeout, or HTTP 408, 429, 502, 503 or 504,
xudao can start after validating the configuration and all available provider
bodies. Startup warnings identify the provider type, name and error
code. Deferring a download creates no cache file.
For explicitly routed downloads, `fetch-transport` includes classified
temporary DNS and connection failures through the selected route. It can also
mean cold startup could not use a configured DNS upstream whose proxy group
requires subscription members. The download worker keeps the original
provider selector on retry.
[HTTP provider download routing](provider-fetch-routing.md#routing-and-http-limits)

When a load creates several HTTP provider caches, xudao stages and syncs
all of them before linking them into place. If a later link or managed geo
publication fails, xudao tries to remove only files it created that still
match their staging links. Existing caches and detected replacements or
edits are left alone. This cleanup is best effort. A crash can leave a
partial set of files. The lock covers one process, so avoid concurrent
external writers to the same cache paths.

A routed cold load can also defer a provider when its valid download
selector needs live group selection or missing subscription members.
`check` reports `provider-route-pending` after validation. `run` schedules
the first attempt immediately through the original selector, using the
current selection and health state. Startup attempts and manual updates
share the provider worker and cache transaction. A temporary empty-group
fallback cannot stand in for a missing download route.

An unavailable subscription supplies zero nodes. Groups continue using their
static members and available subscriptions. If such a group is empty after
filtering, it uses its explicit `empty-fallback` or defaults to `REJECT`.
An explicit fallback must name a built-in or statically configured outbound.
An unavailable `RULE-SET` matches no traffic, so evaluation continues with the
next rule. Its configured target still has to resolve.

When an unavailable subscription could supply a select group's missing
`default-selected` or saved profile choice, the group selects `REJECT` while
waiting for that member. When the member returns, xudao restores the waiting
choice once, preserving any valid manual selection made during the outage.
If a later update removes that member, the usual group selection rules apply.
Explicit group members must still resolve.

A positive provider `interval` enables initial retries after 1, 2, 4, 8 and
16 seconds, then every 30 seconds while the provider remains unavailable.
After recovery, scheduled updates use the configured interval and the usual
60-second minimum. When cold bootstrap reached the transport, zero or absent
intervals leave recovery to a manual PUT or another load. When bootstrap
left the route pending, those intervals allow one immediate live attempt
and then require a manual update. HTTP errors outside the temporary list,
invalid bodies or requests, and TLS verification failures still fail a cold
download that was attempted. Live attempt failures log a redacted error code.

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
`RULE-SET` uses. An unreferenced rule provider reports zero. The detail and list
responses include `initialFailureCode` for a failed cold fetch or
`initializationPending: true` when cold bootstrap left the route to the
daemon and no body has been accepted. With a zero or absent interval, a
failed startup attempt leaves `initializationPending: true` and logs the
failure code. A manual PUT is then required to retry in the running daemon.
The status field disappears after a body commits.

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

## Subscription usage metadata

MetaCubeXD reads quota and expiry from `subscriptionInfo` in the proxy provider
list and detail responses. The object appears only for HTTP proxy providers
whose upstream returns `Subscription-Userinfo`. Keys are strings and values are
numeric. `Upload`, `Download` and `Total` are byte counts. `Expire` is a Unix
timestamp in seconds, where zero means no supplied expiry. If at least one
recognized field parses, missing or malformed fields are zero. xudao omits the
whole object when no recognized field has a valid numeric value.

GET returns stored values only and never starts a download. A successful
provider update replaces the stored values even when the body is identical. A
failed update keeps the previous values. Older caches need one dashboard
provider update or a scheduled refresh before the object appears. On Linux,
xudao also makes a best-effort attempt to store the values in a user extended
attribute on the cache file when the filesystem supports it.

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
  route fails the request. Downloads use an 8 MiB body limit. The header,
  redirect and timeout rules apply to PUT too.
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
valid cached fake IPs. Flushed addresses stay reserved for one advertised A-record TTL,
even if the flush occurs while the update is being prepared. Established
TCP connections and UDP flows keep their original snapshot and outbound.
On a full reload with the same IPv4 Fake-IP pool, the Linux daemon transfers
eligible mappings, the allocation cursor and unexpired reservations even when
disk persistence is off. [Fake-IP reload](config.md#57-in-process-reload)

Commit takes the same generation lock as reload. A stale download cannot write
its cache after the daemon retires its generation. Live configuration reloads
require all configured provider bodies. If a cache disappears and the origin
is unavailable, the daemon rejects the reload and continues using its live
configuration. The daemon stages a changed
kernel plan before committing an HTTP cache. It compares the cache with the
validated bytes, atomically replaces a changed cache with mode `0600`, and
publishes the prepared userspace snapshot. A subsequent process loads the
committed cache offline. An external edit to a provider file remains an
independent input on the next full load.

The daemon logs validation and compatibility warnings once after publishing a
changed provider.

[ADR 0025](adr/0025-provider-live-updates.md) · [ADR 0037](adr/0037-deferred-http-providers.md) · [Fake-IP flush](adr/0023-fake-ip-cache-flush.md)
