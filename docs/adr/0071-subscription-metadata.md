# 0071. Subscription metadata for HTTP proxy providers

- **Status** accepted
- **Date** 2026-12-19
- **Related** [0020](0020-provider-fetch-routing.md), [0025](0025-provider-live-updates.md), [0037](0037-deferred-http-providers.md)

## Context

MetaCubeXD 1.280.1 at `yacd.askk.cc` cannot show quota or expiry because
xudao discards the subscription header. Usage can change while the provider
body stays identical. Node names are unreliable, so never infer these values
from them.

## Decision

For HTTP proxy providers, both [direct](../../crates/xudao-config/src/fetch.rs)
and [routed](../../crates/xudao-proxy/src/http_download.rs) downloads retain
only numeric values from the final successful response's `Subscription-Userinfo`
header. `upload`, `download` and `total` are byte counts. `expire` is a Unix
timestamp in seconds.

The [refresh transaction](../../crates/xudao-core/src/provider_refresh.rs)
publishes metadata only when it accepts the provider, even if the body is
unchanged. An accepted response with missing or invalid metadata clears the
previous values. Failed updates preserve them.

The [control API](../../crates/xudao-api/src/lib.rs) includes `subscriptionInfo`
with keys `Upload`, `Download`, `Total` and `Expire` in `GET /providers/proxies`
and `GET /providers/proxies/{name}`. Omit the object when metadata is unavailable
or the provider is not an HTTP proxy provider.

## Consequences

Keep accepted metadata in memory. On Linux, also store it when possible in a
user extended attribute on the [cache file](../../crates/xudao-config/src/provider_files.rs).
Offline reloads and restarts can reuse it only when both the provider source
and cached body match. Cache hits never trigger an extra request. Older caches
need one successful refresh with a valid header before metadata appears.
