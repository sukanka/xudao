# 0068: Offline Clash profile import on Android

- Status: accepted
- Date: 2026-12-19
- Related: [0011](0011-android-vpnservice.md), [0020](0020-provider-fetch-routing.md), [0067](0067-android-client.md)

## Context

A Clash YAML profile can depend on remote data before the VPN starts. The
Android engine cannot fetch providers, and a direct download could bypass
an explicit provider `proxy` selector under ADR 0020.

## Decision

Offer an explicit import for Clash YAML with HTTPS `proxy-providers`,
`rule-providers` and optional `geox-url` `.dat` sources. Regular subscription
requests remain separate and use `User-Agent: clashmeta`.

Count all linked downloads and reject imports over the limit. Before fetching
any link, show the count and require the user to confirm that the app downloads
directly outside the VPN, overriding any configured provider download selector.
Declining cancels the import without contacting any linked source.

Stage `bundle-<id>/profile.yaml` under app-private no-backup storage with a
fresh random ID, private copies of the downloaded data and app-generated
`routes.json`. The app chooses every path and never follows paths from the
input. Rewrite active providers to local files and remove remote source URLs.
Preserve groups, filters, name prefixes, health checks, DNS and routing rules.

For `tun.route-exclude-address`, accept only numeric IPv4 and IPv6 prefixes.
Kotlin uses `routes.json` to install the exact complement of those prefixes
through `VpnService.Builder`. Reject plans that exceed the route limit.
Changing exclusions requires a VPN restart.

## Consequences

Validate the complete bundle offline before publishing it atomically as an
immutable snapshot. Missing or invalid data fails the import or load and
leaves the active profile unchanged. The engine performs no provider I/O.
Refresh requires an explicit re-import.
