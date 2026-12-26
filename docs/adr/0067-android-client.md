# 0067: Native Compose Android client

> [ADR 0077](0077-android-14-minimum.md) supersedes the API 24 minimum below.
> The client and VPN library now require Android 14 (API 34).

- Status: accepted
- Date: 2026-12-18
- Deciders: xudao maintainers
- Related decisions: [0011](0011-android-vpnservice.md), [0042](0042-controller-and-inbound-access.md)

## Context

ADR 0011 delivered the unrooted `VpnService` datapath, the `:vpn` Kotlin
library, and the `xudao-android` JNI surface. It explicitly left the Android UI,
application ID, and subscription UX open. The current `android/` Gradle project
contains only `:vpn`; there is no installable client.

The client must reuse the existing engine, rules, DNS, outbounds, reload
semantics, and descriptor ownership. A second proxy stack or control plane would
diverge from those guarantees and expand the security and review surface.

## Decision

### Application

Add a `:app` module to the existing `android/` Gradle project. It is a native
Kotlin application using Jetpack Compose and Material 3, package
`io.xudao.android`, with `minSdk` 24. It depends on `:vpn` and reuses the current
`compileSdk`, Kotlin, Android Gradle Plugin, and 16 KB native packaging unchanged.
Newer platform APIs are runtime-guarded; `minSdk` is not raised.

The app is not a fork of Flutter or Concord and does not embed another client's
proxy or configuration stack. Compose is the UI; the shared Rust engine remains
the only data plane.

### Management boundary

All management is in-process through one bounded JNI boundary in
`xudao-android`, behind the existing `:vpn` API. The app may extend the
`NativeBridge` surface for client needs, but it must not add an HTTP controller,
a local control port, a WebSocket, or a WebView bridge. Calls are size- and
time-bounded, serialized with the service generation, and run off the UI thread.
The app observes lifecycle and aggregate counters; it does not reach into engine
or netstack internals.

### Ownership and lifecycle

Kotlin owns the `VpnService`, the original `ParcelFileDescriptor`, consent,
foreground notification, per-app policy, and UI state. Rust owns only duplicated
descriptors, the embedded engine, and bounded worker state. `detachFd()` stays
forbidden. Stop, revoke, process death, and invalid reload follow ADR 0011: an
invalid profile keeps the active configuration, and topology changes require an
explicit stop and fresh start.

The Rust forwarder identifies the active profile by the last successfully
loaded private path. A refresh at that path retains valid explicit group
selections and the live mode if it differs from the last full load's configured
mode. A different path starts with the new profile's mode and group defaults,
including `GLOBAL`. The engine applies these choices before publishing the
snapshot. A failed reload leaves the active path and choices unchanged.

Embedded reloads follow [ADR 0052](0052-fake-ip-reload.md) for fake-IP state.
After publication checks succeed, the new resolver inherits eligible mappings
and address reservations for a compatible pool. The engine publishes the new
routing snapshot before switching the DNS listener.

No background start occurs without a user gesture. The client presents
configuration and status in a foreground UI; background state is limited to the
foreground service and its notification. The client does not request boot
receivers, always-on lockdown, or battery exemption in this phase.

### Privacy and safety limits

- **Private profiles.** Profiles and local data live under the service's
  no-backup private directory. Kotlin writes them atomically with mode `0600`.
  Rust validates the trusted directory, regular file, permissions, symlink
  rejection, and the 4 MiB limit before applying. A profile that fails
  validation is never installed or applied.
- **Subscriptions.** An HTTPS subscription document may be imported through the
  app's own path outside the tunnel: the host package is excluded from its VPN,
  the download uses the platform HTTPS stack with certificate validation, and the
  result is written atomically to the private directory under a hard byte limit
  no larger than the private profile limit and a time limit. It is validated as
  a private profile before use. Remote proxy or rule providers declared by URL
  inside a profile still fail closed with `E_UNSUPPORTED` until a protected
  provider-fetch path exists; there is no silent fallback to an unprotected
  fetch.
- **Logs and secrets.** The client exposes only stable error codes and sanitized
  English messages, never profile contents, credentials, subscription URLs with
  userinfo, payloads, or DNS query data. No telemetry. No per-packet or
  per-domain logging at normal levels.
- **Observations.** Status and stats use the existing bounded aggregate JSON.
  Probes and refreshes are asynchronous, cancellable, and rate-limited; no
  probe, blocking read, or provider I/O runs on the UI thread or per packet.
- **No root.** This phase is unrooted `VpnService` only. Rooted eBPF remains a
  separate opt-in path through a minimal root helper; the app process never runs
  as root.

### Validation scope

The existing release build and 16 KB alignment check remain the native
compatibility gate. This ADR does not claim emulator, device, battery, or
throughput validation; those require later qualification of the consuming APK.

## Consequences

The client reuses the reviewed engine and lifecycle instead of maintaining a
fork. The cost is a narrow, app-specific JNI surface and no external control API.
Subscription import is limited to bounded HTTPS files, and profiles containing
remote provider URLs stay unusable until a protected fetcher exists. Compose on
API 24 requires runtime guards for newer platform behavior. Device behavior and
the final APK remain unverified here.

## Alternatives

- **Fork Flutter or Concord.** Rejected: it adds a second UI/runtime and a
  second proxy/configuration stack, duplicates lifecycle and security logic, and
  makes upstream fixes and review harder without improving the datapath.
- **Use the HTTP control API.** Rejected: it creates an unnecessary local
  listener and authentication surface, separates control from the service
  generation, and risks traffic that bypasses the app's own VPN policy.
- **WebView or remote UI.** Rejected for the same reasons, plus a larger
  untrusted input surface.
