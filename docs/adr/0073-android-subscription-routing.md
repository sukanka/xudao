# 0073. Routing consent for Android node subscriptions

- **Status** accepted
- **Date** 2026-12-21
- **Related** [0011](0011-android-vpnservice.md), [0067](0067-android-client.md), [0068](0068-android-profile-import.md)

## Context

A subscription can pass the routing content check with proxies alone. In Rule
mode an empty rule list leaves ordinary flows without a route. A configured
`GLOBAL` or a group could also select `DIRECT` despite the presence of proxies.

## Decision

The [JNI preflight](../../crates/xudao-android/src/jni.rs) offers Global only
for a validated Rule profile with no rules, no groups, no `GLOBAL` outbound,
no direct or reject aliases and at least one usable proxy. Other ruleless
subscriptions with routing content require rules or an explicit mode.

[ProfileStore](../../android/app/src/main/kotlin/io/xudao/android/app/ProfileStore.kt)
records explicit approval in the authenticated, file-bound subscription
metadata. The app checks it when activating a profile. Dedicated JNI start and
reload calls recheck the parsed configuration before applying Global in memory.
The original YAML or TOML stays editable. No filename conveys authority.

## Consequences

Missing or unreadable metadata grants nothing. A node refresh requires consent
and a still eligible installed revision. Accepting rules or an explicit mode
retires consent. A subsequent node-only update requires a separate import.
Ordinary loads, legacy JNI calls, local profiles and snapshots keep their
configured mode. A rule such as `MATCH,REJECT` is a routing decision.
