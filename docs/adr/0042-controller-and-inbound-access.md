# 0042. Controller and inbound access validation

- Status: accepted (controller policy amended)
- Related decision: [0007](0007-zero-downtime-reload.md)

## Context

The [security policy](../engineering.md#15-security-and-privileges) originally
required a secret for controllers reachable beyond loopback. The YAML frontend
only warned, and both frontends accepted whitespace-only secrets. This ADR
initially rejected missing or blank secrets outside loopback in both formats.
The amendment lets operators decide whether to expose the API without a strong
secret.

Importing a desktop profile could expose a proxy port despite
`allow-lan: false` or lose its authentication and client IP restrictions.

In mihomo v1.19.34, [`allow-lan` defaults to false](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/config/config.go#L484-L488).
[`genAddr`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/listener.go#L709-L718)
uses `127.0.0.1` whenever LAN access is disabled. The
[executor](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go#L192-L201)
installs IP lists independently of that switch. The
[default HTTP listener](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/http/server.go#L137-L146)
checks the [client address](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/inbound/ipfilter.go)
even on loopback.

## Decision

- In [shared validation](../../crates/xudao-config/src/load.rs) for TOML and
  mihomo YAML, add `[api-secret-blank]` to `LoadedConfig.warnings` when the
  controller binds outside `127.0.0.0/8` and `::1` with a missing, empty or
  whitespace-only secret. This includes both wildcard addresses and YAML
  `:port` shorthand such as `:9090`. Keep the configured bind address.
  A missing or empty secret disables authentication. Preserve every byte of
  a nonempty secret for authentication, including whitespace.
- In the [mihomo frontend](../../crates/xudao-config/src/mihomo.rs), use
  `127.0.0.1` for `mixed-port`, `port` and `socks-port` unless `allow-lan`
  is true. Preserve `bind-address` as dashboard metadata. This switch has no
  effect on the controller or native TOML listeners.
- Reject active top-level `authentication`, `lan-allowed-ips` and
  `lan-disallowed-ips` when a proxy listener remains after normalization.
  Omitted keys, null and empty lists are inactive. Treat other shapes as
  unsupported and report only the key. The Android VPN loader removes proxy
  listeners and the controller before these checks.

## Consequences

Without authentication, anyone who can reach the controller can change routing.
The warning does not block startup, `check`, `check --offline` or reload with
unchanged API settings. [`check --strict`](0043-offline-config-check.md)
rejects it like any other configuration warning.

For `[mihomo-inbound-access]`, keep the proxy behind an access control that
can enforce the requested policy before removing the unsupported setting.
A controller secret protects only the API. Invalid reloads keep the running
configuration. Changes to listener addresses or API credentials require a
restart under ADR 0007. See the [configuration guide](../config.md#controller-and-proxy-access).

## Alternatives

Merely warning about unsupported proxy access controls would grant broader
access than requested. Rejecting every desktop profile containing these keys
would also block inactive settings and Android profiles that open no such
listeners.
