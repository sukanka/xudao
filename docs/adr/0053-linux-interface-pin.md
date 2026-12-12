# 0053. Honor explicit Linux outbound interface pins independently of TUN detection

- Status: proposed
- Date: 2026-12-13
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md)

## Context

Linux currently installs the outbound interface selector only when TUN
interface detection is enabled. A mixed listener or standalone transparent
inbound can therefore send traffic over the default route despite a YAML pin.

## Decision

Map top-level mihomo `interface-name` and native TOML `interface_name` under
`[general]` to the same Linux socket policy. Bind eligible nonlocal unicast
TCP and UDP sockets opened by the dialer and DNS resolver to that device,
including in mixed, standalone and TUN modes with `auto_detect_interface` off
or omitted. An explicit pin takes precedence. Without one, keep existing
auto-detection and kernel routing behavior.

Keep local-scope exemptions, including loopback and link-local addresses.
Fail the affected dial if the pin is unavailable, binding fails or the device
is the live capture TUN. Never retry unbound. Preserve protocol socket checks
and the `0x4` bypass mark where capture requires it. Pinning alone adds no mark.
Android keeps `VpnService.protect()` without requiring root.

Reload pin changes in process. New flows use the published policy, established
flows keep their sockets and rejected reloads leave the old policy in force.

## Tests

Check both frontends. In a two-uplink Linux network namespace, verify TCP,
UDP and DNS egress against a conflicting default route. Cover mixed and
standalone listeners, TUN detection off and on, capture marks, loopback,
missing and capture devices, and changing or removing a pin during a live flow.
