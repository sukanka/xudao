# 0053. Honor explicit Linux outbound interface pins independently of TUN detection

- Status: accepted
- Date: 2026-12-13
- Related: [0002](0002-hybrid-linux-datapath.md), [0007](0007-zero-downtime-reload.md)

## Context

Linux previously installed the outbound interface selector only with TUN
auto-detection. Mixed and standalone transparent listeners could therefore
send traffic over the default route despite a YAML pin.

## Decision

Map top-level mihomo `interface-name` and native TOML `interface_name` under
`[general]` to the same [Linux socket policy](../../crates/xudao-core/src/egress.rs).
The dialer and DNS resolver use `SO_BINDTODEVICE` for nonlocal unicast TCP
and UDP sockets. An explicit pin takes precedence in mixed, standalone and
TUN modes even with `auto_detect_interface` off or omitted. Without a pin,
keep existing auto-detection and kernel routing behavior.

Keep local-scope exemptions, including loopback and link-local addresses.
Fail the affected dial if the pin is unavailable, binding fails or the device
is the live capture TUN. Never retry unbound. Preserve protocol socket checks
and the `0x4` bypass mark where capture requires it. Pinning alone adds no mark.
Android keeps `VpnService.protect()` without requiring root.

Reload pin changes in process. New flows use the published policy, established
flows keep their sockets and rejected reloads leave the old policy in force.

## Verification

[linux_interface_pin.py](../../tests/netns/linux_interface_pin.py) passed on
Linux 7.3.8. It uses two uplinks with a conflicting default route to check
TCP, UDP and DNS egress, capture marks, local exemptions, link loss and
reload with live flows. [Configuration tests](../../crates/xudao-config/tests/dropin.rs)
cover inheriting, replacing and clearing an included YAML pin.
