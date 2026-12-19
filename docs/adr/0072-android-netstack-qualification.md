# 0072: Android netstack TCP limit qualification

- Status: accepted
- Date: 2026-12-20
- Related: [0011](0011-android-vpnservice.md), [0051](0051-linux-admission.md), [0067](0067-android-client.md)

## Context

The unrooted Android path currently terminates TCP with `smoltcp` through
`xudao-netstack::SmoltcpNetStack`. The architecture keeps smoltcp as a
bring-up implementation and recommends a later comparison with lwIP and gVisor
before selecting a production stack. No Android arm64 throughput or battery
measurement is available in this environment.

The host and Android adapter currently use `TcpLimits::default`, which permits
256 live flows, 128 new flows per rolling second, a 10-second handshake timeout,
and a 120-second idle timeout. The shared configuration model already accepts
`general.max_tcp_connections` in the range 1 through 65536 for the Linux daemon,
but Android normalization removes this value with a warning. Consequently, an
Android private profile cannot change the TCP flow cap even though the same key
is accepted by both frontends.

`xudao-netstack` bounds `TcpLimits.max_flows` to 1024. Silently clamping a
profile value above that bound would make the effective configuration differ
from the requested configuration and could hide resource pressure.

## Decision

### Android private config mapping

Keep `general.max_tcp_connections` and the mihomo-compatible top-level
`max-tcp-connections` in the normalized Android snapshot. When present, the
value overrides `ForwarderOptions::tcp_limits.max_flows` before the
`TcpAdapter` is created. When absent, the caller-provided value remains in use,
which is 256 for `ForwarderOptions::default`.

Android accepts explicit values from 1 through 1024. Values accepted by the
shared Linux range but above the Android netstack bound fail private-profile
loading with `E_CONFIG`. The adapter validates the final `TcpLimits` through a
shared `TcpLimits::validate` method before it starts.

The private profile controls the live-flow cap only. It does not add an Android
configuration surface for the new-flow rate or either timeout. Those values
remain the adapter defaults unless an embedding caller supplies
`ForwarderOptions` directly.

### Reload behavior

The effective TCP flow cap is fixed for one `AndroidForwarder` generation. A
reload that would change the effective cap returns `E_RESTART_REQUIRED` and
leaves the active profile and adapter unchanged. A reload that spells the same
effective cap differently, such as omitting the setting when the caller
provided the same default, remains eligible for the ordinary embedded reload.

### Qualification boundary

This slice qualifies configuration propagation and bounded host behavior. The
host suite checks native TOML and mihomo YAML mapping, rejects the Android
out-of-range value, enforces the mapped cap through the packet forwarder, and
rejects a live cap change during reload. Existing Linux netns and API 34
instrumentation gates remain the broader integration checks.

This ADR does not select lwIP or gVisor, add a C or Go runtime, claim Android
throughput, or claim battery behavior. A production netstack decision remains
blocked on a repeatable arm64 benchmark harness with documented workloads and
resource measurements.

## Consequences

- Android profiles can express the TCP flow cap without changing the shared
  configuration schema.
- The Android path fails closed for values that its current netstack cannot
  represent instead of silently clamping them.
- Existing flows keep a stable adapter budget across reloads. Changing that
  budget requires a service restart.
- The host checks provide a deterministic regression gate without requiring an
  Android SDK, emulator, device, NDK, or network throughput result.
- The default 256-flow and 128-new-flow-per-second behavior is preserved when
  the profile omits the setting.

## Follow-ups

- Add an arm64 benchmark harness that measures handshakes, sustained relay
  throughput, memory, CPU, and battery or wake behavior on representative
  Android images.
- Compare smoltcp with lwIP and gVisor using the same workload and backpressure
  contract before writing the production-netstack decision ADR.
- Decide whether the new-flow rate and timeout values need a stable Android
  configuration surface after measurements identify a product requirement.
