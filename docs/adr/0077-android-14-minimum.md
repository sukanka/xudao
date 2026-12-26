# 0077: Android 14 minimum

- Status: accepted
- Date: 2026-12-26
- Supersedes the Android minimum and older-device coverage in
  [0008](0008-process-metadata.md), [0011](0011-android-vpnservice.md) and
  [0067](0067-android-client.md).

## Context

The project now supports Android 14 (API 34) and later. The client, VPN
library, native builds and CI need a common minimum so an installable APK
can load its native libraries on the oldest supported Android version.

## Decision

- Set `minSdk = 34` in the [app](../../android/app/build.gradle.kts) and
  [VPN library](../../android/vpn/build.gradle.kts). Keep `compileSdk = 36`
  in both modules and `targetSdk = 36` in the app. Guard APIs introduced
  after API 34 at runtime.
- Build the [JNI libraries](../../crates/xudao-android/Cargo.toml) with
  `cargo ndk --platform 34` for `arm64-v8a`, `armeabi-v7a` and `x86_64`.
  Keep 16 KB page compatibility and the ELF and APK ZIP alignment checks.
- In [Android CI](../../.github/workflows/android.yml), verify the packaged
  APK's minimum and target SDKs. Run smoke and instrumentation tests only on
  the API 34 x86_64 emulator. Retire the API 24 jobs.
- Unrooted `VpnService` has no additional kernel version requirement. Rooted
  Android retains its separate GKI 6.1 eBPF baseline, minimal root helper and
  TPROXY fallback. The main app never requires root.

## Consequences

Android 13 (API 33) and earlier cannot install or upgrade to APKs built with
this minimum. Earlier test results remain historical. Physical devices, arm64
execution and loading on 16 KB page systems still need separate validation.
