# Android app

[Android VPN service library](android-service.md) · [Private configuration](android-private-config.md) · [ADR 0067](adr/0067-android-client.md)

**Status: early development.** The `:app` module, client state, engine bridge,
profile storage and subscription import are implemented; the Compose UI and
device qualification are still in progress. The build commands below match the
current Gradle configuration.

The native client is a Kotlin Jetpack Compose Material 3 application
(`io.xudao.android`, `minSdk` 24) backed by the `:vpn` library and the embedded
Rust engine. It uses one in-process, bounded JNI bridge only: there is no HTTP
controller, local control port, WebSocket or WebView. The app process never
runs as root.

## Client layout

- **Dashboard** — connect and disconnect with the Android VPN consent flow,
  survive lifecycle and error state, show the current mode, session totals,
  live rate and active connection count. Live connections are fetched only
  while their list is open and can be closed individually or all at once.
- **Proxies** — groups and members from the running engine; select a member,
  restore automatic selection for `url-test` and `fallback`, probe a delay on
  demand, and switch between `RULE`, `GLOBAL` and `DIRECT`.
- **Profiles** — import a local file, create or edit a YAML/TOML profile, add
  an HTTPS subscription, refresh, delete a profile that is not active, and
  switch profiles. Switching while connected validates and reloads; a rejected
  reload keeps the running configuration.
- **More** — theme and dynamic color, optional per-app routing, opt-in
  foreground subscription updates, the app activity list, and version details.

Activity is a bounded, sanitized list of lifecycle transitions, user actions
and errors with stable codes. It is not the engine's raw log or packet capture,
and it never contains profile contents, credentials, payloads or subscription
URLs.

## Quick start

1. Build and install a debug or signed release APK ([Build](#build)).
2. Open **Profiles**, create a profile in the editor and paste a self-contained
   YAML document:

   ```yaml
   mode: rule
   log-level: info
   rules:
     - MATCH,DIRECT
   ```

3. Select the profile and connect; accept the Android VPN request.

This example sends every connection `DIRECT`. It exercises startup and the
tunnel but **does not proxy traffic**; replace it with a profile that defines
working proxies and rules for real use. The embedded loader clears desktop
listeners and the control API, disables the profile's own TUN settings, requires
an explicit `tun.mtu` to match the VPN MTU, and fails closed with `E_UNSUPPORTED`
for capture settings it cannot honor.

## Profiles and subscriptions

Profiles live in the app's no-backup private directory, written atomically with
mode `0600`, limited to 4 MiB, and named with an extension that selects YAML
(`.yaml`, `.yml`) or TOML (`.toml`). Every profile is validated before it is
installed; a failed validation never replaces or applies it. The loader rejects
symlinks and unsafe paths. [Private configuration](android-private-config.md)

A subscription is a **raw** profile document fetched over HTTPS, not a base64
node list, share link or HTML page:

- `https` only, with a host and without userinfo or a fragment, at most 8192
  characters.
- 30-second deadline and a 4 MiB decoded body limit.
- HTTP 200 only; redirects are not followed and `Content-Range` is rejected.
- OkHttp with certificate validation, no proxy and no connection reuse across
  starts. Chunked responses and gzip content encoding are supported; OkHttp
  decodes gzip transparently.
- Sockets are obtained through the VPN service so the download bypasses the
  tunnel. A refused protection fails with `E_PROTECT`.
- The response is validated as a private profile before it is installed.
  Subscription names and URLs are stored encrypted with an Android Keystore
  key.

Remote proxy or rule providers declared by URL inside a profile still return
`E_UNSUPPORTED`; there is no silent fallback to an unprotected fetch. Local
file providers and local Geo databases work.

**Daily updates are opt-in and foreground-only.** While the app is visible and
the option is enabled, subscriptions last updated at least 24 hours ago are
refreshed. There is no background scheduler, boot receiver or WorkManager job.

## Per-app routing

In **More**, choose `ALL`, `ALLOW` or `DENY`. `ALLOW` requires at least one
selected app. The app itself is always excluded from the tunnel. Changes apply
on the next start, so stop and reconnect; unavailable or invalid package
selections are rejected instead of falling back to routing every app.

## Limits

- Unrooted `VpnService` only. eBPF and the root helper are not part of this
  client.
- No background start, always-on VPN, lockdown, boot start, battery exemption,
  quick-settings tile, HTTP control API, WebView or telemetry.
- No remote provider fetching, per-packet or per-domain logging, or raw
  connection and DNS payload data in the UI.
- Profiles over 4 MiB, unsupported features and non-HTTPS subscriptions fail
  closed.
- Device, emulator, battery and throughput qualification is not part of the
  current build validation.

## Build

Use JDK 17, Gradle 8.13, Android Gradle Plugin 8.11.1, Kotlin 2.2.21, SDK
platform 36 and Build Tools 35.0.0, plus NDK r27 or newer and `cargo-ndk`. Run
from the repository root.

### Debug

The debug build consumes a `jniLibs` tree and advertises only ABIs that contain
`libxudao_android.so`. For an arm64 device or emulator at API 24:

```sh
cargo ndk --platform 24 -t arm64-v8a -o target/android/jniLibs \
  build --locked -p xudao-android --features jni
gradle -p android -PxudaoJniDir="$PWD/target/android/jniLibs" :app:assembleDebug
```

`target/android/jniLibs` is the default; use
`-PxudaoJniDir=/absolute/path/to/jniLibs` for another location. Add targets
such as `-t x86_64` or `-t armeabi-v7a` (and optionally `-t x86`) to the
`cargo ndk` command to include them. Debug also stages the repository
`LICENSE`.

### Release

Build the libraries and the APK from the same checkout, `Cargo.lock` and
features. `:vpn` requires all three ABIs and both license assets; `:app`
refuses to assemble without `-PxudaoNativeBundle`.

```sh
set -eu
bundle=$(mktemp -d)
cargo ndk --platform 24 -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o "$bundle/jniLibs" build --locked --release -p xudao-android --features jni
export LLVM_READELF="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
crates/xudao-android/verify-load-alignment.sh "$bundle"/jniLibs/*/libxudao_android.so
mkdir -p "$bundle/assets/xudao/licenses"
cp LICENSE "$bundle/assets/xudao/licenses/LICENSE"
cp "$XUDAO_THIRD_PARTY_NOTICES" "$bundle/assets/xudao/licenses/THIRD-PARTY-NOTICES.txt"
gradle -p android -PxudaoNativeBundle="$bundle" :app:assembleRelease
```

Use `--features jni,ssh` for opt-in SSH (Rust 1.89+). Keep all three ABIs;
`:vpn` fails if any `libxudao_android.so` or either notice is missing. The
alignment script must pass before packaging.

**Signing:** the project defines no release signing configuration.
`:app:assembleRelease` produces an unsigned APK under
`android/app/build/outputs/apk/release/`; sign it with your own keystore before
installing, for example with `apksigner sign --ks <keystore> <apk>`. Keep that
key: an app signed with a different key cannot update an installed copy. Debug
builds use the debug key.

The Gradle unit tests run on the host JVM:

```sh
gradle -p android --max-workers=1 :app:testDebugUnitTest
```

Device instrumentation is opt-in and requires a dedicated unrooted device; see
[device instrumentation](android-service.md#device-instrumentation). Passing
the host build does not qualify device behavior, battery use or throughput.
