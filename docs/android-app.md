# Android app

[Android VPN service library](android-service.md) · [Private configuration](android-private-config.md) · [ADR 0067](adr/0067-android-client.md)

**Status: client UI implemented; qualification pending beyond narrow CI
gates.** The Compose client and its profile, subscription, monitoring and
settings flows are implemented. CI runs real APK/UI/VpnService traffic smoke
and the opt-in forwarding fixture on API 24 and API 34 x86_64 emulators only;
broader emulator, real-device, arm64, 16 KB page, battery and throughput
qualification is still pending. An API 24 emulator run is not a real-device
minSdk qualification. The build commands below match the current Gradle
configuration.

The native client is a Kotlin Jetpack Compose Material 3 application
(`io.xudao.android`, `minSdk` 24) backed by the `:vpn` library and the embedded
Rust engine. It uses one in-process, bounded JNI bridge only: there is no HTTP
controller, local control port, WebSocket or WebView. The app process never
runs as root.

## Client layout

- **Dashboard** — connect and disconnect with the Android VPN consent flow,
  show lifecycle and error state, traffic totals and a live rate chart, the
  routing mode, current profile, proxy-group preview and connection count.
- **Proxies** — groups and members from the running engine; search and sort,
  select a member, restore automatic selection for `url-test` and `fallback`,
  and probe a delay on demand.
- **Profiles** — add a subscription, import a file, or create and edit a local
  YAML/TOML profile, including the built-in direct template. Refresh subscriptions,
  remove inactive profiles or switch profiles. When connected, the app validates
  and reloads the selected profile. A rejected reload keeps the current profile.
- **More** — connections, activity logs, theme and dynamic color, per-app
  routing, interface details, opt-in foreground subscription updates, version
  and bundled licenses.

While the VPN runs in the foreground, only the dashboard and proxies screens
read proxy groups periodically. A failed group refresh backs off independently
of the traffic counters.

The **Connections** screen lists live targets, rule kind, route, upload and
download counters, with search and per-connection or all-connection disconnect
that leaves the VPN running. The **Logs** screen keeps at most the latest 200
app events in memory, with search, an errors-only filter and clearing. It is an
activity log of lifecycle changes, user actions and sanitized errors, not the
engine's raw log or packet capture; it never contains profile contents,
credentials, payloads or subscription URLs. Both screens keep search visible
while scrolling, and the logs screen keeps the errors-only filter beside it.

## Quick start

1. Build and install a debug or signed release APK ([Build](#build)).
2. Open **Profiles**, choose **Create local profile**, and use **Use direct
   template**, which inserts:

   ```yaml
   mode: rule
   proxy-groups:
     - name: Route
       type: select
       proxies: [DIRECT, REJECT]
   rules:
     - MATCH,Route
   ```

3. Save, select the profile and connect; accept the Android VPN request.

The template sends every connection `DIRECT`. It verifies startup and the
tunnel but **does not proxy traffic**; replace it with a profile or subscription
that defines working proxies and rules for real use. Android manages the TUN.
The embedded loader clears desktop listeners and the control API, requires any
explicit `tun.mtu` to match the VPN MTU and rejects unsupported capture settings
with `E_UNSUPPORTED`.

## Profiles and subscriptions

Profiles live in the app's no-backup private directory, written atomically with
mode `0600`, limited to 4 MiB, and named with an extension that selects YAML
(`.yaml`, `.yml`) or TOML (`.toml`). Every profile is validated before it is
installed; a failed validation never replaces or applies it. The loader rejects
symlinks and unsafe paths. [Private configuration](android-private-config.md)

The app requests a **raw profile** over HTTPS with `User-Agent: clashmeta`.
Subscriptions cannot be base64 node lists, share links or HTML pages.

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
- The profile must include rules, a proxy group or a named outbound beyond the
  built-in `DIRECT` and `REJECT`.

In **Rule** mode (the default), a subscription without rules cannot route
ordinary traffic. For a pure proxy list, choose **Use Global** or **Cancel**.
You can change the node in **Proxies** after connecting. This option requires
at least one proxy supported on Android, no groups, no outbound named `GLOBAL`
and no aliases for `DIRECT` or `REJECT`. For other ruleless lists,
`E_ROUTING_REQUIRED` asks for routing rules or an explicit `global` or `direct`
mode. A rule such as `MATCH,REJECT` remains effective.

Xudao keeps the downloaded text intact and stores consent in the encrypted
subscription record. A filename never grants consent. If the record is missing
or unreadable, activation and updates are blocked. Updates can reuse consent
only while both revisions are pure proxy lists. Saving or accepting rules or
an explicit mode clears consent. A later node-only update leaves the current
profile intact and reports `E_SUBSCRIPTION_RULES`. Add the subscription
separately to choose Global. [ADR 0073](adr/0073-android-subscription-routing.md)

Only subscriptions support **Refresh**. With daily updates enabled, the app
refreshes subscriptions last updated at least 24 hours ago. This runs only
while the app is in the foreground.

### Offline import for Clash YAML

The app prompts for **offline import** when you import a file, create a local
profile in the editor or first add a subscription. This applies only to Clash
YAML with HTTPS `proxy-providers` or `rule-providers`, supported
`tun.route-exclude-address` entries, or both.

The prompt shows the number of linked resources. Only if you confirm will the
app download them **directly outside the VPN**, overriding any provider `proxy`
selector for this import. If you cancel, the app skips all linked downloads.

The embedded loader works offline. Once the generated profile and local data
pass validation, the app stores them together as an immutable snapshot in private
storage, separate from the original. A failed import leaves the active profile
unchanged. **Reimport the original to update the snapshot.** Editor saves and
automatic subscription refreshes never fetch linked resources.
[ADR 0068](adr/0068-android-profile-import.md)

- Each import can download up to 32 linked resources over HTTPS to public unicast
  addresses only. Redirects are refused. The only custom header allowed is a
  single `User-Agent` (default `clashmeta`).
- Providers are limited to 8 MiB each and 64 MiB combined. Each proxy provider
  must be a Clash YAML mapping with a top-level `proxies` list.
- Each GeoIP or GeoSite `.dat` file linked through `geox-url` can be up to 64 MiB.

`tun.route-exclude-address` accepts up to 64 non-overlapping numeric IPv4 or IPv6
prefixes in canonical CIDR notation. These destinations bypass the VPN.
`VpnService.Builder` routes exactly the remaining address space through the VPN.
Import fails if this requires more than 512 routes. Changes to the VPN routes
require a restart. Stop the VPN and reconnect.

| Error                     | Cause                                            |
| ------------------------- | ------------------------------------------------ |
| `E_SUBSCRIPTION_DOCUMENT` | The subscription document is invalid.            |
| `E_PROVIDER_IMPORT`       | A proxy or rule provider failed to import.       |
| `E_GEO_IMPORT`            | A GeoIP or GeoSite database failed to import.    |
| `E_SNAPSHOT_CONFIG`       | The generated profile failed offline validation. |

## DNS, MTU and live state

The VPN interface is dual-stack with MTU 1500. With DNS disabled in the profile,
the app does not advertise a VPN DNS server and Android inherits the default
network's DNS. Enabling DNS in the profile points clients at the embedded,
protected proxy DNS resolver.

Selecting a different profile starts from that profile's defaults. Refreshing or
saving the same active profile path keeps valid group overrides and a routing
mode changed at runtime.

## Per-app routing

In **More**, choose **All**, **Allow** or **Deny** (`ALL`, `ALLOW`, `DENY`).
`ALLOW` requires at least one selected app. The app itself is always excluded
from the tunnel. Changes apply on the next start, so stop and reconnect;
unavailable or invalid package selections are rejected instead of falling back
to routing every app.

## Limits

- Unrooted `VpnService` only. eBPF and the root helper are not part of this
  client.
- [TUIC v5](tuic-v5.md) supports TCP and UDP. Each connection attempt requires
  `VpnService` approval for its UDP socket. Refusal stops the dial with `E_PROTECT`.
- No background start, always-on VPN, lockdown, boot start, battery exemption,
  quick-settings tile, HTTP control API, WebView or telemetry.
- No per-packet or per-domain logging. The UI hides raw connection and DNS payloads.
- Profiles over 4 MiB, unsupported features and non-HTTPS subscriptions fail
  closed.
- The client UI is implemented. CI exercises real traffic smoke and the
  service fixture on API 24 and API 34 x86_64 only; broader emulator,
  real-device, arm64, 16 KB page, battery and throughput qualification is
  still pending.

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
builds use temporary debug signing keys; do not distribute them.

The Gradle unit tests run on the host JVM:

```sh
gradle -p android --max-workers=1 :app:testDebugUnitTest
```

Device instrumentation is opt-in and requires a dedicated unrooted device; see
[device instrumentation](android-service.md#device-instrumentation). CI runs
real traffic smoke and the same fixture on API 24 (the minimum supported level)
and API 34 x86_64 emulators, granting the VPN app-op to the instrumentation
target application and the background foreground-service app-op only from API
28, where that app-op exists. That is a narrow smoke gate, not device or minSdk
real-device qualification, and does not cover arm64, 16 KB page systems,
battery use or throughput.

## Continuous integration

The GitHub Actions workflow `.github/workflows/android.yml` runs for
Android-related pushes and pull requests and on manual dispatch. Its host-JNI
job runs formatting, clippy, the Rust tests and the host JNI fixture. The APK
job builds the three API 24 ABIs, verifies 16 KB ELF and ZIP alignment and the
packaged libraries, and uploads the `xudao-android-debug` artifact containing
`xudao-debug.apk`, `xudao-debug.apk.sha256` and the
`xudao-vpn-debug-androidTest.apk` instrumentation APK (7 days). A dependent
smoke job verifies the checksum and runs the same `xudao-android-debug`
artifact on an API 24 and API 34 x86_64, SELinux enforcing emulator matrix.
API 24 uses the older system image's `swiftshader_indirect` GPU mode; API 34
keeps `swiftshader`. Both smoke jobs pass `--api` and run
`.github/scripts/android_smoke.py`, which refuses an actual API/ABI mismatch, a
non-emulator or non-enforcing SELinux. Each job uploads
`android-smoke-screenshots-api<api>` (7 days, even when the script fails). A
separate instrumentation job also runs on API 24 and API 34 x86_64 only: it
installs the debug app and test APK, grants the VPN app-op to the
instrumentation target application, adds the background foreground-service
app-op only from API 28, and runs `.github/scripts/android_instrumentation.sh`.
Passing these gates does not cover other API levels, ABIs, real devices, arm64,
16 KB page systems, battery use or throughput, and an API 24 emulator run is
not a real-device minSdk qualification.

Debug APKs use temporary debug signing keys, not distribution keys. This guide
does not claim that a CI run has passed.
