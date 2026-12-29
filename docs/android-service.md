# Android VPN service library

Simplified Chinese translation pending (2026-12-30).

The `:vpn` library requires **Android 14 (API 34) or later**. It connects
`VpnService` to `AndroidForwarder` without root or an additional kernel version
requirement. The library uses `minSdk = 34` and `compileSdk = 36`.
[ADR 0077](adr/0077-android-14-minimum.md)

The release AAR contains Kotlin classes, resources, the service manifest and JNI consumer rules. A host can supply its own matching JNI libraries or use a release AAR that bundles the three supported ABIs. The host supplies the UI and presents the system consent dialog. The Compose client that consumes this library is described in [Android app](android-app.md). [Build a bundled AAR](#bundle-the-native-libraries)

## Consent and startup

Write a private profile directly under `context.applicationContext.noBackupFilesDir`, using mode `0600` and atomic replacement. Use a basename up to 255 ASCII characters, starting with a letter or digit and containing letters, digits, `.`, `_` or `-`, with a lowercase `.toml`, `.yaml` or `.yml` extension. The default is `vpn.toml`. The service obtains the trusted directory from its own Context. JNI validates and opens the profile and local data through the private loader. [Profile and provider limits](android-private-config.md)

From a user action call `VpnPermission.prepareIntent(context)`. If Android returns an intent, the host presents it and waits for consent. After approval or when preparation returns null, submit the service command.

```kotlin
val result = XudaoVpnControl.startIfGranted(context, "work.yaml", PerAppRequest(PerAppMode.ALL))
```

`ConsentRequired` means a grant is needed. `Refused.error` describes a rejected submission. `Started` acknowledges submission. Read `XudaoVpnControl.status` for `STARTING`, `RUNNING`, `STOPPING`, `STOPPED` or `ERROR` and the sanitized lifecycle error. The host and service share a process. `RUNNING` acknowledges the worker, TUN duplicate and configured DNS listener. A missing native library produces `E_IO` during preflight.

The foreground service checks consent again, preflights the private profile, resolves per-app packages, and establishes a nonblocking dual-stack interface at MTU 1500. `ALL` excludes the host. `ALLOW` requires a nonempty list excluding the host. `DENY` adds the host to the exclusions. The library declares a non-exported service with `BIND_VPN_SERVICE`, posts an ongoing disconnect notification and leaves permission dialogs to the host.

Keep the entire active Fake-IP pool inside the VPN. Bundle validation returns
`E_CONFIG` if a route exclusion overlaps even one address in the default or
custom pool. If the profile changes after preflight and `dns.enable` differs
from the setting used to build the interface, native startup returns `E_CONFIG`
before duplicating the TUN descriptor.

## Management and teardown

| Kotlin entry                          | Result                                                                                                                                                                                                |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `XudaoVpnControl.reload("work.yaml")` | `CompletableFuture<Int>` with an ADR 0011 code. `0` acknowledges publication, `2` rejects a profile and `7` requests an explicit stop and fresh start. The active profile keeps serving on rejection. |
| `XudaoVpnControl.stats()`             | `CompletableFuture<String>` with bounded JSON. `code` is numeric. Success includes aggregate `tcp` and `udp` counters, `oversized_reads` and `unhandled_packets`. Stopped returns `{"code":4}`.       |
| `XudaoVpnControl.stop(context)`       | `CompletableFuture<Int>` with the native stop result after callback and PFD cleanup. Idle stop succeeds and cancels any start still pending in Android. A platform refusal returns `11`.              |

Reload and stats operate on the running service in the host process. Use asynchronous continuations for results on a UI thread. `NativeErrorCode.describe(code)` provides English messages. The service executor serializes management across service recreation. Terminal callbacks carry a process-unique generation. A late callback from an earlier generation is discarded.

If the native worker has not picked up a queued reload within one second,
the caller cancels it and receives `E_IO` (`11`). The cancelled profile cannot
take effect later. Once the worker starts applying a reload, the caller waits
for its result. The one-second limit covers only the queue wait.

Kotlin keeps the original PFD open throughout startup. Before starting Rust,
it registers mandatory `VpnService.protect(fd)` and optional UID lookup for
the builder's exact addresses. An unavailable UID leaves ordinary routing in
effect. Rust revalidates the profile and duplicates the fd once. A refused
protection callback rejects the socket and tells the service to tear down.
Registration failure, startup failure, device EOF and worker errors take the
same ordered cleanup path for the resources acquired.
[Socket protection](android-socket-protection.md) · [UID lookup](android-owner-uid.md) · [Rust forwarding API](android-forwarder.md)

Stop and revoke wake idle packet I/O. After native stop returns, Kotlin unregisters its callbacks, closes its original PFD and removes the service notification. The five-second join deadline begins when the native owner processes stop. Profile I/O and already queued management work can add time before that point. If the join expires, Kotlin still releases its resources and publishes `E_SHUTDOWN_TIMEOUT`. The native owner retains the cancelling worker, refuses a successor and joins it on termination. A callback stalled in platform code can delay retirement. On process death the kernel closes both descriptors and Android releases the VPN. The service returns `START_NOT_STICKY`, opts out of always-on and requires a fresh consent check for the next start.

## Build and validation

Use JDK 17, Gradle 8.13, Android Gradle Plugin 8.11.1, Kotlin 2.2.21, SDK platform 36 and Build Tools 35.0.0. The Linux JNI fixture uses inherited `SOCK_SEQPACKET` endpoints with the shared library and a JVM callback class. It checks fd counts, startup failures, reload, idle stop, EOF, a blocked protection callback across a join timeout and restart, and kernel fd cleanup on abrupt JVM exit. Run each validation separately.

```sh
cargo build --locked -j 1 -p xudao-android --features jni
python3 crates/xudao-android/tests/host-jni/run.py target/debug/libxudao_android.so
gradle -p android --max-workers=1 :vpn:testDebugUnitTest :vpn:assembleRelease
```

### Bundle the native libraries

By default `:vpn:assembleRelease` leaves native packaging to the host. To include the libraries in the AAR, build all three from the same checkout and `Cargo.lock` with the same Cargo features. Use `jni` for the default protocols (Rust 1.88+) or `jni,ssh` for opt-in SSH (Rust 1.89+). The protected-socket restrictions apply to both builds. [Native toolchain and targets](android-native.md#build-and-verify) · [Socket protection](android-socket-protection.md#socket-paths)

From the repository root, set `ANDROID_NDK_HOME` to your NDK and `XUDAO_THIRD_PARTY_NOTICES` to the reviewed notices for this build. Include the locked Android dependencies, their license texts and copyright notices, and the applicable runtime notices. Include Yamux, the TLS dependencies, and, when enabled, the SSH dependencies. Add the vendored and adapted source licenses from `sh packaging/common/source-notices.sh .` to the bundle's notices. [Source inventory](../third_party/README.md) · [Licensing](licensing.md#6-compliance-checks)

```sh
set -eu
bundle=$(mktemp -d)
features=jni
cargo ndk --platform 34 -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o "$bundle/jniLibs" build --locked --release -p xudao-android --features "$features"
export LLVM_READELF="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
crates/xudao-android/verify-load-alignment.sh "$bundle"/jniLibs/*/libxudao_android.so
mkdir -p "$bundle/assets/xudao/licenses"
cp LICENSE "$bundle/assets/xudao/licenses/LICENSE"
cp "$XUDAO_THIRD_PARTY_NOTICES" "$bundle/assets/xudao/licenses/THIRD-PARTY-NOTICES.txt"
gradle -p android -PxudaoNativeBundle="$bundle" :vpn:assembleRelease
```

Gradle packages the staged `jniLibs` and `assets` directories into `android/vpn/build/outputs/aar/vpn-release.aar`. It preserves the native library bytes. A host using the AAR as a local file also needs the Kotlin standard library on its runtime classpath. This project builds with `org.jetbrains.kotlin:kotlin-stdlib:2.2.21`.

### Device instrumentation

The opt-in `io.xudao.vpntest.ServiceForwardingTest` instrumentation uses the public Kotlin API and the app service. Package the matching JNI library in the instrumented target, install the target and test APK, and prepare VPN consent for that target on a dedicated unrooted device. Start with the service stopped. Supply the package of an installed, visible test client distinct from the host to limit capture to that client. Use the instrumentation component printed by `adb shell pm list instrumentation`.

```sh
adb shell am instrument -w -e xudaoTestClient TEST_CLIENT_PACKAGE TEST_APK_PACKAGE/io.xudao.vpntest.ServiceForwardingTest
```

The runner exercises rejected and accepted startup, protection of an unbound socket through the registered service, stats, rejected and accepted reload and repeated idle stop. End-to-end device traffic, Binder attribution, system revoke, process kill and APK loading on 4 KB and 16 KB systems require device qualification of the consuming APK.

[Android CI](android-app.md#continuous-integration) runs this fixture and a
separate UI and VPN traffic smoke test only on the API 34 x86_64 emulator.
Both use the same debug APK artifact. The instrumentation job installs the
debug app and test APK and grants `ACTIVATE_VPN` and `START_FOREGROUND` to
the instrumentation target. Physical devices, arm64 execution, 16 KB page
loading, battery use and throughput still require separate validation.

Simplified Chinese translation pending.
