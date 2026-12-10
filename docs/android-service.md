# Android VPN service library

The standalone `android/` Gradle project provides the `:vpn` library for host apps on API 24 and later. The host supplies the UI and owns its application backup policy. The merged service is non-exported, requires `BIND_VPN_SERVICE`, and opts out of always-on VPN. The library provides an ongoing foreground notification with a disconnect action.

## Consent and startup

From a user-initiated action, call `VpnPermission.prepareIntent(context)`. If it returns an intent, launch the system consent screen and wait for the result. Call `XudaoVpnControl.startIfGranted(context, request)` after approval or when preparation returns null. `ConsentRequired` means the grant is missing. `Refused` carries a stable error code. `Started` acknowledges submission of the service command. The service checks consent again before probing readiness and immediately before establishing the interface.

The default `PerAppRequest(PerAppMode.ALL)` excludes the host. `ALLOW` requires a nonempty list excluding the host. `DENY` adds the host to the exclusions. A ready service resolves the selected list before building the interface. Mixed lists and unresolved packages fail the request.

## Forwarding and descriptor ownership

The fixed production `UnavailableVpnEngine` returns `E_ENGINE_UNAVAILABLE` before the service loads JNI or creates a TUN. The pending engine must embed the `xudao-core` configuration and runtime and forward IPv4 and IPv6 TCP, UDP, and DNS traffic over the borrowed TUN while preserving each flow’s original destination. Preflight must reject unsupported socket paths and remote providers before activation. The serialized service owner must start and stop a real native forwarding worker and receive an unexpected-exit signal so it can tear down the VPN if forwarding stops. See [Android socket protection](android-socket-protection.md) and [Android native integration](android-native.md).

The engine’s start call borrows the Kotlin `ParcelFileDescriptor.fd`, duplicates it for the worker, and acknowledges startup only after attachment. Startup failures must carry a stable error and support cleanup of partially started workers. Stop must quiesce the worker and release its duplicate before Kotlin unregisters socket protection and closes its PFD.

`io.xudao.android.NativeBridge.register(service)` installs the synchronous `protectFd(int)` callback. The overload `register(service, ipv4, ipv6)` also enables optional owner UID lookup on API 29+ for the VPN's assigned addresses. Every outbound path must request protection before bind or connect and close the socket on refusal. `io.xudao.android.DescriptorBridge.nativeAcquireDescriptor(int)` and `nativeReleaseDescriptor()` manage an idle duplicate. [Connection owner UID](android-owner-uid.md) · [ADR 0011](adr/0011-android-vpnservice.md)

## Build and validation

Use JDK 17, Gradle 8.13, Android Gradle Plugin 8.11.1, Kotlin 2.2.21, Android SDK platform 36 and Build Tools 35.0.0. Configure the SDK location and run `gradle -p android :vpn:testDebugUnitTest :vpn:assembleRelease` from the repository root. The service AAR contains Kotlin classes, resources, its manifest and R8 consumer rules for both JNI bridge classes. A host that uses JNI supplies `libxudao_android.so` separately.

All 34 JVM tests passed. A separate Kotlin module compiled against both registration overloads in the release AAR. On a host JVM, a host build of the Rust JNI entry points invoked the release AAR’s callback with a test connectivity service. The check covered original IPv4 and IPv6 tuples, UID 0, denial, revocation and the API 28 fallback. Device qualification still requires consent, foreground promotion, Binder UID lookup, revocation, socket protection and teardown.

Native integration requires NDK r27 or later and Android Rust targets for arm64-v8a and x86_64. Inspect every packaged library’s ELF LOAD segments with NDK `llvm-readelf -l` for at least 16 KB alignment. Check the consuming APK with `zipalign -c -P 16 -v 4` followed by its path. Verify installation and library loading on both 4 KB and 16 KB systems, then exercise packet forwarding with a real engine. JVM tests and AAR assembly cannot certify those properties.

Simplified Chinese translation pending.
