# Android connection owner UID

The UDP dispatcher can supply a socket owner's UID in `UdpFlow.meta.process` before `TrafficHandler::handle_udp` selects a route. The Kotlin service still gates production startup with `E_ENGINE_UNAVAILABLE`. Device validation and the TCP consumer are pending. [ADR 0011 §4.2](adr/0011-android-vpnservice.md#42-function-surface)

## Which flows qualify

On API 29 and later, the service registers the exact IPv4 and IPv6 host addresses it passed to `VpnService.Builder.addAddress`. A UDP handler flow qualifies after admission when the packet source matches one of those addresses. The worker passes the transport number, app source address and port, and original destination address and port to `ConnectivityManager.getConnectionOwnerUid`. Android parses numeric addresses without DNS. The resolver also accepts TCP protocol number 6 for a future connection dispatcher.

UID `0` is valid. API 24–28, forwarded sources, permission denial, a negative Android result, a full queue, a timeout or revocation leave `process` empty and the flow follows ordinary routing. A successful lookup supplies only `ProcessMetadata.uid`. The handler receives the original target and `client_remote` in either case. Captured UDP/53 goes directly to the loopback DNS service. Replies use the original packet destination as their source. [UDP dispatch](android-udp.md)

## Worker and service lifetime

A host using the `:vpn` AAR calls `NativeBridge.register(service, ipv4, ipv6)` with the numeric host addresses assigned by its VPN builder. Register before creating the UDP engine options. A `true` return confirms socket protection. UID lookup is optional. The one-argument `register(service)` installs protection alone. Stop the engine before `NativeBridge.unregister(service)`.

`UdpEngineOptions::new` snapshots the active JNI registration. An embedder can set `owner_uid` to `None` when its routing policy disables attribution. For host integration, install a callback in an isolated `OwnerUidRegistry` and assign `registry.current()` to the options. Keep the registry alive for the VPN session.

One worker accepts up to 16 queued requests. Each admitted local handler flow waits up to 250 ms on its own task. Later datagrams use the same flow and routing decision, including an unknown UID. Expiry or closure permits a fresh lookup if the tuple is admitted again.

Stop or revoke invalidates the Kotlin callback. Native unregistration wakes waiting flows and discards queued requests for the old service. An ongoing Binder call may finish later. It holds the application connectivity service and tuple, owns no packet or outbound descriptor, and its result expires with its registration. A restart can reuse that worker while the old call finishes. The worker exits when its sender disconnects. The service keeps the established socket-protection and TUN close order. [Service lifecycle](android-service.md)

## Verification

Run each command separately from the repository root. The namespace test requires `/dev/net/tun`, `unshare` and `ip`. The JNI target check requires an Android Rust target and NDK. The JVM suite requires the Android SDK.

```sh
cargo test --locked -j 1 -p xudao-android --lib --test udp_engine -- --test-threads=1
cargo test --locked -j 1 -p xudao-android --test udp_netns -- --ignored --test-threads=1
cargo ndk --platform 24 -t arm64-v8a check --locked -j 1 -p xudao-android --features jni
gradle -p android --max-workers=1 :vpn:testDebugUnitTest
```

Device qualification requires an active VPN, a known app UID on API 29+, fallback on a lower API, and revoke/restart during a lookup. Simplified Chinese translation pending.
