# Android outbound socket protection

Android DNS and proxy dialers require the active `VpnService` to approve each new outbound socket. The callback runs synchronously after socket creation, while the fd is unbound and unconnected. A missing registration, a `false` result, an exception, or revocation during the callback returns `E_PROTECT`. The caller drops its new socket before it can bind, connect, or send. Protection requires no root privileges. [ADR 0011 §6](adr/0011-android-vpnservice.md#6-socket-protection)

## Register the service

With the `xudao-android` `jni` feature enabled, load `libxudao_android.so` and supply these static methods on `io.xudao.android.NativeBridge`.

| Method                           | JNI signature | Contract                                                                                                                                                                                         |
| -------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `nativeInstallSocketProtector()` | `()I`         | Register after the service is prepared and before starting outbound work. `0` means installed, `3` means already registered, `8` means callback setup failed, and `9` means an internal failure. |
| `protectFd(fd)`                  | `(I)Z`        | Kotlin calls `protect(fd)` on the current service and returns its boolean result. Return `false` when the service is unavailable. The fd belongs to the Rust dialer for the entire call.         |
| `nativeRevokeSocketProtector()`  | `()I`         | Call on stop or `onRevoke`. Revocation is idempotent and returns `0` on success.                                                                                                                 |
| `nativeCanProtectSocket(path)`   | `(I)Z`        | Query whether the current registration can attempt protection for an unmarked socket created by the specified path.                                                                              |

Installation caches the VM, a global reference to the declaring class and the static `protectFd` method ID. The dial thread attaches to the VM as needed. Java exceptions are cleared and reported as a refusal. The callback must finish its work before returning and must never retain, adopt or close the fd. `ProtectorSlot::failures()` counts socket protection failures without collecting addresses, query names, or payloads.

Serialize service registration and teardown. Revoke before releasing the service and finish the old teardown before registering its successor. A dial whose callback returns after a revoke or replacement fails even if Java returned `true`. Revocation applies to new sockets and pending approvals. The service owner also stops existing flows and pooled connections during teardown.

## Socket paths

| Capability ID | Constructor      | Consumers                                                                                  |
| ------------- | ---------------- | ------------------------------------------------------------------------------------------ |
| `1`           | Proxy dialer TCP | DIRECT TCP, proxy-server TCP, stream transports and health probes using those outbounds    |
| `2`           | Proxy dialer UDP | Connected DIRECT and proxy-server UDP, SOCKS5 relay, Hysteria2 and TUIC v5 QUIC sockets |
| `3`           | Resolver TCP     | Plain TCP, UDP truncation retry, TCP bootstrap, direct DoT and DoH                         |
| `4`           | Resolver UDP     | Plain upstream queries, UDP bootstrap, system IP nameservers and direct DoQ                |

All other JNI IDs return `false`. Each listed constructor also returns `false` from the capability query while the slot is empty. The result is a snapshot. Every dial still calls `protectFd`. Leave the outbound mark unset on Android. An explicit mark, including zero, fails before `SO_MARK` could replace the service's routing mark. Linux retains its socket marks, resolver fallback and existing transports.

| Path                                | Protected runtime behavior                                                                                                                                                                                                   |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Operating-system hostname lookup    | Blocked before `lookup_host`. Supply a protected `HostResolver` for names. Numeric destinations need no lookup. Proxy-server names and DIRECT targets retain separate resolution methods.                                    |
| Hysteria2 TCP, UDP and port hopping | The proxy dialer protects each new QUIC socket before bind. `rsteria2` reuses the fd across hops. Reconnects require fresh approval, and revocation blocks new use of cached connections. |
| TUIC v5 TCP and UDP | The dialer protects a fresh UDP socket before bind for each peer address attempt. Quinn uses only that socket without native probes. A protection failure stops retries. [TUIC v5](tuic-v5.md) |
| Direct DoQ, including `#DIRECT`     | The resolver protects the UDP fd before bind and gives Quinn the bound socket through an adapter that opens no extra sockets. Bootstrap uses protected DNS sockets and TLS verifies the configured hostname.                  |
| Proxied DNS, including proxied DoQ  | Requires a `DnsDialer` that opts in for the selected route. Proxied DoQ supplies Quinn with an abstract datagram socket. Its underlying session must protect every real socket, including retries through a pinned outbound. |
| Remote provider downloads           | The direct and routed downloaders return `E_PROTECT` before network I/O. Embedded core startup and reload reject remote provider URLs and accept local file providers.                                                 |

`HostResolver` and `DnsDialer` default to ineligible in protected mode. The
core adapters opt in because they use the protected resolver and proxy dialer,
including Android's direct DNS bootstrap. They preserve typed protection
errors when passing between the resolver and proxy. A `DnsError::Protect`
terminates the query, including address and nameserver retries.

## Platform integration

Rust embedders can register a synchronous callback with `install_protect_fd(android_protector(), callback)` and revoke it through the same slot. Packet-dispatcher socket factories can call `OutboundSockets::default().protect(&socket, None)` immediately after creation. Link the bridge, resolver and dialer into the same native library so they share the process slot. Host tests can inject a local `ProtectorSlot` without changing other dialers in the process.

The Rust packet dispatcher accepts a caller-provided DNS socket factory. The Kotlin service library implements the protection callback. Its service registers protection before native start. The first refusal for a live service generation closes the new socket and schedules VPN teardown. Real platform protection still requires device validation. Protected sockets use the system default network. Reconnection after network changes belongs to the flow owner. [Service library](android-service.md) · [UDP and DNS packet path](android-udp.md)

## Verification

`cargo test --locked -p xudao-proxy -p xudao-dns -p xudao-android --lib` runs the host tests. They inspect the borrowed fd before bind or connect, check loopback peers after refusal, and exercise a revoke and restart while a callback is in flight. The resolver tests also complete a DoQ exchange with a loopback server and a local certificate, checking approvals for both bootstrap and QUIC.

`cargo test --locked -p xudao-android --test udp_engine` also drives a DNS packet through a factory using the protector. Refusal and revocation each leave the listener and the packet peer without a datagram.

Current JNI builds target Android 14 (API 34) as the minimum. Loading the
library in an app and exercising the real service callback require Android
instrumentation. [Native build and ELF verification](android-native.md#build-and-verify)

**Historical verification.** The integrated JNI release library was cross-linked
with NDK r27d at API 24 for `arm64-v8a`, `armeabi-v7a` and `x86_64`. The
repository's ELF verifier confirmed 16 KB load-segment alignment for each ABI.

Simplified Chinese translation pending.
