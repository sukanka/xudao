# Android native TUN support

`xudao-android` provides an `rlib` for Rust consumers of an existing `VpnService`
TUN descriptor and an optional Android JNI bridge that holds one descriptor in
`libxudao_android.so`. A `VpnService` can supply its TUN descriptor without root.
The Rust UDP dispatcher accepts a nonblocking TUN descriptor and an injected
traffic handler. The JNI socket protector registers the service callback used
by eligible proxy and DNS sockets. The Kotlin `:vpn` library owns the service
lifecycle. Its production JNI owner starts one shared TCP/UDP/DNS forwarder,
observes worker termination and retires the Rust-owned duplicate on stop.
[Packet forwarder](android-forwarder.md) · [TCP bring-up](android-tcp.md) · [Service library](android-service.md) · [UDP and DNS](android-udp.md) · [Socket protection](android-socket-protection.md) · [ADR 0011](adr/0011-android-vpnservice.md)

## Embedded core lifecycle

Build an `Arc<Engine>` from a validated and normalized config, then await
`Arc::clone(&engine).start_embedded()`. The config must have empty `inbounds`,
no API, and no kernel capture or socket-routing settings. File providers can
refresh while the server runs. Android requires an active socket protector
before startup and checks each new outbound socket before use.

Use `RunningServer::engine()` for the dispatcher's `TrafficHandler` and
administrative calls. If DNS is enabled, `RunningServer::addresses()` reports
one `dns` entry for both UDP and TCP on `127.0.0.1` at the assigned port.
`RunningServer::reload()` takes another normalized config and keeps that port
bound. Changes to TUN topology, DNS topology, or log level require a restart.
A rejected reload keeps serving the previous snapshot. The embedding caller
cancels its own flows before dropping the server, which cancels DNS, provider
refresh and health work. [ADR 0011 §5.2](adr/0011-android-vpnservice.md#52-embedded-engine)

Run `cargo test -p xudao-core --test embedded` for the host lifecycle tests and `cargo test -p xudao-android --test private_config` for private configuration startup, live refresh and reload. [Private VPN configuration](android-private-config.md)

## Rust packet I/O

Use `VpnService.Builder.setBlocking(false)` or keep the builder's nonblocking
default. Pass a `BorrowedFd` to `FdTun::attach` while the source owner keeps it
open. Rust owns a `F_DUPFD_CLOEXEC` duplicate and returns a `StopHandle` for the
lifecycle owner. Call `FdTun::into_packet_io(mtu)` with the configured interface
MTU to obtain one reader and one writer. This method requires `O_NONBLOCK` and
checks it with `F_GETFL`. Duplicates share file status flags. The original owner
and all aliases must keep `O_NONBLOCK` set for the duration of packet I/O and
reserve packet reads and writes for the two Rust halves. Rust never changes
those flags. The kernel TUN interface uses `read` and `write`, so there is no
per-call nonblocking flag. An attachment or setup failure releases the
descriptors it owns. Both halves share one duplicate and one stop pipe read
end. Closing the original early leaves the Rust duplicate open.

The following example uses caller-provided packet handling, drop accounting,
and lifecycle signaling. The egress worker demonstrates one packet supplied by
the consumer and can run while ingress is idle.

```rust
use xudao_android::{FdTun, PacketError, PacketRead};

let (tun, stop) = FdTun::attach(vpn_fd)?;
let (mut reader, mut writer) = tun.into_packet_io(mtu)?;
let ingress = std::thread::spawn(move || -> Result<(), PacketError> {
    loop {
        match reader.read_packet()? {
            PacketRead::Packet(packet) => on_packet(packet),
            PacketRead::Oversized => record_oversize_drop(),
            PacketRead::EndOfStream | PacketRead::Cancelled => return Ok(()),
        }
    }
});
let egress = std::thread::spawn(move || writer.write_packet(&outgoing_packet));

wait_for_vpn_stop();
stop.cancel();
let ingress_result = ingress.join();
let egress_result = egress.join();
```

The adapter accepts MTUs from 1 to `MAX_PACKET_MTU` (65,575 bytes). It treats
each packet as raw IP bytes without a packet-information header. The reader
allocates one `mtu + 1` byte buffer at setup. The extra byte detects truncation
at the read boundary. An oversized packet is consumed and reported as
`Oversized`, and the next call receives the next packet. A successful packet
borrows the buffer until the next mutable use of the reader. The writer
accepts one caller-owned slice of 1 to `mtu` bytes per call. It waits for
writability under backpressure. A short write is an error and the writer
never sends a suffix as another packet. The adapter starts no threads,
allocates nothing per packet, and has zero userspace queue capacity in either
direction. Kernel buffering still applies. IP validation, fragmentation,
and forwarding belong to the consumer.

Each operation polls its packet direction and the stop pipe before attempting
I/O. Interruptions and would-block results return to polling. The reader can
deliver final queued input at hangup and reports `EndOfStream` once input is
exhausted. Packet descriptor faults are returned as `PacketError` with a
stable numeric code and an English message.

`StopHandle::cancel` and dropping the handle both close the pipe's sole
writer. The resulting persistent hangup wakes both directions and takes
priority when stop and packet readiness appear in the same poll. An I/O
operation already proceeding from a readiness result may finish. Cancellation
does not interrupt work in the consumer. Lifecycle code can signal stop, join
both workers, handle their results, then close its own `ParcelFileDescriptor`.
Dropped Rust halves release the Rust duplicate when the last half is gone.

## Readiness-only attachment

`FdTun::attach` also accepts blocking descriptors for readiness-only use.
`wait_readable` polls without reading and leaves queued packets available
through `AsFd`, including when it reports `Hangup`. Cancellation wakes the
wait. A consumer doing its own reads, writes, or other work must arrange
bounded shutdown for that work. [Readiness tests](../crates/xudao-android/tests/fd_tun.rs)

## JNI descriptor lifecycle

Build with `--features jni`, load `xudao_android`, and declare these static
native methods on `io.xudao.android.DescriptorBridge`.

| Method | JNI signature | Effect |
| --- | --- | --- |
| `nativeAcquireDescriptor(fd: Int): Int` | `(I)I` | Holds one Rust-owned `F_DUPFD_CLOEXEC` duplicate until release. |
| `nativeReleaseDescriptor(): Int` | `()I` | Closes the held duplicate before returning. An empty slot also returns `OK`. |

The loaded library has one slot shared by all callers. Both operations hold
the same lock through their state change. Acquire checks occupancy first, so
repeated or competing acquires return `E_ALREADY_RUNNING` while the slot is
occupied. A failed duplication leaves the empty slot available for a retry.
The kernel validates the raw integer during duplication. The bridge preserves
the original descriptor and its flags. It holds the duplicate without starting
a worker, polling the device, or reading any packets.

Kotlin owns the `ParcelFileDescriptor` from `VpnService.Builder.establish()`.
Keep it open from the lookup of `pfd.fd` through the acquire call, including
during revoke, so the integer cannot be recycled before duplication. Assign
one lifecycle owner to release each successful acquisition. In normal teardown
that owner releases the slot and closes its own `ParcelFileDescriptor`. If the
original closes early, the duplicate lives until release. Release always acts
on the currently held duplicate. Finish all teardown callbacks before the next
acquisition. A caller that gets `E_ALREADY_RUNNING` must leave teardown to
the current owner.

| Return | Meaning |
| --- | --- |
| `0` (`OK`) | Acquire holds the duplicate, or release completed |
| `1` (`E_INVALID_ARGUMENT`) | Invalid file descriptor |
| `3` (`E_ALREADY_RUNNING`) | Descriptor already acquired |
| `5` (`E_TUN_FD`) | Could not duplicate the packet descriptor |
| `9` (`E_INTERNAL`) | Internal error caught at the JNI boundary |

The Rust API also returns `E_TUN_FD` for device/poll faults and `11` (`E_IO`)
for stop-pipe failures. `DescriptorError` supplies an English message.
`JNI_OnLoad` returns JNI 1.6 on success or `JNI_ERR` on failure. If the VM
unloads the library, `JNI_OnUnload` retires the management thread, revokes UID
lookup and socket protection and releases any held descriptor-bridge duplicate. The descriptor bridge retains only its duplicate. While
registered, the protector retains the VM and a global class reference for the
synchronous `protectFd(int)` callback. All JNI exports catch unwinds. The
JNI feature requires `panic = "unwind"`. [Socket protection](android-socket-protection.md#register-the-service) · [Connection owner UID](android-owner-uid.md)

## Build and verify

Run the host tests with `cargo test --locked -p xudao-android`. The packet I/O
suite uses `AF_UNIX/SOCK_SEQPACKET` for bidirectional I/O, backpressure, and
stop behavior. The Linux integration test uses a real TUN interface and a
kernel UDP and TCP sockets in disposable network namespaces. To run them, use a Linux
host with `/dev/net/tun`, user and network namespaces, `unshare`, `ip`, and
`timeout`.

```sh
cargo test --locked -p xudao-android --test tun_netns --test udp_netns --test tcp_netns -- --ignored --nocapture --test-threads=1
```

Build the JNI libraries for Android 14 (API 34), the minimum supported by both
the app and VPN library. [ADR 0077](adr/0077-android-14-minimum.md)
Use Android NDK r27 or newer, `cargo-ndk` and Rust standard libraries for the
three target ABIs. With rustup and a Linux x86-64 NDK host toolchain, run the
commands from the workspace root. Set `ANDROID_NDK_HOME` to the installed NDK
directory first.

```sh
rustup target add aarch64-linux-android x86_64-linux-android armv7-linux-androideabi
cargo ndk --platform 34 -t arm64-v8a -t x86_64 -t armeabi-v7a \
  -o target/android-jni build --locked -p xudao-android --release --features jni
export LLVM_READELF="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
crates/xudao-android/verify-load-alignment.sh \
  target/android-jni/arm64-v8a/libxudao_android.so \
  target/android-jni/x86_64/libxudao_android.so \
  target/android-jni/armeabi-v7a/libxudao_android.so
```

The crate build script sets `-z max-page-size=16384` and
`-z common-page-size=16384` on the Android cdylib. The verifier requires at
least one `PT_LOAD` segment and checks each segment's alignment and 16 KB
file-offset/virtual-address congruence. APK entry alignment and loading on
4 KB and 16 KB devices are separate packaging and device checks.

### Historical descriptor-only verification, 2026-12-10

- Linux x86-64 had rustc `1.102.0-nightly (852931e6d)`, Cargo
  `1.102.0-nightly (39eba940b)`, LLVM tools `23.1.5`, and Rust standard-library
  sources. Only the host Rust target was preinstalled. No Android NDK, SDK,
  `cargo-ndk`, rustup, or emulator was found.
- The reviewer ran `cargo test --offline --locked --workspace` on the host.
  566 tests passed, 0 failed, and 5 were ignored. `cargo fmt --all -- --check`
  and `cargo clippy --workspace --all-targets -- -D warnings` also passed.
  The nine Android crate tests cover `AF_UNIX/SOCK_SEQPACKET` readiness,
  ownership, cancellation, hangup, release/restart, failed and racing
  acquisition, and panic handling.
- `cargo rustc --offline --locked -Zbuild-std=std,panic_unwind -p xudao-android
  --features jni --lib --crate-type rlib --target <target>` produced archives
  for all three targets. `llvm-nm` found `JNI_OnLoad`, `JNI_OnUnload`,
  `Java_io_xudao_android_DescriptorBridge_nativeAcquireDescriptor`, and
  `Java_io_xudao_android_DescriptorBridge_nativeReleaseDescriptor` in each archive.
  ARM64 Android Clippy with the JNI feature passed.
- The following release check passed for all three Android ABIs using the
  locally installed standard-library sources.

  ```sh
  cargo check --offline --locked -Zbuild-std \
    --target aarch64-linux-android --target x86_64-linux-android \
    --target armv7-linux-androideabi --features jni -p xudao-android --release
  ```
- The ARM64 Android cdylib build reached linking and failed because
  `aarch64-linux-android24-clang` was missing. The verifier accepted a 16 KB
  host ELF fixture and rejected a 4 KB fixture and an object with no `PT_LOAD`.
  That descriptor-only run verified alignment on the host ELF fixtures.

## Integrated native library

**Historical API 24 verification.** These results predate the Android 14 minimum.
For current builds, follow [Build and verify](#build-and-verify).

The earlier UDP dispatcher, descriptor bridge, socket protector and owner UID bridge
were verified together before service management was added. Both `cargo check` and `cargo build --release` passed with
NDK r27d at API 24 and `--features jni -Zbuild-std` for arm64-v8a, armeabi-v7a
and x86_64. Each library exported both VM hooks and all six native methods
declared in the release AAR, including `nativeInstallOwnerUid`. All four
`PT_LOAD` segments in each library passed the 16 KB alignment check.

The service release added five JNI methods for preflight, start, reload, stop
and stats. The API 24 `jni,ssh` release AAR contained three NDK-linked libraries.
Each exported both VM hooks and eleven native methods. Their SHA-256 hashes matched
the ELF files checked for 16 KB alignment. A Linux JVM ran the packaged Kotlin
engine through startup, profile reload and shutdown using the host JNI library.
APK entry alignment, platform callbacks and forwarding on 4 KB and 16 KB Android
devices still require qualification. [Service AAR](android-service.md#bundle-the-native-libraries)

Simplified Chinese translation pending.
