# Android native descriptor support

`xudao-android` provides an `rlib` for Rust packet consumers and an optional
Android JNI bridge that holds one descriptor in `libxudao_android.so`. It works without root.
VPN startup, packet forwarding, and protected outbound sockets are pending.
The design for those components is in [ADR 0011](adr/0011-android-vpnservice.md).

## Rust descriptor lifecycle

1. Pass a `BorrowedFd` to `FdTun::attach`. It returns an `FdTun` and a
   `StopHandle`. Rust uses `F_DUPFD_CLOEXEC` and owns the duplicate. The source
   retains its owner, descriptor flags, and shared file status flags, including
   `O_NONBLOCK`. Setup failures release any descriptors already acquired.
2. Move `FdTun` to the packet consumer. `wait_readable(&mut self)` blocks in
   `poll` on the duplicate and a self-pipe, retrying on `EINTR`. It allocates
   nothing per wait and leaves every packet queued. On `Readable` the consumer
   can read one packet through `AsFd` into its own buffer. An Android TUN read
   yields raw IP without a packet-information header. Handle `EAGAIN` by waiting
   again and EOF by ending the loop. `Hangup` can coincide with queued data.
3. Keep `StopHandle` with the lifecycle owner. `cancel(self)` or dropping the
   handle closes the sole writer of a `pipe2(O_NONBLOCK | O_CLOEXEC)` pipe.
   That produces a persistent `POLLHUP` even if cancellation precedes the
   first wait. This stop-only pipe needs no wake byte, drain, or queue. If both
   descriptors are ready in one poll, `Cancelled` takes priority.
4. On `Cancelled`, drop `FdTun` and return from the consumer. Its owner can
   then join the thread and close the original `ParcelFileDescriptor`.
   An early close of the original alone leaves the duplicate alive.

The component starts no thread of its own. The consumer must be the sole reader
and coordinate any changes to shared status flags with the owner. Cancellation
wakes `poll`. A consumer doing work or I/O after the wait must arrange its own
bounded shutdown. The sequence-packet tests exercise this API on Linux.
[Host tests](../crates/xudao-android/tests/fd_tun.rs)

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
unloads the library with its class loader, `JNI_OnUnload` releases any held
duplicate through the same idempotent operation and returns void. All four
exports catch unwinds. The JNI feature requires `panic = "unwind"` and
holds no VM references between calls.

## Build and verify

The native build requires the Android NDK r27 or newer, `cargo-ndk`, and Rust
standard libraries for the three target ABIs. With rustup and a Linux x86-64
NDK host toolchain, run the following from the workspace root. Set
`ANDROID_NDK_HOME` to the installed NDK directory first.

```sh
rustup target add aarch64-linux-android x86_64-linux-android armv7-linux-androideabi
cargo ndk --platform 24 -t arm64-v8a -t x86_64 -t armeabi-v7a \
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

### Worktree verification, 2026-12-10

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
  Android shared-library alignment and device loading still require an NDK build.

## Next dependency

Connect a bounded packet consumer to `FdTun` and integrate an embedded engine
with socket protection before exposing the service-level `NativeBridge.nativeStart`.
The UDP/DNS slice needs to preserve the original destination and protect every
upstream socket before connect or send. TCP requires a userspace netstack.

Simplified Chinese translation pending.
