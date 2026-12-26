# xudao project handoff

Reviewed 2026-12-26 at `v0.2.6` (`01bf488`). The [board](board.toml) records
results and dependencies. XUD-007 and XUD-008 are proposals only. Neither has
an implementation or release commitment.

## What QA observed

- All 10 host tests passed with
  `python3 -B -m unittest discover -v -s .github/scripts -p test_android_smoke.py`.
  They cover VPN state detection and HTTP probes. The preflight failure path
  needed a separate check.
- QA called [android_smoke.main](../../.github/scripts/android_smoke.py) with
  all external effects mocked. The selected emulator reported API 35 when the
  script expected 34. It returned 1 and skipped installation, yet attempted
  one failure screenshot and one app force-stop. The exception handler takes a
  screenshot and cleanup checks only whether a serial was selected.
- QA used Clang and LLD to build three minimal AArch64 samples. The
  [ELF verifier](../../crates/xudao-android/verify-load-alignment.sh) accepted
  16 KB alignment (exit 0) and rejected 4 KB alignment and an object without
  `PT_LOAD` segments (exit 1 each). These host checks exercised no Android
  device, APK installation, JNI loading or VPN traffic.

## Team recommendations

1. First protect rejected targets from screenshots and app termination. If
   selected, the XUD-007 fix would need independent review of that commit in
   XUD-008. Keep the existing emulator matrix for this change.
2. Assess arm64 runtime compatibility separately. [Android CI](../android-app.md#continuous-integration)
   checks ELF and debug APK ZIP alignment for three ABIs. Its API 24 and 34
   x86_64 emulator jobs leave page size unmeasured. An opt-in emulator check
   could verify API 35 or 36, `arm64-v8a`, `PAGE_SIZE=16384` and enforcing
   SELinux before installation. Keep real devices outside the CI scripts.
3. For evidence that users can connect, follow the proposed
   [ADR 0011 device matrix](../adr/0011-android-vpnservice.md#113-emulator-and-device-matrix).
   Use one [signed release APK](../android-app.md#release) on the 16 KB image
   and a 4 KB system. Record JNI loading, VPN start and stop, and TCP, UDP and
   DNS results. Track physical arm64 coverage separately. Prioritize repeatable
   throughput and battery measurements ahead of a Quick Settings tile.

## Repository direction

- **Android** uses the Compose client and unrooted `VpnService`. Kotlin owns
  the original TUN descriptor and lifecycle under [ADR 0067](../adr/0067-android-client.md).
  [ADR 0072](../adr/0072-android-netstack-qualification.md) leaves the production
  TCP stack open pending comparable arm64 workloads and resource measurements.
- **Linux** prioritizes per-command isolation over wider eBPF rules in the
  [roadmap](../architecture.md#11-roadmap). [Isolated commands](../adr/0062-linux-isolated-exec.md),
  [named namespaces](../adr/0063-named-linux-netns.md) and
  [path policies](../adr/0064-isolated-policy.md) already exist. Forwarding CPU
  cost and the 5% regression threshold still need repeatable
  [benchmarks](../ebpf-benchmarks.md) on a dedicated Linux 6.18+ host with BTF,
  TUN and privileges for network namespaces.
