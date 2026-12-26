# xudao project handoff

## Linux selection stability · 2026-12-26

The priority is fewer browsing stalls and unnecessary exit changes on weak
links, with manual choices preserved and no extra probes. The [board](board.toml)
tracks dependencies. The installed baseline is `v0.2.6` (`01bf488`). The
separate `release/xudao-0.2.7` branch contains six product commits through
`e4456d6`. Independent review passed (XUD-024). The lead pushed the product
commit to remote `master` and the release build is in progress (XUD-023).
Official assets remain unverified. Installation and browser comparison are
pending. Keep local team records out of the release.

The candidate includes ADR 0075 (`a86add1`). To replace a healthy, measured
`url-test` choice, the same proxy must beat the current ranking delay twice
in a row. Its own ranking delay must also be lower by more than `tolerance`.
Reaching the failure threshold still allows immediate replacement. TCP retries
in `url-test` groups use the short median. If a new connection on the backup
needs a retry within 30 seconds of confirmation, an eligible measured third
proxy takes priority over the original failed member. The existing
[retry budget](../adr/0065-automatic-proxy-stability.md), [manual preferences](../adr/0069-automatic-recovery.md)
and [UDP eligibility](../adr/0066-quic-transfer-health.md) still apply.

### Evidence and limits

- On `e4456d6`, 1,760 Rust tests passed and 45 were ignored by default. All
  33 Python tests, formatting and Clippy passed. Six TCP loopback tests passed
  in each of 30 runs (180/180). Privileged network namespace tests were not run.
- The alternating-delay trace dropped from six switches to zero and the brief
  recovery trace from four to zero. Sustained improvement and two consecutive
  failures at a threshold of two both switched on the second observation.
- The offline 161-proxy test ran 2,400 rounds with 386,400 observations,
  including 81,600 isolated low delays. It saw no unwanted switches. TCP,
  UDP/443 and the group preview agreed in all 2,451 checks.
- Only three unpinned groups had aligned histories for replay. At 50 ms
  tolerance, 18 comparable transitions yielded three modeled switches before
  the change and one after. Mean selected probe delay rose about 5.61 ms.
  The group used for browsing lacked a complete comparable history.
- Both baseline navigations used the same unpinned group over TCP/443. The
  first observation stopped at a redirect, leaving the final page unknown.
  The other returned HTTP 403. There was no UDP comparison. Over ten minutes,
  31 passive samples showed two changes in the group preview. Public IP changes
  and any improvement in browsing remain unverified.

### Next checks

1. Resume XUD-023 by checking the existing release build for `e4456d6`.
   Verify the workflow result, release tag and official packages before
   deployment.
2. Retain the verified `v0.2.6` rollback package. The earlier read-only
   preflight covered that version only. XUD-025 requires package verification,
   a private backup and a fresh preflight, followed by service, capture and
   selection checks after the authorized upgrade.
3. After deployment, XUD-026 compares two ordinary navigations and a matching
   ten-minute passive sample against XUD-013. Record observed route chains and
   outcomes separately. Stop at access challenges without interaction or retries.

XUD-028 completed a design review only. An unrelated group selection or an
otherwise equivalent data refresh can invalidate a confirmed backup early.
A later change could retain valid preferences while preserving their original
expiry and rejecting stale choices. This remains outside `v0.2.7`.

## Other roadmap items

XUD-007 and XUD-008 remain proposals. On `v0.2.6` a mocked API mismatch in
[the smoke script](../../.github/scripts/android_smoke.py) skipped installation
but attempted a screenshot and force-stop. All ten host smoke tests passed.
The [ELF verifier](../../crates/xudao-android/verify-load-alignment.sh) accepted
16 KB alignment and rejected 4 KB alignment and missing loadable segments.
[Android CI](../android-app.md#continuous-integration) covers API 24 and 34
x86_64 emulators. Signed APK checks on 16 KB and 4 KB systems and physical
arm64 coverage remain open under the [proposed device matrix](../adr/0011-android-vpnservice.md#113-emulator-and-device-matrix).
The [production TCP stack](../adr/0072-android-netstack-qualification.md) still
needs repeatable arm64 benchmarks.

The broader [roadmap](../architecture.md#11-roadmap) prioritizes Linux
per-command isolation over additional eBPF rules. Forwarding CPU cost and the
5% regression threshold still need [dedicated-host measurements](../ebpf-benchmarks.md).
