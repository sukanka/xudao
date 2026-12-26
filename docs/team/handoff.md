# xudao project handoff

## Linux selection stability · 2026-12-26

Linux `v0.2.7` (`e4456d6`) is published and Arch package `0.2.7-1` is installed.
Independent review, the release workflow and Linux cross-builds passed. All
eight asset digests matched `SHA256SUMS`. The [board](board.toml) tracks the
release, upgrade and follow-up work. Keep these team records local.

Before upgrading, the operator backed up configuration, state, packages and
manifests with root-only access. Both offline checks passed with the same four
existing warnings. Only xudao changed. All 25 package files matched. The service
stayed active after one requested restart, TCP and UDP capture were attached,
and both routes were valid. The two fixed preferences and all 26 manual group
choices were unchanged.

[ADR 0075](../adr/0075-url-test-stability.md) targets unnecessary exit changes
on weak links without adding probes. To replace a healthy, measured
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

### Deployment observations

Each ten-minute window included 31 passive samples at 20-second intervals.
The `v0.2.7` window began 35 seconds after the restart.

| Observed changes in the selected member preview | v0.2.6 | v0.2.7 |
| --- | ---: | ---: |
| Unpinned group used for browsing | 2 | 1 |
| Sum across all `url-test` groups | 7 | 7 |

Each version had one navigation per site. The first baseline observation
stopped at HTTP 307. After the upgrade, the redirect led to an HTTP 403
challenge and observation stopped without interaction or retry. TCP and UDP
used the same proxy in the observed snapshots. The second site returned HTTP
403 before the upgrade and HTTP 200 afterwards. First contentful paint took
1.72 seconds, but the observer could not confirm visible posts within 22 seconds.
Only TCP was observed for that visit and for both baseline visits.

Cold start, network variation and different stopping points limit comparison.
A preview change cannot establish a public IP change. These visits cannot show
whether the release improved browsing.

### Confirmed backup lifetime

XUD-031 reproduced the issue from XUD-028 on `v0.2.7` using synthetic routes
and a paused clock. With no edit or an unchanged provider response, TCP,
UDP/443 and preview retained confirmed backup B until its 60-second expiry.
An unrelated selector edit or publication of unrelated rule or proxy provider
changes dropped B immediately and lost the 30-second preference for a measured
third proxy over failed A. Stale confirmations were rejected.

XUD-032 completed the ADR 0076 design on `docs/xud032-backup-lifetime` at
`ae969e4`. It remains separate from `master` and the installed `v0.2.7`.
The design covers only `url-test` groups that list proxy nodes directly. It
keeps global checks for pending confirmations and invalidates B on a pin change
in the same group. Full reloads and geographic data updates remain out of scope.

Three assignments are in progress from `ae969e4`.

| Task | Branch | Next step |
| --- | --- | --- |
| XUD-033 | `fix/xud033-confirmed` | Preserve both proxy identities and the original expiry across unrelated selections and proven equivalent provider updates. |
| XUD-034 | `test/xud034-confirmed` | Show that the regression tests fail on `v0.2.7`, then check expiry boundaries and invalidation against the fix. |
| XUD-035 | `docs/xud035-confirmed` | Align the English and Simplified Chinese guides and draft highlights with the tested behavior. |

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
