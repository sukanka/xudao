# xudao project handoff

## Current checkpoint · 2026-12-26

Linux `v0.2.7` (`e4456d6`, Arch `0.2.7-1`) remains installed. The separate
`release/xudao-0.2.8` candidate `e1f18a5` includes the backup lifetime fix and
Android 14 minimum. It remains unpublished and uninstalled. All nine product
commits retained their reviewed file trees after attribution updates. Keep
the [board](board.toml) and handoff local.

### Android 14 minimum

The user chose Android 14 (API 34) as the minimum, superseding the earlier
low `minSdk` policy. Candidate commits cover ADR 0077 (`c33a0bd`), Gradle and
Kotlin (`6e75dba`), native builds and CI (`64301b9`), and bilingual guides
(`5af19b5`). Both modules and JNI builds use API 34 as the minimum. Compile
and target SDKs remain 36. Emulator checks use API 34 x86_64 only. The three
native ABIs, 16 KB alignment checks and separate kernel policy remain in place.

XUD-047 resolves XUD-007. Independent offline verification (XUD-008 within
XUD-049) simulated a job expecting API 34. APIs 33 and 35 triggered no install,
screenshot or force-stop. API 34 retained normal installation and cleanup.
API 24 coverage is historical.

XUD-049 passed formatting, Clippy, 1,775 Rust tests (45 ignored) and 39 Python
tests. XUD-050 completed the independent Android review. XUD-053 is in progress
for `e1f18a5` on `feat/verify-android14-e1f18a5`. Confirm the official APK
checks and API 34 emulator results before XUD-041 publication, XUD-042 upgrade
and XUD-043 observation.

XUD-054 is updating existing local role preferences on `chore/xud054-team-models`
from `78c916c`. The `magpie` provider lists Mistral AI DeepSeek V4.1 Flash
(`rv/mistral/deepseek-v4-1-flash-1017`), but the subagent allowlist excludes
that route. Only GPT-6.3 Astra was authorized for subagents. Check the
authorized catalog before assigning work.

### Rust build disk usage

Rust 1.101 stabilized `rustc -Cembed-metadata=no`. Stable Cargo 1.101 did
not enable it by default. Only the local 1.103 nightly was tested (XUD-051).
It automatically passed `-Z embed-metadata=no` for eligible library builds.
Upstream version and default policy suggest the same behavior for the
[pinned CI toolchain](../engineering.md#1-toolchain-and-repository)
(`nightly-2026-12-10`), which was not measured. The older 1.88, 1.89 and
1.98 compatibility builds lack this feature.

XUD-052 compared isolated offline builds on that local nightly with the same
`debug=0` and `incremental=0` settings. Sizes are apparent bytes from `du -sb`.

| Sample | Libraries using split metadata | Forced embedding | Default | Reduction |
| --- | ---: | ---: | ---: | ---: |
| `xudao-common` | 32/32 | 104,043,226 | 77,911,775 | 25.12% |
| `xudao-rules` | 37/37 | 128,667,861 | 94,607,252 | 26.47% |

These figures cover only the two sample builds. Workspace and executable
size effects remain unknown. The audit left project flags and existing caches
unchanged.

## Linux selection stability

For `v0.2.7`, independent review, the release workflow and Linux cross-builds
passed. All eight asset digests matched `SHA256SUMS`.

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

The first two ten-minute windows used 31 passive samples at 20-second
intervals. The first `v0.2.7` window began 35 seconds after restart. A separate
ten-minute window observed the warmed-up service.

| Observed member preview changes | v0.2.6 | v0.2.7 after restart | v0.2.7 warm |
| --- | ---: | ---: | ---: |
| Unpinned group used for browsing | 2 | 1 | 0 |
| Sum across all `url-test` groups | 7 | 7 | 4 |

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

The candidate implements ADR 0076 (`57db809`) for `url-test` groups that list
only proxies directly. It retains confirmed choices through unrelated selector
edits and equivalent provider updates without extending either deadline.
Pending confirmations keep global checks. Pin changes in the same group still
invalidate B. Full reloads and geographic data updates remain outside this change.

**Before the Android minimum changed**, XUD-037 checked `996c82b`. Rust had
1,775 passes, zero failures and 45 ignored tests. All 33 Python tests passed.
XUD-044 passed four offline rounds with 161 proxies, each with 600 unrelated
edits and 24 local provider refreshes (12 rule and 12 proxy). TCP, UDP/443 and
preview agreed in 631 samples in the main scenario. The 30- and 60-second
boundaries held. These checks predate the combined candidate `e1f18a5`.

## Other roadmap items

Physical arm64 devices and signed APK loading on 16 KB and 4 KB systems still
need separate validation. The [production TCP stack](../adr/0072-android-netstack-qualification.md)
still needs repeatable arm64 benchmarks.

The broader [roadmap](../architecture.md#11-roadmap) prioritizes Linux
per-command isolation over additional eBPF rules. Forwarding CPU cost and the
5% regression threshold still need [dedicated-host measurements](../ebpf-benchmarks.md).
