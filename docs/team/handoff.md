# xudao project handoff

## Current checkpoint · 2026-12-26

Linux `v0.2.8` (`e1f18a5`, Arch `0.2.8-1`) is published, installed and serving.
The release is Latest with nine assets, and the `master` Linux cross-build and
Android workflows passed. All nine product commits retained their reviewed file
trees after attribution updates. Keep the [board](board.toml) and handoff local.

### Android 14 minimum

The user chose Android 14 (API 34) as the minimum, superseding the earlier
low `minSdk` policy. Product commits cover ADR 0077 (`c33a0bd`), Gradle and
Kotlin (`6e75dba`), native builds and CI (`64301b9`), and bilingual guides
(`5af19b5`). Both modules and JNI builds use API 34 as the minimum. Compile
and target SDKs remain 36. Emulator checks use API 34 x86_64 only. The three
native ABIs, 16 KB alignment checks and separate kernel policy remain in place.

XUD-047 resolves XUD-007. Independent offline verification (XUD-008 within
XUD-049) simulated a job expecting API 34. APIs 33 and 35 triggered no install,
screenshot or force-stop. API 34 retained normal installation and cleanup.
API 24 coverage is historical.

XUD-049 passed formatting, Clippy, 1,775 Rust tests (45 ignored) and 39 Python
tests. XUD-050 completed the independent Android review. XUD-053 verified
`e1f18a5` in the official workflow. Both APKs required minimum API 34, and the
app APK required target SDK 36 plus its signature, three ABIs and 16 KB ZIP and
ELF checks, while the test APK only had to contain the x86_64 JNI. The host JNI
and APK jobs passed, and the API 34 x86_64 emulator smoke and instrumentation
jobs passed. The Linux cross-build and CI checks passed, and real arm64 devices
and 16 KB device runs remain unverified and must not be inferred from the
emulator.

### Team roles and models

The team keeps the six logical roles `lead`, `pm`, `architect`, `dev`, `qa`
and `integrator`. `lead` only splits, dispatches, coordinates and tracks
progress. `pm` and `architect` may dispatch bounded level-two work, and
level-two members never dispatch. The dedicated `integrator` independently
reviews, accepts, merges and cleans up, and authors run their own checks but
never accept or merge their own work. XUD-060 accepted this structure in the
local team history at `bf1380b`.

GPT-6.3 Astra plans and accepts. DeepSeek V4.1 Flash 1017 on the Mistral AI
`magpie` route was verified as available and is used for execution, diagnosis
and tests (XUD-054, XUD-056). Existing members keep their assigned model instead
of switching automatically, and commit trailers use only the actual model
display name. XUD-057 and XUD-058 confirmed that a product or architecture role
can delegate one bounded check to a Flash worker and review its evidence.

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

XUD-042 installed the official `0.2.8-1` package over `0.2.7-1` after matching
GitHub digests, a private backup and a service-account offline preflight. A
single package transaction and one requested restart succeeded, all 25 package
files matched, and the service stayed active with no automatic restart. The
controller reported 0.2.8, TCP and UDP capture stayed attached, both IP routes
were valid, and the original configuration, fixed preferences and manual group
choices were preserved. No rollback was required.

| Observed member preview changes | v0.2.6 | v0.2.7 after restart | v0.2.7 warm | v0.2.8 warm |
| --- | ---: | ---: | ---: | ---: |
| Unpinned group used for browsing | 2 | 1 | 0 | 0 |
| Sum across all `url-test` groups | 7 | 7 | 4 | 1 |

The `v0.2.8` column comes from XUD-061. Cold start, network variation and
different stopping points limit comparison, and a preview change cannot
establish a public IP change.

### Browsing after v0.2.8

XUD-043 ran after the verified XUD-042 deployment and used one normal
navigation per site through a fresh temporary profile and the default
transparent proxy, with no interaction, retry or automated repeat request.
Both visits used the same unpinned group and the same exit leaf. The first site
answered HTTP 307 over HTTP/1.1, then HTTP/2 403 with an explicit challenge
header, and stopped there. Its TCP and UDP paths were identical. The second
site answered HTTP/2 200 with TTFB 1,351 ms and first contentful paint
2,260 ms, but its DOM matched a verification gate and showed no feed content,
and only TCP was observed in that window. Neither site displayed ordinary
content, so HTTP success is not content success. Single visits cannot establish
a public IP change or a browsing improvement, and site names, paths and
identifiers are not recorded.

### Passive selection observation

XUD-061 first discarded a window where a group type was compared as `UrlTest`
instead of `URLTest`. Its topology, pin and UDP figures agreed with the retained
window. The retained warm window, after the deployment, used GET only, with no
active probe, selection, configuration or service change. It ran 31 rounds at
20-second intervals spanning about 600 s, with 0 fetch errors and version 0.2.8
in every round. The unpinned group used for browsing kept the same leaf in all
rounds. Member preview changes were 0 in that group and 1 across all `url-test`
groups, and fixed preferences and membership stayed constant. `firstReplies`
rose by 26 while `quicStalls`, `relayFailures`, `setupFailures` and
`unansweredInitials` had zero delta, and no recovery restart was observed. The
window is warm and passive, so flips shorter than the 20-second interval stay
invisible, and the comparison is not causal.

### Confirmed backup lifetime

XUD-031 reproduced the issue from XUD-028 on `v0.2.7` using synthetic routes
and a paused clock. With no edit or an unchanged provider response, TCP,
UDP/443 and preview retained confirmed backup B until its 60-second expiry.
An unrelated selector edit or publication of unrelated rule or proxy provider
changes dropped B immediately and lost the 30-second preference for a measured
third proxy over failed A. Stale confirmations were rejected.

The release implements ADR 0076 (`57db809`) for `url-test` groups that list
only proxies directly. It retains confirmed choices through unrelated selector
edits and equivalent provider updates without extending either deadline.
Pending confirmations keep global checks. Pin changes in the same group still
invalidate B. Full reloads and geographic data updates remain outside this change.

**Before the Android minimum changed**, XUD-037 checked `996c82b`. Rust had
1,775 passes, zero failures and 45 ignored tests. All 33 Python tests passed.
XUD-044 passed four offline rounds with 161 proxies, each with 600 unrelated
edits and 24 local provider refreshes (12 rule and 12 proxy). TCP, UDP/443 and
preview agreed in 631 samples in the main scenario. The 30- and 60-second
boundaries held. These checks predate the combined release `e1f18a5`.

### Loopback transport observations

XUD-066 read the released selection path, and XUD-067 and XUD-068 measured it
offline. On a loopback-only installed `v0.2.8` instance with three healthy
SOCKS5 members, stopping the first two synthetic listeners made two new
connections repeat A then B before the next probe. The healthy third member
stayed unselected, a separate local control connection succeeded, and repeated
refusals took 3 to 5 ms without reproducing a prolonged page stall. A second
fixture used only two VMess to VLESS endpoints and again repeated the refused
pair. A local syscall trace showed `SO_ERROR=ECONNREFUSED`. With live endpoints,
target refusal and bad authentication both appeared as an early EOF, and a
silent endpoint timed out. The trace separates socket phases in that fixture,
but production error attribution, an eligible third member for both protocols
and real-site causality remain unproven.

No new switching policy was implemented. XUD-064 ranked a possible later step
only after explicit transient setup failures on both members, keeping the
primary, pin authority, the existing 5- and 30-second budgets, one retry and no
replay. Existing tests cover the safety boundaries but do not demonstrate a
second failed pair. XUD-065 limited any later discussion to a definite proxy
endpoint refusal on a new direct connection, and successful confirmations still
win, while site verification, Hysteria2 failures and unknown errors stay out of
scope.

## Other roadmap items

Physical arm64 devices and signed APK loading on 16 KB and 4 KB systems still
need separate validation. The [production TCP stack](../adr/0072-android-netstack-qualification.md)
still needs repeatable arm64 benchmarks.

The broader [roadmap](../architecture.md#11-roadmap) prioritizes Linux
per-command isolation over additional eBPF rules. Forwarding CPU cost and the
5% regression threshold still need [dedicated-host measurements](../ebpf-benchmarks.md).
