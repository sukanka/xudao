# xudao project handoff

## Current checkpoint · Linux routing and provider recovery · 2026-12-31 (UTC+8)

At 02:12, local `master` was `fe72f930f1e783b86db7c566eee9e9709a5b4898`
(tree `5a2b2bd80f7496eb449918ffcb906e3295578b54`). XUD-987 fast-forwarded
the verified VLESS, destination DNS, dashboard and load-balancing changes.
The public release and installed service were unchanged. Keep team history
private. IDs through XUD-1009 are reserved.

The user selected **GPT-6.3 Astra for every role** and at most **three active
subagents** for this work. This overrides the roster defaults. Keep Android
and performance measurements out of scope. Only the integrator accepts and
merges changes or retires verified worktrees.

After the model provider interrupted XUD-924, XUD-990 found two failures
on `c9ff511`. Commit `7a1f6ed` retained application affinity on TCP port 53.
Commit `fe72f93` serialized sticky selection through publication and released
the locks before observers ran. XUD-999 verified both fixes, including reload
and nested groups. The tested workspace daemon had SHA-256
`589065e37b0ef125ef6c62589e2cc24cc1409729f01cc09d2a4ace717b588b14`.
The [board](board.toml) records the checks and commit chain.

**Next integration.** XUD-1002 independently verified the candidate from
`xud-1000` in a separate worktree at
`d8180668bf35adc3722b177571a70649b5a7a17f`
(tree `5c0770200ccb946accf4fe6afc64340bcc6c4ea9`). XUD-1003 still awaited
integration. This adds only the DIRECT compiler changes to the first wave.
The 17 Linux namespace cases used the pinned daemon or the in-process
lifecycle runner. The daemon SHA-256 was
`4e6431b648a4ba2604a68693437307ae017e81049b2753210804e82f69f90554`.
It contained the exact generic Linux object
`c31d1a7331be4d157e8ee549be7ef116c1e60ce3084d40152352934c6e62265d`.
Cargo also linked a separate workspace executable with the same object.

**Open work.** Review `xud-1004` at `b6a0d66` for XUD-946 after XUD-1005
verified rejection of unsupported TLS and REALITY settings. Review DoH3
egress refusal on `xud-1007` at `4b3a6ad` and fallback filtering on `xud-989`
at `45f79f3` before staging eligible changes on `xud-1008`. XUD-1009 covers
the resulting combination. Continue TCP over TUN on `xud-966-recovery`
at `ed0580f` over the strict-routing correction `1656043`. Gateway object
work on `xud-927` at `51cc886` still needs independent kernel verification.

Preserve original worktrees `xud-905`, `xud-909`, `xud-910`, `xud-911`,
`xud-914`, `xud-917`, `xud-935`, `xud-936`, `xud-949` and `xud-966`. All ten
had local edits. Compare tracked and untracked files before resuming from
recovery branches. Snell, Naive and VLESS packetaddr had seven, two and one
untracked files respectively. Retain the author's reproducer on `xud-998`.

## v0.2.21 publication · 2026-12-30 (UTC+8)

GitHub published [v0.2.21](https://github.com/sukanka/xudao/releases/tag/v0.2.21)
as Latest at 10:04:45. The tag and public `master` point to
`1684eef485441d8d6e26402c2473335c0d9f05ae`. XUD-889 advanced `master` at
09:57:59 by 52 commits from `v0.2.20` (`a1d95c5`). The published history
excludes the first candidate and private team records.

The first CI run on `c73bd70` failed when the Linux process observer test
tried to rebind a UDP socket (errno 98). A rerun limited to failed jobs passed.
Local reproduction showed a concurrent child could retain the socket until
`exec`. Commit `b7d89fc` isolated the test. See the [board](board.toml) for
the independent stress tests on the replacement candidate.

All six workflows on `1684eef` passed on the first attempt. The candidate
ran CI and `master` ran Release. Both ran Linux cross-builds and Android
checks, including APK builds and emulator tests. XUD-890 verified all nine
downloads. XUD-891 independently confirmed these SHA-256 digests.

- `SHA256SUMS` — `4d8ce881bb350891a454ef5a9b7eca230da95d6054052036f1b309fe004f352a`
- Arch x86_64 package — `ec9d91d65544934181b5508eb14047aecf4c039aa1e44c861f2596daa2f7a918`

XUD-891 removed both temporary remote branches and merged the release into
local `master` at `a7cdf6c`. Keep the private history and team records local.
IDs through XUD-899 are reserved. XUD-892 covers final review and cleanup of
this release's temporary work.

Publication left the installed service unchanged. The previous checkpoint's
installation checks apply to the private Arch `0.2.20-3` build from `e7fd963`.

## Hysteria2 and architecture review · 2026-12-30 (UTC+8)

XUD-868 accepted the combined product on local `master` at `514d44d` and the
private Arch package `0.2.20-3` built from `e7fd963`. Its successor `1e6e5ad`
changed only a test. The public release remains `v0.2.20` (`a1d95c5`). Keep
these records private. IDs through XUD-879 are reserved. XUD-873 covers final
review of the private records and cleanup of this round's temporary resources.
That work was in progress at handoff.

XUD-814 upgraded `0.2.19-1` to `0.2.20-3` at 04:02:35 with one controlled
restart and no rollback. XUD-870 saw zero automatic restarts over five minutes.
At 04:10:15 the integrator confirmed unchanged LAN settings, local listener
ownership, gateway, selections, pins, the UDP/443 block and dual-stack capture.
No external LAN client was tested. XUD-879 received HTTP/2 200 on the normal
TCP route once before and once after the upgrade. The active proxy was unknown.

XUD-853/856 combined the architecture corrections and guides at `e7fd963`
(tree `78e8bf1`). XUD-869 passed seven checks in total across Rust 1.88
(lean), 1.89 (SSH), 1.98 (default) and the pinned nightly (formatting and
Clippy). XUD-863 passed all 19 Linux namespace fixtures. XUD-878 passed three
tests covering recovery under a file descriptor limit, TUIC against mihomo
1.19.34 and one DoH query. XUD-862 checked three Android ABIs and passed 47
JVM tests. Device execution remains unverified.

XUD-867 completed 1,800 isolated reload cycles on `0.2.20-3` without unexpected
results. Open descriptors started at 12, peaked at 14 and returned to 12.
See the [board](board.toml) for recovery checks and the test-only correction.

XUD-872 found that the existing UDP/443 block applied before route selection.
With the block removed only in memory, cold automatic selection chose a
different protocol. This offline control cannot establish live routing.

After routing, an eligible Fake-IP application session can use one numeric
target for Hysteria2 UDP/443. Rules and client reply identity stay unchanged.
Strict DNS fails closed within 10 seconds. The optional lookup requires an
explicitly proxied primary set and keeps the domain on failure or after 1.5
seconds. Socket protection and marking errors abort either path. Flows already
resolved for IP-ASN rules keep the domain without a second lookup.

XUD-761/778/782 isolated a transport difference on `v0.2.19`. Both literal
families worked on the affected route. A single matched diagnostic pair kept
Fake-IP admission and succeeded only with proxied resolution. Fragmentation
also changed. XUD-770 observed only one reply on the failing path. XUD-774
tested upstream Hysteria2 #1728 offline. The remote implementation and cause
remain unknown. XUD-798 later saw HTTP/3 succeed in all seven candidate
attempts, though the baseline also recovered intermittently.

Both engines received browser challenges on both routes over TCP in the
initial fresh profiles. XUD-817/829 compared two public endpoints in fresh,
anonymous browser windows on the same route. The first returned HTTP/2 200
in every case. The second returned a 403 challenge even with UDP/443 blocked
and HTTP/2 negotiated. In XUD-865 both builds returned HTTP/3 200 in isolation,
using IPv4 on the candidate and IPv6 on the baseline. An anonymous home
page returned HTTP/2 200. The browser check stopped on an ambiguous secondary
signal before a challenge could be confirmed. Authenticated AJAX behavior
remains unverified.

## v0.2.20 publication · 2026-12-29 (UTC+8)

GitHub marked `v0.2.20` Latest at 23:54:54. Public `master` and the tag point
to `a1d95c512d39fcc61909e635e5ecb575d186a18f`, seven commits after `405f429`.
The local product merge is `1df2c83`. **Preserve the user's existing LAN access
without imposing new security settings.** This release made no host, service,
bind, authentication, CORS or profile changes. The last verified installation
remains `0.2.19-1`. Scheduled geo refreshes stay direct unless explicitly opted
in with `geo-update-follow-mode` on a supporting version.

XUD-718 found three provisional wildcard regressions. XUD-728 (`96477b6`)
restored valid app and Tauri origins and literal lowercase `Origin: null`
when explicitly allowed by a matching entry or `"*"`. A restricted list
still rejects unlisted origins. XUD-729 (`f22d117`) updated both languages.
The published release also includes the isolated UDP launch checks and
scheduled geo routing from the previous checkpoint.

XUD-722/725 verified all six candidate and master workflows on the first
attempt, all eight package checksums and all nine download digests. XUD-726
tested the official Arch x86_64 package in isolation. The package SHA-256 was
`554537b0df066438a3659feeb86940ad2c92658343898de888e6223da46f3d75` and the
extracted executable's SHA-256 began `5f8f4533`. See the [board](board.toml)
for the candidate and package checks. XUD-727 covers local review and cleanup
of this release's temporary work only. Keep team records private.

## Maintenance checkpoint · 2026-12-29 evening (UTC+8)

Public `master`, the `v0.2.19` tag and the installed `0.2.19-1` package remain
at `405f429`. XUD-712 merged local product tip
`724fa27fb086c1cdc1b9a4a4b24a172c299a1752` into local `master` at `0efdb92`.
The four follow-up commits remain unpublished and uninstalled. No user
settings changed.

### Live findings and cache recovery

XUD-687/688 found a wildcard controller bind, no controller secret and
wildcard CORS. Review the bind, a strong secret and trusted origins together
before changing access. Of the Hysteria2 nodes reviewed, 29 unpinned nodes
skip verification. Another 13 retain certificate pins. A valid saved choice
masks an invalid default. Confirm the intended default before editing it.

XUD-695 confirmed that both configured geo sources worked through ordinary
routing while scheduled direct downloads repeatedly failed, as observed on
the prior release. The bundle was about 61 hours old against a 24-hour interval.
Separately, XUD-697 found that an unchanged rule-provider response can leave
the cache timestamp unchanged. File age alone cannot diagnose a failed fetch.

XUD-699/701/703/706/713/714 validated both sources, the released writer and
its locked dependencies, then rehearsed offline as the service account.
XUD-710 recorded 171 direct refresh failures since the upgrade, the last at
21:10:33. The paired GeoIP and GeoSite update reached disk at 21:11:10. The
original process adopted it at 21:15:33 without a restart. The old bundle has
a protected backup. Both profiles passed offline before and after publication
with 73 rules, 152 outbounds and four warnings each. The service and supplied
profiles had 42 and 35 groups respectively. An earlier subscription rotation
accounts for the change from 161 outbounds at release.

XUD-711 independently confirmed adoption. No new scheduled geo failures
appeared in about 11.5 minutes. All 21 controller and process checks over
300.6 seconds succeeded (0.8–8.4 ms). The same process ran `0.2.19` with zero
automatic restarts. TCP and UDP TCX, IPv4 and IPv6 table 2023 routes and all
five saved choices remained intact.

### Local code and next decisions

- `9078b29` checks browser origins before all four WebSocket feeds and active
  operations on a controller without a secret. Explicit wildcard CORS still
  permits arbitrary web origins. Authentication remains necessary.
- `44c6130` refuses a UDP-disabled group reached by isolated selection or
  policy expansion. Disabled groups on unselected branches remain irrelevant.
- `9d015f3` adds `geo-update-follow-mode`, off by default. After a separate
  release and installation, decide whether to enable it for scheduled Linux
  refreshes. Redirects keep the chosen outbound. Proxy failures never trigger
  a direct fallback. The installed version still downloads directly. The next
  scheduled download may encounter the same transport failure.

XUD-700/705/712 verified the combined changes and XUD-702 guides. Keep all
team records local. IDs through XUD-715 are reserved. XUD-715 covers only
this round's temporary checkouts, refs and verified scratch data. Preserve
the eight pre-existing worktrees and protected backups.

## Release checkpoint · 2026-12-29 morning (UTC+8)

[v0.2.19](https://github.com/sukanka/xudao/releases/tag/v0.2.19) is Latest.
Public `master` and the tag point to `405f429368724ee5008bb3c4bd6f981fb2daf01e`.
The local `master` product merge before this checkpoint is `d03400b`.
Keep the [board](board.toml), this handoff and the [Chinese audit](../i18n/zh-CN/team/mihomo-compat-v0.2.19.md)
local. The audit includes the official sources, checksums and comparison tables.
All times below are UTC+8.

### Deployment and recovery

XUD-503/504 verified the published Arch x86_64 package and its extracted
executable. Both profiles passed offline and all 25 XUDP controls passed after
retrying a local port collision. XUD-505 upgraded only xudao from `0.2.18-1`
to `0.2.19-1` at 06:31:35–36 and restarted it once at 06:32:02. All 25 files
verified. The live and installed executables matched the published binary.
The two configuration inputs and separate YAML stayed unchanged. The state
file was reserialized with the same five key/value pairs. All 26 selector
choices and one fixed preference survived. Adaptive QUIC remains disabled.
The protected pre-upgrade backup and prior package remain available for
rollback. Neither was needed.

XUD-512 observed 21 successful controller version and process checks over
300.5 seconds (0.6–8.3 ms). The process stayed on `0.2.19` with no new errors
or automatic restarts. All five saved selections resolve and match the running
choices. TCP and UDP TCX ingress on loopback and IPv4/IPv6 table 2023 routes
were active in socket mode without a TUN. One `[geo-download:fetch-transport]`
warning repeated an earlier managed geo download problem. Local data passed
offline checks.

### Product behavior and audit limits

- XUD-498 counts explicit VLESS XUDP peer errors for automatic application
  UDP/443 health before or after a reply. For opt-in QUIC fallback, a peer
  error counts only after a successful Initial send and before any reply.
  Unanswered retries and post-reply stalls remain separate reasons. XUD-511
  confirmed one client-driven TCP GET during cooldown. The old build also
  completed the GET. There is no measured speedup.
- XUD-527 integrated provider, access, DNS, sniffer and routing changes through
  `86eac8f`. A bare name in a domain set now matches exactly. An explicit UDP
  restriction can send traffic to a later rule. Check the final route on migration.
  Global mode rejects an explicitly disabled selection even when mihomo
  1.19.36 would forward it. XUD-677 saw no inconsistent UDP capability in
  12,400 API reads during 4,362 selection writes on equivalent product code.
- XUD-530/647 distinguished the supplied YAML (35 groups, 17 hidden) from the
  active TOML and included YAML (42 configured groups). All 43 live groups
  including the generated selector reported `hidden: false`. Both profiles
  compiled 73 rules and 161 outbounds. Warnings fell from 23 and 6 respectively
  to 4 each. Review controller exposure without a secret, disabled certificate
  checks on 38 nodes, an unavailable default selection and ignored `tun.stack`.
  The separate YAML also reported a stale saved choice at engine startup.
- XUD-546/661 found that both engines reject the raw upstream template.
  Providing only the two missing subscription URLs per supplemental example
  and seeding local caches allowed both examples to load. The separate
  198-line control required three added inline DNS rule providers. The checks
  do not establish compatibility with every upstream transport or live node.

### Release evidence and restoration

XUD-496/680 verified the initial `755c1949` candidate. XUD-499 recorded 2,065
workspace passes, zero failures and 45 ignored. XUD-500/501 passed 28 HTTP/3,
34 VLESS and 25 XUDP checks locally. XUD-682 reproduced the Android host JNI
counter race 23 times in 400 parallel runs. XUD-683 (`04f01e7`) kept the exact
one-packet assertion and checked it after joining the writer. XUD-684/685
reapplied the same metadata, repeated the gates and saw zero failures in 400
parallel and 2,000 independent repetitions. Only the test changed. The two
local CLI builds and eBPF objects were byte-identical.

XUD-502 verified six successful workflows across the corrected candidate and
public `master`. The release workflow completed at 06:20:50 and master Android
at 06:27:45. Eight package digests and the checksum list matched GitHub metadata.
The temporary remote candidate branch was removed. On restoration, preserve
private history and rollback media. XUD-681 covers independent local review
and cleanup, including XUD-686 staged comparison fixtures. IDs through XUD-686
are reserved. Check the current Git and team inventory before assigning new IDs.

## Previous checkpoint · 2026-12-28

GitHub marked `v0.2.18` as Latest at 06:22:53 (UTC+8). Public `master` and
the tag point to `260ecffc02172eee9607d7d71bca9025ff15552b` (XUD-464).
The private merge is `c57a526`. Keep the [board](board.toml) and handoff local.

XUD-479 upgraded Arch `0.2.17-1` to `0.2.18-1` and restarted the service once
at 06:35:54 (UTC+8). TOML, included YAML and manual selections were unchanged.
All 67 controller samples over 33 minutes succeeded, with no errors or automatic
restarts (XUD-480). Separately, warnings appeared at 07:13:04 and 07:18:14
during automatic downloads of managed geo data. The profile still loaded
successfully offline.

The anonymous category API GET still returned HTTP/2 403 with
`cf-mitigated: challenge` (XUD-481). Signed-in category switching remains
unverified.

### v0.2.18 controlled comparisons

Under probe slot contention (XUD-462), the median upper bound on the time to
publish a completed probe fell from 2,006.1 ms to 1.3 ms. New connection
failures fell from 121/426 to 4/426. After one eligible two-provider update,
time to the first HTTP response byte after sending the GET over the established
CONNECT tunnel fell from 5.154 s to 0.152 s with one delivery. Both comparisons
use `v0.2.17` as the baseline.

The separate proxy server cache keeps validated positive answers for their
TTL, capped at 60 s. Concurrent lookups may share the first nameserver set's
initial A query for up to 250 ms. XUD-467 counted successful connections
under matching loopback DNS faults.

| Proxy DNS condition | v0.2.17 | v0.2.18 | mihomo 1.19.36 |
| --- | ---: | ---: | ---: |
| Only the first query answered at 150 ms | 3/24 | 24/24 | 24/24 |
| Brief outage after a successful warm-up | 0/15 | 15/15 | 15/15 |
| Only the first query answered at 150 ms, TTL zero | 3/24 | 3/24 | 24/24 |

`v0.2.18` excludes zero-TTL answers from sharing. Losing the first reply
cost the other seven callers about 250 ms in the burst test (XUD-437).
With a cold cache and a silent first resolver, p95 completion time was about
5 s for both xudao versions with sequential fallback and 5 ms for mihomo
with parallel queries.

In XUD-468 the old endpoint stopped two seconds into a 15 s TTL.
Without a backup, `v0.2.18` failed new connections for about 13 s while
`v0.2.17` resolved the new address immediately. With a healthy automatic
backup, each of the three builds completed 72/72 connections.

### Verification and limits

XUD-435 (`f368f8b`) fixed a port collision in the DoQ test helper. XUD-465
passed 65 wire interoperability cases and skipped HTTP/2 PUT because the
reference lacked a compatible peer. XUD-451 passed 11 DNS redirect cases in
a private network namespace. The full privileged suite did not run. An early
unpublished cache test could have sent synthetic names to an implicit public
resolver. Actual transmission is unknown. The revised tests used explicit
local resolvers in a network namespace without external access.

The Linux reload tests passed 1,200 cycles in 5 h on `v0.2.17` (XUD-403) and
840 in 3.5 h on `v0.2.18` (XUD-453). Across 99 address changes in 2.5 h,
all 1,089 new connections during DNS faults succeeded (XUD-452). A test relay
timeout invalidated the persistent stream samples from that run. A separate
corrected run passed 103/103 stream checks. One 65-minute comparison found
`Pss_Anon` about 3.6 MiB higher on `v0.2.18` (XUD-472). Shorter runs at a
different reload interval did not reproduce the gap (XUD-478). Neither test
showed sustained memory or descriptor growth after warm-up.

### v0.2.17 category challenge and Linux UDP/443 policy

XUD-385 published `v0.2.17` at `0430d02d2d935de302a1e2c3c8a5969442e0a1f5`.
The private merge was `45c9bf5`. A fresh anonymous Chrome visit stopped at
an HTTP/2 403 challenge on the home page before any category click (XUD-388).

One anonymous category API GET returned HTTP/2 403, `text/html` and
`cf-mitigated: challenge` (XUD-374). For one client, the site and verification
resources used fake-IP and the same VLESS leaf over TCP and UDP (XUD-377).
There was no evidence of a public IP change. With two simulated DNS views,
VLESS loopback checks showed that remote TCP and local XUDP resolution can
diverge (XUD-379, 20/20). The cause of the challenge remains unknown.

XUD-378 added `block_udp_443_domains` under `[routing]` in native TOML. It
defaults to empty. In Rule mode the ordinary Linux daemon rejects all new
application UDP/443 flows whose explicit domain or fake-IP name matches an
entry exactly. A TCP retry depends on the client and cannot guarantee access.
Loopback controls passed on the candidate (XUD-383, 44/44) and installed
binary (XUD-396, 48/48).

XUD-394 validated the original and updated profiles offline. Only the local
TOML changed to enable the option for one domain. The included YAML stayed
intact. The profile loaded with 73 rules, 42 groups and six existing warnings.
XUD-386 replaced Arch `0.2.15-1`, which had a locally substituted `0.2.16`
binary, and restarted the service once at 23:58:52 local time on 2026-12-27.
Rolling back that upgrade required the original TOML and a compatible
`0.2.16` package.

### v0.2.16 offline profile compatibility

XUD-369 published `v0.2.16` at `ab781365297d8c1faa67409e67a4759a2a0afbfd`.
Release run `52061272520` and Linux cross-builds passed. The downloaded
`SHA256SUMS` and all eight entries matched their GitHub digests.

`v0.2.15` (`3175b2f`) rejected `DOMAIN-REGEX` inside an `AND` for TCP port 443.
XUD-363 added bounded hostname matching for standalone and logical rules in
mihomo and native TOML. XUD-370 compiles guarded YAML `SUB-RULE` entries in
order and reports them as `And`. `MATCH` applies only within its guard. A miss
continues with the next top-level rule. Blocks cannot nest or refer to rule
providers.

After XUD-366 updated version metadata, XUD-367 independently reviewed the
three product commits. XUD-368 checked the exact revision offline with the
unchanged profile and existing caches. The binary compiled 69 source rules into
72 rules with six existing warnings. All six focused matching checks passed.
The team skipped live checks, privileged tests and the broader suite. It left
the configuration and service unchanged, with no deployment or restart.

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

The `v0.2.8` column comes from XUD-061. The `v0.2.9` windows are recorded
separately below. Cold start, network variation and different stopping points
limit comparison, and a preview change cannot establish a public IP change.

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

### Passive selection observation (v0.2.8)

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

## Proxy refusal observations

XUD-066 read the released selection path, and XUD-067 and XUD-068 measured
refusal handling offline on `v0.2.8`. With three SOCKS5 members whose probes
were healthy, stopping the first two synthetic listeners made two new
connections repeat A then B, while the healthy third stayed unselected.
Repeated refusals took 3 to 5 ms. A second fixture with two VMess to VLESS
endpoints repeated the pair, and a syscall trace showed
`SO_ERROR=ECONNREFUSED`. With live endpoints, target refusal and bad
authentication both appeared as an early EOF, so production attribution
remains unproven.

XUD-069 repeated the check on real loopback VMess, SOCKS5 and VLESS members.
Two flows one second apart again tried A then B with refusals in 3.8 and 5.9 ms
and did not dial the healthy C, while a control connection succeeded through it.

XUD-079 then counted eligible endpoints in the installed browsing group from
local non-secret metadata only. All 13 VMess and VLESS members used hostnames
and the other 23 used Hysteria2, so the literal-IP refusal condition had no
coverage there. XUD-078 closed that unshipped draft without a rollout or
release. It was never merged and is unrelated to the shipped Hysteria2
recovery, which does not use the literal-IP path.

## Hysteria2 session recovery

XUD-081 paused a disposable local Hysteria2 primary on `v0.2.8`. The next new
flow stayed on the cached session, saw no retry and no response bytes, and
failed after about 26.73 s, with delayed delivery possible. XUD-085 started two
flows six seconds apart before the cached QUIC client closed. Both waited, and
each marked request reached the local target once after resumption, the second
after 15.386674 s. A flow that may already have sent application data is never
replayed.

XUD-091 accepted `2a798c2` after architecture review and independent
acceptance. The recovery is limited to an ordinary Linux daemon, an unpinned
URLTest group that lists proxies directly, one cached authenticated Hysteria2
session showing framed activity without receive progress, and an eligible
measured alternative. It protects later TCP flows before any application
payload reaches the primary. Existing flows, manual preferences and UDP stay
unchanged, the existing 5- and 30-second budgets and the single retry still
apply, and no flow is replayed.

XUD-088 confirmed the change in an optimized build. While the warmed primary
stayed paused, the second new flow retried once after 5 s and received HTTP 200
with 403 bytes through the measured backup in 5.008797 s. The next flow used
the backup directly. The first flow remained on the primary and completed after
resumption in 29.941753 s, and each marker appeared once. XUD-092 checked two
negative controls. A slow local destination and a mid-window primary recovery
both kept traffic on the primary, the two windows were 10.162416 s apart without
overlap, and the health control ran after the second flow's full five-second
interval. No guard-specific evidence proved direct engagement, and the
experiment cannot be extrapolated to real sites.

The first stalled request may still wait, intervals without further transmit
evidence can be missed, and recovery detection can lag about one second.

## v0.2.9 release and upgrade

XUD-094 prepared `e89eb9c` as a version-only change over `2a798c2`. It updates
four metadata files, all 13 workspace versions, Arch `0.2.9-1` and Android
`0.2.9` with version code 8, with no dependency change. XUD-095 accepted and
published it. The candidate CI, Android and Linux cross-build workflows and the
master Release, Android and Linux cross-build workflows passed, and all nine
assets matched their official digests. Local master integrated the product at
`40c6b8a`.

XUD-090 and XUD-101 passed formatting, all-targets Clippy with warnings denied,
1,775 distinct Rust passes with 45 ignored and 39 Python tests, plus 19 netns
manifest checks that were listed, not run privileged. The local Arch 1.103
nightly was used, not the CI-pinned toolchain. Physical Android and privileged
network-namespace checks remain outside these gates.

XUD-096 upgraded only the local Arch package from `0.2.8-1` to `0.2.9-1` with
one restart, after root-only backups and a verified rollback path. All 25
package files matched, the controller reported 0.2.9, and the configuration,
manual and fixed choices, TCP and UDP capture and dual-stack routes were
preserved. No rollback was needed.

## Observations after v0.2.9

### Browser visits

XUD-105 used one fresh temporary profile and one normal navigation per site
after the upgrade, with no retry or interaction. One site redirected once and
ended at an HTTP 403 challenge, so no route evidence was captured. The other
returned HTTP 200 with TTFB 926 ms and first contentful paint 2,992 ms, but its
DOM matched a verification gate and only the TCP path was observed. Neither
site displayed ordinary content. The visits cannot establish the same exit
leaf, a public IP change, a browsing improvement or any causal link to the
release, and site names and paths are not recorded.

### Early passive window

XUD-099 sampled the installed controller passively from about 1 minute 47
seconds after the restart while a browsing retest ran, so the window was early
and busy. It collected 31 rounds at 20-second intervals over 600.01 s with 0
fetch errors and version 0.2.9 throughout. The unpinned browsing group was
identified by its shape rather than an old index. It changed twice, and all
URLTest groups changed 10 times, against 0 and 1 in the earlier warm `v0.2.8`
window. `firstReplies` rose by 28. `quicStalls`, `relayFailures` and
`setupFailures` stayed at zero and `unansweredInitials` stayed at its existing
1. Fixed preferences and membership did not change and no restart occurred.
The catalog moved from 163 to 161 leaves, so old indices do not identify
members. Flips shorter than the sampling interval stay invisible, and the
window gives no evidence that the protection engaged or that the public IP
changed.

### Warm passive window

XUD-106 sampled a warmed window beginning 13 minutes 45 seconds after the
restart. It collected 31 rounds at 20-second intervals over 600.01 s. The
unpinned 36-member browsing candidate was sampled throughout and did not
change. All 11 URLTest groups changed once in total, and no A then B then A
return was observed. `firstReplies` rose by 23. The four anomaly classes had no
delta, `unansweredInitials` stayed at its existing 1, and membership and fixed
choices did not change.

The early window showed 2 and 10 changes, and this warm window shows 0 and 1
like the warm `v0.2.8` window. A 20-second cadence can miss short round trips,
so the data cannot prove that the protection engaged, that the release caused
a selection difference, or that the public IP or browsing experience improved.

## Startup model and provisional ranking

XUD-113 reconciled the installed early observations with the selection model.
Each of the 159 histories matched a unique provider sequence, and the
corrected replay showed four provider sources refreshing in batches that
trigger two legitimate health promotions. The early model counts 11 VMess,
1 VLESS and 19 Hysteria2, and both segment timings remain compatible. The model
cannot prove the trigger moment, historical exit identity or site benefit, and
the startup policy is unchanged.

XUD-114 reproduced a short-lived switch on `v0.2.9` in a controlled local
group. A saved member reached its two-failure threshold, and while the fourth
probe was pending a new flow and the preview chose the faster latest member.
Both chose the better median member when the round completed about 4.6 s later,
with one delivery each and no retry. XUD-120 then aligned the provisional
ranking with the completed-probe short median for eligible ordinary Linux
URLTest application TCP, preview and the corresponding UDP/443 HTTP reference,
and XUD-130 keeps the winner borrowed and copies its name once. Raw history,
UDP-specific ordering, manual choices, confirmed backups, ordinary promotions
and startup policy are unchanged.

In XUD-126 on `v0.2.9`, the application UDP/443 path chose C while a probe was
pending and B after the round finished. The original per-probe delays were only
partially retained. XUD-131 repeated the check independently on `cf628b4` with
three new associations and saw A to B to B. The first health failure kept A,
the second reached the threshold while the pending member was still waiting and
selected B directly, and B remained after the round completed, with C's latest
raw 3 ms still visible. Local rejection of every datagram proves routing only.
XUD-131 used the same optimized program as XUD-132, though the two experiments
are not a same-input replay.

XUD-132 replayed the TCP side on the final artifact. After one failure, only
the group preview was checked and showed A, and no application TCP flow was
sent at that point. After the second failure, the preview and two new TCP flows
chose B, one before the slow probe finished and one after, and both returned
HTTP 200 in 5.1 and 4.0 ms with one delivery each and no retry. XUD-133 passed
the exact-tree gates and XUD-125 accepted `cf628b4` and approved version
preparation only. The author's temporary
experiments and debug printing were reverted before the checks and commit,
nothing remains, and they are not acceptance evidence.

## v0.2.10 release and upgrade

XUD-127 prepared `470642b` as a version-only change over `cf628b4`. Four
metadata files move to 0.2.10, Arch `0.2.10-1` and Android 0.2.10 with version
code 9, with no dependency change. XUD-128 passed formatting, Clippy and locked
tests with 1,775 distinct Rust passes, zero failures, 45 ignored, 39 Python
checks and the existing packaging and eBPF shell checks. After the candidate
CI, Linux and Android checks passed, the integrator published v0.2.10 at
`470642b`. All three master workflows ultimately succeeded, all nine assets were
verified and local master incorporated the product at `4886485`.

XUD-134 upgraded only the local Arch package from `0.2.9-1` to `0.2.10-1` with
one transaction and one requested restart after digest and rollback
verification. Configuration, manual and fixed selections, both capture paths
and dual-stack routes were preserved, and no rollback was needed.

## Observations after v0.2.10

### Selection windows

XUD-137 collected one early and one steady passive window on `v0.2.10`. Each
used 31 rounds at 20-second intervals over about 600 s. The early window began
141 seconds after restart. Its shape-matched unpinned 36-member browsing
candidate changed once, and there were 6 changes in total across the 11 URLTest
groups, against 2 and 10 in the earlier `v0.2.9` early window. An analysis index
error left its UDP deltas and dwell segments unknown, and they are not recorded
as zero.

The steady window began 13 minutes 40 seconds after restart. The browsing
candidate stayed on the same Hysteria2 member, with no A then B then A in the
global sampling, and its group changed 0 times while there were 3 changes in
total across the 11 groups, against 0 and 1 in the warm `v0.2.9` window. Pin and
membership did not change. Two changes coincided with the original member
failing twice and one with a faster candidate appearing, and the cause cannot be
proven. `firstReplies` rose by 35, `quicStalls` and `setupFailures` each rose by
3, and `relayFailures` and `unansweredInitials` showed no delta. A setup failure
precedes session establishment. A QUIC stall follows a first reply, which may
predate the window. These are distinct events, but multiple attempts or sessions
may belong to one user activity. The two increases cannot be added to count
failed requests or pages, or attributed to a site or release.
A 20-second cadence has blind spots, and one window cannot prove long-term
behavior or the actual public IP.

### Browser retest

XUD-138 ran one standard headless retest visit per site with a fresh temporary
profile. Both stopped at verification gates with no ordinary content, and each
window observed only one protocol path. The retest cannot establish node
identity, cross-protocol consistency or a browsing benefit.

## QUIC stall observer

XUD-146 took one follow-up snapshot of the installed `v0.2.10` controller and
compared aggregate counters with the previous warm window only under the
same-process assumption. `firstReplies` rose by 116 while the stall, setup,
unanswered and relay counters did not change. It is one snapshot, not a
ten-minute window, and these are events rather than request or page outcomes.

XUD-150 ran a loopback test on `v0.2.10`. A cold application UDP setup timed out
after about ten seconds without forwarding the first datagram. Only a later
independent new flow chose the backup, which rejected the target locally, so
target receipt, same-flow success and a five-second cutoff are not established.
`v0.2.11` leaves cold setup unchanged. XUD-153 and XUD-154 considered a
narrowly scoped alternative after a confirmed setup timeout. No five-second
cutoff or initial retry shipped.

Earlier confirmation came from one controlled loopback run, and the existing
public error does not carry the connect-stage provenance the design would
require.

XUD-158 through XUD-166 covered the post-reply stall correction. The accepted
`82e34da` changes only the shared QUIC post-first-reply observer. It keeps one
latest qualifying successor only while the initial span is under 1 s, requires
send spacing of at least 200 ms and a three-send span of at least 1 s but under
4 s, keeps already armed deadlines, reports at most once per session and adds no
initial handshake retry, migration or replay. XUD-161 and XUD-164 supplied the
timestamped traces and optimized replays, XUD-162 the two-expiry and short-span
controls, and XUD-163 and XUD-165 the gates and semantics.

XUD-166 approved `82e34da` for version preparation. In the loopback controls,
H1 reported one stall on both builds and H4 reported none. With an extra earlier
send (H2), `v0.2.10` missed the stall and its next flow kept the primary. The fix
reported one stall and the next independent flow used the backup. When the first
two samples expired together and the third remained fresh (H3), the result also
changed from zero to one. In H2 and H3, the fixed build reported about 4.40 s
and 4.80 s after each case's extra post-reply starting sample, respectively.
Both deadlines fell four seconds after the first retained send. These are
single-run estimates from local peer system calls. Denser schedules can still
be missed. Existing automatic health and optional adaptive fallback policies
may receive additional events.

## v0.2.11 release and upgrade

XUD-167 prepared `aa0b2c4` as a version-only change over `82e34da`. Four
metadata files move to 0.2.11, all 13 internal packages, Arch `0.2.11-1` and
Android version code 10, with no dependency change and no nested routing
change. XUD-168 passed formatting, Clippy and locked tests with 1,775 distinct
Rust passes, zero failures, 45 ignored, 39 Python checks and 19 manifest
fixtures, with no privileged run. XUD-169 published it after the candidate
checks passed, with all six candidate and master workflows succeeding on the
first attempt and all nine assets matching, and integrated the product into
local master at `2acecb32`. XUD-186 used a temporary fixed-target transport that
was removed after use.

XUD-170 verified the installed package, rollback media and protected backups
read-only. XUD-171 upgraded only the local Arch package to `0.2.11-1` with one
transaction and one requested restart, verified all 25 new package files
intact, and kept configuration, manual and fixed selections, both capture paths
and dual-stack routes, with no automatic restart and no rollback.

## Observations after v0.2.11

XUD-172 sampled one early window on `v0.2.11`, starting 1 minute 51 seconds
after restart. It collected 31 rounds at 20-second intervals over 600.01 s. The
shape-matched unpinned browsing candidate changed 4 times and all 11 URLTest
groups changed 9 times in total, against 1 and 6 on `v0.2.10` and 2 and 10 on
`v0.2.9`. The four changes were concentrated within about a minute and involved
five different members, with no two-step return to the same member. One
reported latest delay moved from 302 to 1130 ms, but all 36 members share four
provider sources, so the public history is same-source rather than a
decision-time or ranking value, and no cause is attributed. Membership and
fixed choices did not change.

The same-shape outer Fallback pointed to the first group in all 31 rounds with
a public delay of 0, which is neither 31 independent failures nor evidence of
reaching a threshold. `firstReplies` rose by 43, `quicStalls` and
`unansweredInitials` each rose by 1, `setupFailures` and `relayFailures` had no
delta, and queue drops stayed 0. Those are different events and cannot be added
into request or page failures. The previous early window lacked UDP data, so
availability cannot be compared. One window with a 20-second cadence has blind
spots and cannot show that new logic engaged, or identify a node, public IP or
site experience.

## Historical nested observation (v0.2.10)

XUD-189 recorded an independent local demonstration on `v0.2.10` only. The
outer fallback's private health reached its threshold while it still used the
inner manual selection that failed. That established the gap, and no nested fix
was part of `v0.2.11`. The shipped `v0.2.12` scope is described below.
Unstable candidates are not recorded.

## Nested fallback routing

XUD-194 returned the first candidate for a possible second election and a
full-group lookup. XUD-197 and XUD-198 fixed and rechecked one carried chain,
and XUD-205 moved the identical-definition comparison after the threshold and
borrowed the preview name. XUD-196 approved `89d5831` for version preparation
only.

Only new application TCP flows in the ordinary Linux daemon and their preview
qualify. The first automatic group must be an unpinned Fallback (F) with no
confirmed override. Its first ordinarily viable child must be a proxy-only
Selector (S) immediately followed by a pinned multi-proxy URLTest (U). The
actual proxy chosen by S must reach F's own failure threshold. The distinct
proxy pinned in U needs a successful latest check in both F and U, transport
permission and a current generation and selection revision. The routing walk
uses the verified proxy without a second election. No retry, probe or
preference write was added. UDP, DNS, infrastructure, embedded and isolated
routes are unchanged.

XUD-206 and XUD-207 used the same optimized binary. One failure kept the
original path with no application reply, two failures produced the pinned backup
with HTTP 200 and one marker, and the first recovery returned to the original
path with HTTP 200. A separate direct control used another allowed target. In
the final negative control U retained its pin on B but previewed C. At the TCP
decision B had three failures in U against a threshold of two, while its latest
F check had succeeded. F still used S/A and no traffic reached C. The valid
default, provider-only failure, outer pin and both-source failure controls came
from the predecessor build `4550dfb` and are not final-binary measurements.
Code review confirmed exclusion of equal definitions under distinct names. That
case was not exercised at runtime. Unequal definitions cannot establish
distinct endpoints. XUD-208 passed formatting, Clippy and the existing suites
with 1,775 distinct Rust passes, zero failures, 45 ignored, 39 Python checks and
19 manifest entries, an earlier Android counter failure did not reproduce and
its cause is unknown.

## v0.2.12 release and upgrade

XUD-200 prepared `ab93875` on the accepted candidate. From `v0.2.11` the release
changes one functional file and four metadata files, with all 13 internal
packages at 0.2.12, Arch `0.2.12-1` and Android code 11 at minimum API 34, and
no dependency change. XUD-201 passed the existing locked gates. XUD-210
published it with all six official workflows succeeding on the first attempt
and nine assets verified, and local master integrated the product at
`b1dd719c`. Linux installation was approved while the master Android run was
still going, following a successful candidate Android run.

XUD-202 verified the installed release, unit stability, space and reproducible
rollback media read-only. The pre-upgrade Git read in XUD-222 established TCP but
timed out waiting for the SSH banner after 18.685 s, before authentication. A
separate check confirmed the public base. XUD-226
recreated the temporary fixed-target transport, matched the configured fallback
shape, kept no direct rule and removed it after use with the service unchanged.
XUD-223 upgraded only the local Arch package to `0.2.12-1` with one transaction
and one controlled restart, verified 25 package files intact, and kept
preferences, both capture paths, dual-stack routes and all earlier backups with
zero automatic restarts and no rollback.

## Provider-driven transitions

XUD-204 collected a steady `v0.2.11` window of 31 rounds at 20-second intervals
over 600.01 s. The browsing group changed 0 times and all 11 URLTest groups 4,
against an early `v0.2.11` window of 4 and 9. Transitions clustered in three
batches that also refreshed many public samples. A zero-interrupted history in
another automatic group from that steady window was corrected by XUD-212 to a
3496 ms rank from a single recent success.

XUD-209 established that all 36 members share four provider schedules with no
private probe, so the public snapshot is neither a decision-instant record nor
the saved result. XUD-217 reconstructed the early samples by slice and found the
first two transitions, including the 302 to 1130 ms step, did not fit an
ordinary healthy promotion while the later two were only consistent with it.
XUD-220 showed a hidden saved winner and a temporary alternative route can both
fit only under extra conditions, so no cause is proven and no confirmed
override is identified. XUD-224 planned one local read but executed two after an
aggregation error, found no qualifying rival against the 302 reading, and never
fully checked rivals against the possible hidden incumbent. XUD-221 ran two
equal-period loopback trials on v0.2.11 at 80 ms tolerance, changing only the
first probe delay of an excluded member D. Fresh TCP flows showed A to B to C
in one trial and A to C in the other. Callback times were inferred. This
demonstrates a possible mechanism only. XUD-212
rejected the causal, clock-bound and interval claims. XUD-227 and XUD-228
recommended deferral, since waiting could delay a faster node or miss a finally
better choice, with no delay, lock or additional release and no claim of a
browsing or verification benefit.

## Observations after v0.2.12

XUD-225 collected 31 snapshots at 20-second intervals from 144 to 744 seconds
after restart. The outer Fallback preview showed the first child (Selector) for
12 samples, the second child (pinned URLTest) for 17, then the first child again
for 2. The two changes first appeared at 384 and 724 seconds after startup. Both
child selections, the pin and membership stayed unchanged. The outer delay read
zero throughout. This cannot establish the failure count, recovery cause or path
used by an application.

The browsing group changed 9 times out of 12 changes across all 11 URLTest
groups, versus 4 of 9 in the early v0.2.11 window. Four consecutive three-sample
sequences returned to the same member. Three transitions entered a choice with
a latest public delay of zero and three left one. The initial count of six
entries combined both directions. On the last entry a single zero followed a
positive result, insufficient to establish two consecutive failures.

`firstReplies` rose by 44, `quicStalls` by 1, `setupFailures` by 10 and
`unansweredInitials` by 12. `relayFailures` did not increase. Queue and byte
drops stayed at zero. These events do not count unique failed requests or
identify a cause. One short window can miss changes between samples.

XUD-229 made one ordinary Git read attempt after the upgrade with the same
identity and target as before, without temporary forwarding. TCP connected, but
the SSH banner timed out after 18.322 s, compared with 18.685 s before the
upgrade. Neither attempt reached authentication or returned refs. The official
release was verified separately. The attempts cannot establish the route taken
or any change in browsing experience.

## Nested fallback recovery in v0.2.13

XUD-243 reproduced a failure on `v0.2.12` (`ab93875`). With provider checks
disabled, F and U shared one health record. The independent run enabled file
provider checks and used distinct probe URLs for the provider, F and U. After A
reached F's threshold and B reached both thresholds, F/S/A got no reply. Direct
C reached the same target and U/C reached a separate target. Both returned
HTTP 200.

XUD-244 (`829a7a9`) adds one option for new application TCP flows and their
preview in the ordinary Linux daemon. The first automatic group must be an
unpinned Fallback F with exactly two children, a viable proxy-only Selector S
explicitly set to A and a multi-proxy URLTest U pinned to B. A must reach F's
failure threshold. B must reach each group's threshold in distinct F and U
records. Only U's saved automatic winner C can qualify. Its index and name must
match, and its own distinct F and U records must each show a positive latest
delay and zero consecutive failures. A, B and C must have distinct canonical
names and pairwise unequal definitions.

C needs transport permission and no conflicting confirmed preference or UDP
alignment. The final check covers identity, health, conflicts, generation and
selection revision before using U/C once. These reads are not atomic. The B
path, pins, UDP, retries and probes are unchanged. No new lock or full scan was
added to the healthy path.

In one XUD-245 loopback run, A's failure led to B. When B failed only in U,
F/S/A got no reply. Once B failed in both scopes, F/U/C delivered one HTTP 200
without an observed retry. Recovery restored B, then A. XUD-247 excluded C on
shared records, a default A or a missing F success. With U's threshold at
three, C missed two U checks while U still showed C and retained its pin on B.
F/S/A delivered nothing. Once C recovered, F/U/C succeeded once. Exactly one
miss was checked only in code. F's displayed delay can still be zero. Public
previews cannot establish private failure counts, saved identity or application
egress.

In XUD-246 the Android UDP queue shutdown wait timed out once. Two isolated
runs and a full rerun passed. The cause remains unknown. After XUD-248's static
review, XUD-249 (`f8cceb2`) changed four existing comment lines. XUD-250 rebuilt
the optimized program and matched the XUD-245 and XUD-247 binaries byte for
byte without another replay. XUD-251 approved version preparation only.

## v0.2.13 release and deployment

XUD-252 (`ecfcb36`) changed four version files for 13 internal packages, Arch
`0.2.13-1` and Android code 12. The minimum API stayed at 34 and dependencies
were unchanged. XUD-253 passed on the first run with formatting, Clippy, 1,775
distinct Rust passes, zero failures, 45 ignored, 39 Python checks, four
packaging checks and 13 verifier checks. The network namespace manifest listed
19 cases. Privileged runs were skipped.

XUD-254's ordinary Git read timed out before the SSH banner. XUD-255 verified
rollback media for `v0.2.12`. A Hysteria2 path in the same group also timed out
before the banner. XUD-256 provided restricted forwarding over an existing
encrypted TCP path in that group. XUD-257 published the release with strict SSH
host and TLS checks, waited for public API quotas to reset and used the existing
`gh` account. All six candidate and main branch workflows passed on their first
attempt. All nine assets were verified. Temporary forwarding was removed before
installation.

XUD-258 verified the package and configuration offline, made a protected backup
and kept the six previous backups. One package upgrade and one controlled
restart left all 25 package files intact with no automatic restart.
Configuration, 26 selections, both pins, TCP and UDP capture and dual-stack
routes were preserved.

## Observations after v0.2.13

XUD-259 collected all 31 early rounds at 20-second intervals from 119.8 to
719.8 seconds after startup without retries. Final aggregation failed and all
counts were lost. Nothing was rerun, reconstructed or inferred. No early
comparison is available.

XUD-260 made one ordinary Git read with the original identity and strict host
checks, without forwarding or connection reuse. It authenticated and returned
`master` and `v0.2.13` at `ecfcb36` in 8.598 s. Earlier reads on `v0.2.12`
timed out before the SSH banner after 18.317 and 18.322 s. Before and after the
successful read, F showed S and U showed its pin. These previews cannot
establish the route taken or explain the success.

XUD-261 used one isolated Chrome navigation per site. Both stopped at HTTP 403
and only one response had a challenge header. No ordinary content was observed.
There was no retry, verification interaction, identity change or inspection of
personal windows.

Beyond the page-only scope, QA read the version once and took a proxy snapshot,
a pre-navigation connection snapshot and three successful connection samples per
site, with a possible extra read at shutdown. The process received global
connection metadata before filtering by target and time, saved or printed no
unrelated entries and supplied no route evidence.

XUD-265 sampled a separate steady window after the Git check. Each of 31
rounds, 20 seconds apart over 600 seconds, read only the local `/proxies`
endpoint once and retained anonymous counts without retries or connection
reads. The browsing group had no switches or three-sample returns. Across all
11 URLTest groups there were two changes. The comparable `v0.2.12` steady
window had one browsing change, seven total and no short returns. Its absolute
times were unreliable. These windows cannot replace the lost early comparison.

In all 31 snapshots the unpinned F showed U and U's current choice differed
from its stored pin. None showed S, U on its pin or an unknown state. S's
selection and membership and U's pin stayed unchanged. The earlier Git
snapshots showed S. These observations cannot establish application egress, a
persistent identity for C or a cause.

## v0.2.14 corrections and verification

With three independent health sources on `v0.2.13`, XUD-267 saw zero delay and
empty history on F even when B or C delivered. XUD-273, XUD-279 and XUD-285
(`3288e6e`, `84aa0ed`, `b9954e4`) use the public history of B or C only when one
preview resolves that nested secondary. Ordinary and empty-member behavior stays
intact without waking a lazy provider. XUD-288 approved this base. An earlier
UDP UID check in XUD-282 failed once and passed on rerun. Its cause remains
unknown.

In XUD-291 all four endpoints agreed within each stage on the final candidate.
A, B, C, B and A each delivered one HTTP 200 in sequence. After a provider
failure, B showed `[3,4,0]` and F showed `[3,4,0,0]` about six seconds later.
These were separate observations. A manual choice kept its aggregate delay and
empty history.

XUD-272 violated the static-only constraint by leaving one high-port simulator
running with a local rejection rule. There was no evidence of a low-port send
and no packet capture. This run is excluded from delivery evidence. In XUD-281
on `v0.2.13`, A failed setup twice and B stalled after its first reply. C
preceded B at equal delay. About 50 seconds after that reply, TCP chose B, which
deliberately rejected the request. Direct C returned 200. At 64 seconds the
group used C successfully.

XUD-284 and XUD-294 (`91ae8f7`, `de8ff7c`) preserve the signed baseline and let
only its original winner trigger a second pass. The exception requires a first
ordinary Linux application URLTest containing only direct proxy members, no pin
or active confirmation and a saved HTTP-live A cooling in the baseline. B must
be measured, HTTP-live and the only member at its priority with a positive
baseline reply, out of application cooldown but unverified after a later
failure. A permitted, ready, measured C from the same pass can then win on lower
raw delay or earlier order at equal delay. An already authorized reselection
can use this order. No probe, retry or migration was added.

XUD-297 confirmed the second-pass guard. On `de8ff7c`, XUD-292 delivered once
via C, C and A at about 50, 64 and 74 seconds after B's reply. One UDP run
established direction only. Ambiguous associations were dropped in another. In
a separate fully static XUD-303 control, C received one datagram at 50 seconds.
A fresh B reply in another control moved the preview from C to B without TCP
corroboration. XUD-295 approved version preparation only.

## v0.2.14 release and observations

XUD-299 prepared `8a8d09c`. XUD-300 passed the release checks on the first run,
including formatting, Clippy, packaging and the object verifier. The namespace
manifest listed 19 cases. Privileged runs were skipped. An ordinary SSH read
timed out after 28.003 seconds for an unknown reason. XUD-302 published through
restricted transport. All six workflows passed on the first attempt and all
nine downloads were verified. Both temporary links were retired before XUD-304
upgraded one package and restarted once. All 25 files were intact.
Configuration, 26 manual selections, 17 automatic groups, two pins, eight
protected backups and dual-stack TCP and UDP capture were preserved.

XUD-305 and XUD-311 each took 31 local `/proxies` snapshots 20 seconds apart
over 600 seconds without retries or connection reads. Starting about two
minutes after restart, the browsing group changed once with no three-sample
return and the 11 URLTest groups changed six times in total. The `v0.2.13`
early counts were lost. The steady window began about 1,177 seconds after
restart. It and the comparable XUD-265 window both had zero browsing changes
and zero short returns. Total URLTest changes were five versus two on
`v0.2.13`, providing no evidence of fewer switches overall.

In each window F showed S in all 31 snapshots, with empty history and some zero
delays. No secondary history comparison applied. U matched its unchanged pin
in 31 early and 16 steady snapshots. These previews cannot establish actual
egress or causation. Sites were not revisited and no browsing benefit was
established.

## Linux recovery in v0.2.15

XUD-325 keeps one TCP setup retry for an eligible unpinned URLTest without an
active confirmation. If the first measured backup duplicates the failed proxy's
parsed definition, a differently configured measured runner-up can take its
place. Sharing an address alone is insufficient. There is no third search,
extra attempt or replay. XUD-344 left a transient port conflict unexplained.
XUD-353 confirmed deliveries in separate controls but omitted HTTP listener
ownership checks.

XUD-326 checks every eligible unpinned group when a provider update is
published. It clears a replaced automatic winner only with unchanged member
order and health settings, a single eager source, no private checks or
overrides, a failure threshold above one and a retained sibling with positive
delay and rank and zero failures. XUD-346 preserved a case-only rename, then saw
two automatic groups switch after the definition changed. The pinned group
waited for its threshold. The earlier permissive XUD-322 trials were excluded.

XUD-340 can keep a confirmed choice for new application TCP flows and previews
when UDP alignment proposes the same recently failed peer without a verified
reply advantage. The unpinned direct-proxy URLTest needs a positive,
failure-free measurement and a confirmation strictly newer in whole milliseconds
than the latest of two UDP failures. Equal or missing times and later failures
leave alignment unchanged. Actual UDP routing and the original confirmation
lifetime are unchanged.

In the isolated XUD-338 and XUD-343 comparison, the first request still took
about five seconds. The second fell from 5.003486 s to 2.898 ms using the same
native route-to-close timing. In XUD-354 the confirmed choice then went silent
without new UDP evidence. The second request took 5.004100 s including its retry
and the next took 1.719 ms. Each delivered once. These cases establish no
general latency bound. XUD-349 approved `6c630e8` for version preparation only.

## v0.2.15 release and observations

GitHub marked `v0.2.15` as Latest with nine assets at publication.
XUD-350 prepared `3175b2f`. XUD-351 passed formatting, Clippy, four packaging
and 13 verifier checks. The namespace manifest listed 19 cases. Privileged runs
were skipped. The local build lacked the embedded object. The official archives
were checked separately.

XUD-352 made six local preview reads against a plan of three and exposed a
display label internally. A temporary pointer used a fixed path without checking
for a prior file and was removed. The first two restricted transports stalled
before any write. XUD-362 carried the XUD-355 release and was retired before
installation. All six workflows passed on their first attempt. The nine
downloads matched official digests and all eight manifest entries checked out.
No independent package signature was verified.

XUD-356 upgraded one package offline and requested one restart at 11:00:39
local time. All 25 files were intact. Configuration, 26 manual choices, both
pins and dual-stack TCP and UDP capture were preserved. One new backup brought
the total to nine. A later host boot at 11:20:00 and service start at 11:20:07
were separate events. Their cause was not established.

XUD-357 missed the early window. A later attempt around 11:47 stopped after one
sample because aggregation failed. A separate window ran from 11:49:25 to
11:59:25, about 29 minutes into the later service run. It collected 61 local
previews ten seconds apart without retries or connection reads. The browsing
group had no switches or three-sample returns despite 72 changes in same-member
histories across ten rounds. The 11 URLTest groups changed twice in total, with
no three-sample returns or returns within 60 seconds. These previews establish
neither actual egress nor a cause.

## Other roadmap items

Physical arm64 devices and signed APK loading on 16 KB and 4 KB systems still
need separate validation. The [production TCP stack](../adr/0072-android-netstack-qualification.md)
still needs repeatable arm64 benchmarks.

The broader [roadmap](../architecture.md#11-roadmap) prioritizes Linux
per-command isolation over additional eBPF rules. Forwarding CPU cost and the
5% regression threshold still need [dedicated-host measurements](../ebpf-benchmarks.md).
