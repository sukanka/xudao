# 0013: File-provider metadata refresh

- Status: accepted
- Date: 2026-12-09
- Deciders: xudao maintainers
- Related: [0007](0007-zero-downtime-reload.md), [0009](0009-scheduled-rule-provider-refresh.md)

The reload step below is historical. Each changed provider now publishes its
own validated snapshot. [ADR 0025](0025-provider-live-updates.md)

## Context

[0009](0009-scheduled-rule-provider-refresh.md) scheduled HTTP proxy and rule
providers but explicitly excluded file providers: they were re-read only when
the configuration was loaded or reloaded, and their mihomo `interval` field was
warned about and ignored. Operators who generate or rotate local provider files
therefore still need a manual SIGHUP to apply changes.

File providers have no remote source, but their contents can change on disk.
Applying such a change safely needs the same properties as HTTP refresh:
bounded work, coalescing, and a validated in-process reload that keeps the last
good snapshot on failure. Unlike HTTP refresh, the scheduler must never write or
rewrite the provider file.

## Decision

Extend the provider refresher to watch file providers:

- **Scope:** file proxy providers (`proxy_providers`, `type: file`) and file rule
  providers (`rule_provider_caches`, kind `File`) participate when their
  `interval` is positive. HTTP provider behavior is unchanged. Provider
  `proxy` fetch routing and per-provider hot swaps remain out of scope.
  Independent provider health checks have their own schedule. [ADR 0014](0014-proxy-provider-health.md)
- **Intervals:** a missing or zero `interval` disables automatic refresh.
  Positive values below `MIN_PROVIDER_REFRESH_INTERVAL_SECS` (60 seconds) are
  clamped to the minimum, matching HTTP providers. Config parsing still stores
  the configured value and warns about zero and below-minimum intervals; the
  warning that file intervals are ignored is removed.
- **Detection:** each due file provider is compared with its last observed
  metadata: modification time plus file length. Metadata changes trigger a
  reload request; matching metadata is quiet. A metadata read failure leaves the
  previous fingerprint in place and does not request a reload, so the last good
  snapshot stays live and the next round retries. The scheduler only calls
  `metadata`; it never opens, rewrites, or replaces the provider file.
- **Bounds:** one refresh task watches at most `MAX_FILE_PROVIDER_WATCHES`
  (512) file providers and performs at most `MAX_FILE_CHECKS_PER_TICK` (64)
  metadata checks per scheduler iteration. Excess file providers are skipped
  with a warning; remaining due providers are processed in later iterations.
  All metadata work runs on Tokio's blocking pool, not on a packet path.
- **Coalescing:** due file and HTTP providers are checked in the same round.
  Any mix of changes from one round produces at most one `ReloadNotifier`
  invocation. Fingerprints are updated after the round whether or not the daemon
  accepts the reload, so a malformed file does not cause reload churn.
- **Applying changes:** the existing daemon callback loads and validates the
  configuration and calls `RunningServer::reload`. A changed file that fails to
  parse or validate rejects that reload; the running snapshot and routes stay
  live. When the file changes again, the next round requests another reload.
- **Lifecycle:** like HTTP refresh, the task is rebuilt from the new
  configuration after a successful reload with the same `ReloadNotifier`, and it
  is cancelled on shutdown.

## Consequences

- Locally generated provider files become active without a manual SIGHUP or
  process restart, and existing TCP connections and UDP flows keep their
  snapshot.
- Modification-time plus length detection is cheap and bounded, but it can miss
  a rewrite that preserves both values. Filesystems with coarse timestamps are
  still covered when the length changes. Content hashing was rejected because it
  would read every watched file on every interval.
- Metadata polls do not prove that a changed file is valid. Validation stays in
  the configuration reload path, so an invalid change costs one rejected reload
  and keeps the previous snapshot.
- The watch and per-iteration caps bound scheduler work; deployments with more
  than 512 file providers must rely on reloads or raise the limit deliberately
  in a future change.
- A reload triggered by one provider still reloads the whole configuration;
  there is no per-provider swap.

## Alternatives

- **Read and hash file content each interval:** rejected. It would read up to
  8 MiB per provider per interval, increasing I/O and violating the bounded
  polling goal; metadata is sufficient for the expected rotate-in-place and
  atomic-replace workflows.
- **Validate file content inside the refresher:** rejected. Parsing requires
  behavior and format metadata that the scheduler intentionally does not retain,
  and configuration reload already performs full parse, expansion, and target
  validation.
- **Treat metadata read failures as changes:** rejected. It would request
  reloads for missing or temporarily unreadable files, and the reload would fail
  repeatedly.
- **Unbounded file watching:** rejected. Provider counts are configuration
  controlled, so the scheduler needs explicit limits.
- **Send a signal or re-exec on change:** rejected. The existing in-process
  reload callback provides the validated snapshot swap, and `xudao-core` does
  not own process signals.
