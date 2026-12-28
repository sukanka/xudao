use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use xudao_common::subscription::ProviderDownload;
use xudao_config::{
    Config, DIRECT, MAX_PROVIDER_BYTES, MIN_PROVIDER_REFRESH_INTERVAL_SECS, ProviderCacheStatus,
    ProviderConfigSource, ProviderFileIdentity, ProviderRefreshError, ProviderSource,
    ProxyProviderKind, download_direct_provider_response, routed_provider_request,
};

use crate::Engine;
use crate::engine::{EngineState, RunningGeneration};

const MAX_FILE_PROVIDER_WATCHES: usize = 512;
const MAX_FILE_CHECKS_PER_TICK: usize = 64;
const REQUEST_CAPACITY: usize = 32;
const INITIAL_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_INITIAL_RETRY_DELAY: Duration = Duration::from_secs(30);

type Result<T> = std::result::Result<T, ProviderRefreshError>;

pub(crate) fn retired() -> ProviderRefreshError {
    ProviderRefreshError::new(
        "provider-refresh-retired",
        "provider generation was retired",
    )
}

fn worker_error(_: tokio::task::JoinError) -> ProviderRefreshError {
    ProviderRefreshError::new("provider-refresh-worker", "provider update worker failed")
}

/// Optional notification after a scheduled round commits a change. The running
/// snapshot already includes each accepted update when the callback runs.
#[derive(Clone)]
pub struct ReloadNotifier(Arc<dyn Fn() + Send + Sync>);

impl ReloadNotifier {
    pub fn new(notify: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(notify))
    }

    fn notify(&self) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)())).is_err() {
            tracing::error!("provider change notifier panicked");
        }
    }
}

/// One worker orders downloads as well as commits, so a late response cannot
/// overwrite a newer request. A queued request holds only a name and reply.
#[derive(Clone)]
pub(crate) struct ProviderUpdates(mpsc::Sender<Request>);

struct Request {
    source: ProviderSource,
    name: String,
    initial_retry: bool,
    reply: oneshot::Sender<Result<ProviderCacheStatus>>,
}

impl ProviderUpdates {
    pub(crate) async fn request(
        &self,
        source: ProviderSource,
        name: &str,
    ) -> Result<ProviderCacheStatus> {
        self.enqueue(source, name, false).await
    }

    async fn enqueue(
        &self,
        source: ProviderSource,
        name: &str,
        initial_retry: bool,
    ) -> Result<ProviderCacheStatus> {
        let (reply, result) = oneshot::channel();
        let request = Request {
            source,
            name: name.to_owned(),
            initial_retry,
            reply,
        };
        if initial_retry {
            // Queue pressure must not consume a provider's one startup attempt.
            self.0.send(request).await.map_err(|_| retired())?;
        } else {
            self.0.try_send(request).map_err(|error| match error {
                mpsc::error::TrySendError::Closed(_) => retired(),
                mpsc::error::TrySendError::Full(_) => ProviderRefreshError::new(
                    "provider-refresh-busy",
                    "provider update queue is full",
                ),
            })?;
        }
        result.await.map_err(|_| retired())?
    }
}

struct Spec<'a> {
    source: ProviderSource,
    name: &'a str,
    kind: ProxyProviderKind,
    url: Option<&'a str>,
    headers: &'a BTreeMap<String, Vec<String>>,
    selector: Option<&'a str>,
    path: &'a Path,
    interval: Option<u64>,
}

fn specs(config: &Config) -> impl Iterator<Item = Spec<'_>> {
    // Inline payloads have no origin, cache path or refresh schedule.
    let proxies = config
        .proxy_providers
        .iter()
        .filter(|(_, p)| p.kind != ProxyProviderKind::Inline)
        .map(|(name, p)| Spec {
            source: ProviderSource::Proxy,
            name,
            kind: p.kind,
            url: p.url.as_deref(),
            headers: &p.headers,
            selector: p.proxy.as_deref(),
            path: &p.path,
            interval: p.interval_secs,
        });
    let rules = config
        .rule_provider_caches
        .iter()
        .filter(|(_, p)| p.kind != ProxyProviderKind::Inline)
        .map(|(name, p)| Spec {
            source: ProviderSource::Rule,
            name,
            kind: p.kind,
            url: p.url.as_deref(),
            headers: &p.headers,
            selector: p.proxy.as_deref(),
            path: &p.path,
            interval: p.interval_secs,
        });
    proxies.chain(rules)
}

impl Spec<'_> {
    async fn download(&self, state: &EngineState) -> Result<Option<ProviderDownload>> {
        if self.kind == ProxyProviderKind::File {
            return Ok(None);
        }
        let kind = self.source.label();
        let url = self
            .url
            .ok_or_else(|| ProviderRefreshError::new("invalid-url", "HTTP provider has no URL"))?;
        // Strict untagged downloads stay direct, but must not use the system HTTP resolver.
        if let Some(selector) = self.selector.or(state.config.dns.strict.then_some(DIRECT)) {
            #[cfg(target_os = "linux")]
            let (outbound, dialer) = state.live_provider_route(selector)?;
            #[cfg(not(target_os = "linux"))]
            let (outbound, dialer) = state.provider_route(selector)?;
            let (url, headers) = routed_provider_request(kind, self.name, url, self.headers)?;
            return xudao_proxy::http_download::get_provider(
                outbound,
                dialer,
                url,
                &headers,
                MAX_PROVIDER_BYTES,
            )
            .await
            .map(Some)
            .map_err(download_error);
        }
        let name = self.name.to_owned();
        let url = url.to_owned();
        let headers = self.headers.clone();
        tokio::task::spawn_blocking(move || {
            download_direct_provider_response(kind, &name, &url, &headers)
        })
        .await
        .map_err(worker_error)?
        .map(Some)
    }
}

pub(crate) fn download_error(
    error: xudao_proxy::http_download::DownloadError,
) -> ProviderRefreshError {
    match error {
        xudao_proxy::http_download::DownloadError::Status(status) => {
            ProviderRefreshError::http_status(status.as_u16())
        }
        error => ProviderRefreshError::new(error.code(), error.to_string()),
    }
}

pub(crate) struct ProviderRefreshTask {
    updates: ProviderUpdates,
    shutdown: watch::Sender<bool>,
    schedule: JoinHandle<()>,
}

impl ProviderRefreshTask {
    pub(crate) fn spawn(
        config: &Config,
        engine: &Arc<Engine>,
        generation: Weak<Mutex<RunningGeneration>>,
        observer: Option<ReloadNotifier>,
    ) -> Self {
        let (sender, requests) = mpsc::channel(REQUEST_CAPACITY);
        let updates = ProviderUpdates(sender);
        let (shutdown, stop) = watch::channel(false);
        tokio::spawn(run(requests, stop, Arc::downgrade(engine), generation));
        let schedule = tokio::spawn(schedule(
            scheduled_providers(config),
            config.provider_source.clone(),
            updates.clone(),
            observer,
        ));
        Self {
            updates,
            shutdown,
            schedule,
        }
    }

    pub(crate) fn updates(&self) -> ProviderUpdates {
        self.updates.clone()
    }
}

impl Drop for ProviderRefreshTask {
    fn drop(&mut self) {
        // Cancel downloads, but let a commit that already finished deliver its receipt.
        self.shutdown.send_replace(true);
        self.schedule.abort();
    }
}

async fn run(
    mut requests: mpsc::Receiver<Request>,
    mut stop: watch::Receiver<bool>,
    engine: Weak<Engine>,
    generation: Weak<Mutex<RunningGeneration>>,
) {
    loop {
        let request = tokio::select! {
            biased;
            _ = stop.changed() => break,
            request = requests.recv() => match request { Some(request) => request, None => break },
        };
        let result = match engine.upgrade() {
            Some(engine) => {
                let state = engine.current();
                if request.initial_retry
                    && !is_deferred(&state.config, request.source, &request.name)
                {
                    // A manual update may have recovered this provider ahead of this request.
                    Ok(ProviderCacheStatus::Unchanged)
                } else {
                    update(
                        state,
                        request.source,
                        &request.name,
                        &mut stop,
                        generation.clone(),
                    )
                    .await
                }
            }
            None => Err(retired()),
        };
        let _ = request.reply.send(result);
        if *stop.borrow() {
            break;
        }
    }
}

async fn update(
    state: Arc<EngineState>,
    source: ProviderSource,
    name: &str,
    stop: &mut watch::Receiver<bool>,
    generation: Weak<Mutex<RunningGeneration>>,
) -> Result<ProviderCacheStatus> {
    let spec = specs(&state.config)
        .find(|spec| spec.source == source && spec.name == name)
        .or_else(|| {
            specs(&state.config)
                .find(|spec| spec.source == source && spec.name.eq_ignore_ascii_case(name))
        })
        .ok_or_else(|| ProviderRefreshError::new("provider-not-found", "unknown provider"))?;
    let download = tokio::select! {
        biased;
        _ = stop.changed() => return Err(retired()),
        download = spec.download(&state) => download?,
    };
    let name = spec.name.to_owned();
    drop(state);
    let stop = stop.clone();
    tokio::task::spawn_blocking(move || {
        let generation = generation.upgrade().ok_or_else(retired)?;
        let lock_live = || {
            let live = generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *stop.borrow() {
                return Err(retired());
            }
            Ok(live)
        };
        // Providers are serialized and reload stops this worker under the lock.
        // Only geo can replace the snapshot during a live download or validation.
        let state = lock_live()?.current();
        let (mut prepared, mut candidate) = state.stage_provider(source, &name, download)?;
        let mut live = lock_live()?;
        let current = live.current();
        if !Arc::ptr_eq(&state, &current) {
            // Rebuild once under the lock, retaining the original cache observation.
            let download = prepared
                .downloaded_provider()
                .cloned()
                .ok_or_else(retired)?;
            drop(candidate);
            let (latest, rebuilt) = current.stage_provider(source, &name, Some(download))?;
            prepared.warnings = latest.warnings;
            candidate = rebuilt;
        }
        #[cfg(target_os = "linux")]
        let installed = candidate.clone();
        let status = live.install_provider(&current, prepared, candidate)?;
        #[cfg(target_os = "linux")]
        if let Some(installed) = installed {
            installed.restore_recovered_saved_selections();
        }
        Ok(status)
    })
    .await
    .map_err(worker_error)?
}

struct ScheduledProvider {
    source: ProviderSource,
    name: String,
    interval: Option<Duration>,
    initial_retry: Option<Duration>,
    next_due: Option<Instant>,
    file: Option<PathBuf>,
    fingerprint: Option<ProviderFileIdentity>,
}

fn is_deferred(config: &Config, source: ProviderSource, name: &str) -> bool {
    config
        .provider_source
        .as_ref()
        .is_some_and(|loaded| loaded.is_provider_deferred(source, name))
}

fn provider_initialization_pending(config: &Config, source: ProviderSource, name: &str) -> bool {
    config
        .provider_source
        .as_ref()
        .is_some_and(|loaded| loaded.provider_initialization_pending(source, name))
}

fn scheduled_providers(config: &Config) -> Vec<ScheduledProvider> {
    let now = Instant::now();
    let mut files = 0;
    let scheduled = specs(config)
        .filter_map(|spec| {
            let pending = provider_initialization_pending(config, spec.source, spec.name);
            let interval = spec
                .interval
                .filter(|value| *value > 0)
                .map(|secs| Duration::from_secs(secs.max(MIN_PROVIDER_REFRESH_INTERVAL_SECS)));
            if interval.is_none() && !pending {
                return None;
            }
            let file = (spec.kind == ProxyProviderKind::File).then(|| spec.path.to_owned());
            if file.is_some() {
                files += 1;
                if files > MAX_FILE_PROVIDER_WATCHES {
                    return None;
                }
            }
            let deferred = is_deferred(config, spec.source, spec.name);
            let initial_retry = deferred.then_some(if pending {
                INITIAL_RETRY_DELAY
            } else {
                INITIAL_RETRY_DELAY * 2
            });
            let next_due = if pending {
                Some(now)
            } else {
                let delay = if deferred {
                    Some(INITIAL_RETRY_DELAY)
                } else {
                    interval
                };
                delay.and_then(|delay| now.checked_add(delay))
            };
            if interval.is_some_and(|interval| now.checked_add(interval).is_none()) {
                tracing::warn!(
                    provider = spec.name,
                    "provider interval exceeds the scheduler clock range"
                );
            }
            Some(ScheduledProvider {
                source: spec.source,
                name: spec.name.to_owned(),
                interval,
                initial_retry,
                next_due,
                file,
                fingerprint: None,
            })
        })
        .collect();
    if files > MAX_FILE_PROVIDER_WATCHES {
        tracing::warn!(
            skipped = files - MAX_FILE_PROVIDER_WATCHES,
            "file provider watch limit reached"
        );
    }
    scheduled
}

impl ScheduledProvider {
    async fn check(
        &mut self,
        updates: &ProviderUpdates,
        source: Option<&Arc<ProviderConfigSource>>,
    ) -> Result<ProviderCacheStatus> {
        if let Some(path) = self.file.clone() {
            let source = source.cloned();
            let fingerprint = tokio::task::spawn_blocking(move || {
                ProviderFileIdentity::read(&path, source.as_deref())
            })
            .await
            .map_err(worker_error)?
            .map_err(|_| {
                ProviderRefreshError::new("file-metadata", "could not read provider file metadata")
            })?;
            if self.fingerprint.as_ref() == Some(&fingerprint) {
                return Ok(ProviderCacheStatus::Unchanged);
            }
            // Record the successful application below. A transient failure can
            // be retried even if a writer preserves the file metadata.
            let status = updates.request(self.source, &self.name).await?;
            self.fingerprint = Some(fingerprint);
            return Ok(status);
        }
        updates
            .enqueue(self.source, &self.name, self.initial_retry.is_some())
            .await
    }
}

async fn schedule(
    mut providers: Vec<ScheduledProvider>,
    source: Option<Arc<ProviderConfigSource>>,
    updates: ProviderUpdates,
    observer: Option<ReloadNotifier>,
) {
    while let Some(next) = providers.iter().filter_map(|p| p.next_due).min() {
        sleep_until(next).await;
        let now = Instant::now();
        let mut changed = false;
        let mut file_budget = MAX_FILE_CHECKS_PER_TICK;
        for provider in &mut providers {
            if !provider.next_due.is_some_and(|due| due <= now) {
                continue;
            }
            if provider.file.is_some() {
                if file_budget == 0 {
                    continue;
                }
                file_budget -= 1;
            }
            provider.next_due = provider
                .interval
                .and_then(|interval| now.checked_add(interval));
            let result = provider.check(&updates, source.as_ref()).await;
            if let Some(delay) = provider.initial_retry {
                let retry = provider.interval.is_some() && result.is_err();
                let next_delay = if retry {
                    Some(delay)
                } else {
                    provider.interval
                };
                provider.initial_retry = retry.then_some((delay * 2).min(MAX_INITIAL_RETRY_DELAY));
                provider.next_due = next_delay.and_then(|delay| Instant::now().checked_add(delay));
            }
            match result {
                Ok(ProviderCacheStatus::Changed) => {
                    changed = true;
                    tracing::info!(source = provider.source.label(), provider = %provider.name, "provider update committed");
                }
                Ok(ProviderCacheStatus::Unchanged) => {}
                Err(error) => {
                    tracing::warn!(source = provider.source.label(), provider = %provider.name, code = error.code(), "scheduled provider update failed")
                }
            }
        }
        if changed && let Some(observer) = &observer {
            observer.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xudao_config::RuleProviderCache;

    #[test]
    fn scheduling_bounds_files_and_short_intervals_and_keeps_http_providers() {
        let mut config = Config::default();
        let file = RuleProviderCache {
            kind: ProxyProviderKind::File,
            url: None,
            path: "local".into(),
            interval_secs: Some(1),
            headers: BTreeMap::new(),
            proxy: None,
        };
        for i in 0..MAX_FILE_PROVIDER_WATCHES + 2 {
            config
                .rule_provider_caches
                .insert(format!("file-{i}"), file.clone());
        }
        config.rule_provider_caches.insert(
            "manual".into(),
            RuleProviderCache {
                interval_secs: Some(0),
                ..file.clone()
            },
        );
        config.rule_provider_caches.insert(
            "http".into(),
            RuleProviderCache {
                kind: ProxyProviderKind::Http,
                interval_secs: Some(u64::MAX),
                ..file
            },
        );
        let schedule = scheduled_providers(&config);
        assert_eq!(schedule.len(), MAX_FILE_PROVIDER_WATCHES + 1);
        assert!(
            schedule
                .iter()
                .filter(|item| item.file.is_some())
                .all(|item| item.interval == Some(Duration::from_secs(60)))
        );
        assert!(
            schedule
                .iter()
                .any(|item| item.name == "http" && item.next_due.is_none())
        );
    }
}
