use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use xudao_config::{
    Config, MAX_PROVIDER_BYTES, MIN_PROVIDER_REFRESH_INTERVAL_SECS, ProviderCacheStatus,
    ProviderRefreshError, ProviderSource, ProxyProviderKind, download_direct_provider,
    routed_provider_request,
};

use crate::Engine;
use crate::engine::{EngineState, RunningGeneration};

const MAX_FILE_PROVIDER_WATCHES: usize = 512;
const MAX_FILE_CHECKS_PER_TICK: usize = 64;
const REQUEST_CAPACITY: usize = 32;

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
    reply: oneshot::Sender<Result<ProviderCacheStatus>>,
}

impl ProviderUpdates {
    pub(crate) async fn request(
        &self,
        source: ProviderSource,
        name: &str,
    ) -> Result<ProviderCacheStatus> {
        let (reply, result) = oneshot::channel();
        self.0
            .try_send(Request {
                source,
                name: name.to_owned(),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Closed(_) => retired(),
                mpsc::error::TrySendError::Full(_) => ProviderRefreshError::new(
                    "provider-refresh-busy",
                    "provider update queue is full",
                ),
            })?;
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
    let proxies = config.proxy_providers.iter().map(|(name, p)| Spec {
        source: ProviderSource::Proxy,
        name,
        kind: p.kind,
        url: p.url.as_deref(),
        headers: &p.headers,
        selector: p.proxy.as_deref(),
        path: &p.path,
        interval: p.interval_secs,
    });
    let rules = config.rule_provider_caches.iter().map(|(name, p)| Spec {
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
    async fn download(&self, state: &EngineState) -> Result<Option<Vec<u8>>> {
        if self.kind == ProxyProviderKind::File {
            return Ok(None);
        }
        let kind = self.source.label();
        let url = self
            .url
            .ok_or_else(|| ProviderRefreshError::new("invalid-url", "HTTP provider has no URL"))?;
        if let Some(selector) = self.selector {
            let (outbound, dialer) = state.provider_route(selector).ok_or_else(|| {
                ProviderRefreshError::new(
                    "provider-route-unavailable",
                    "download selector has no available outbound",
                )
            })?;
            let (url, headers) = routed_provider_request(kind, self.name, url, self.headers)?;
            return xudao_proxy::http_download::get(
                outbound,
                dialer,
                url,
                &headers,
                MAX_PROVIDER_BYTES,
            )
            .await
            .map(Some)
            .map_err(|error| ProviderRefreshError::new(error.code(), error.to_string()));
        }
        let name = self.name.to_owned();
        let url = url.to_owned();
        let headers = self.headers.clone();
        tokio::task::spawn_blocking(move || download_direct_provider(kind, &name, &url, &headers))
            .await
            .map_err(worker_error)?
            .map(Some)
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
                update(
                    engine.current(),
                    request.source,
                    &request.name,
                    &mut stop,
                    generation.clone(),
                )
                .await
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
    let bytes = tokio::select! {
        biased;
        _ = stop.changed() => return Err(retired()),
        bytes = spec.download(&state) => bytes?,
    };
    let name = spec.name.to_owned();
    let stop = stop.clone();
    tokio::task::spawn_blocking(move || {
        let (prepared, candidate) = state.stage_provider(source, &name, bytes)?;
        let generation = generation.upgrade().ok_or_else(retired)?;
        let mut live = generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *stop.borrow() {
            return Err(retired());
        }
        live.install_provider(&state, prepared, candidate)
    })
    .await
    .map_err(worker_error)?
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    modified: Option<SystemTime>,
    len: u64,
}

struct ScheduledProvider {
    source: ProviderSource,
    name: String,
    interval: Duration,
    next_due: Option<Instant>,
    file: Option<PathBuf>,
    fingerprint: Option<Fingerprint>,
}

fn scheduled_providers(config: &Config) -> Vec<ScheduledProvider> {
    let now = Instant::now();
    let mut files = 0;
    let scheduled = specs(config)
        .filter_map(|spec| {
            let secs = spec.interval.filter(|value| *value > 0)?;
            let interval = Duration::from_secs(secs.max(MIN_PROVIDER_REFRESH_INTERVAL_SECS));
            let file = (spec.kind == ProxyProviderKind::File).then(|| spec.path.to_owned());
            if file.is_some() {
                files += 1;
                if files > MAX_FILE_PROVIDER_WATCHES {
                    return None;
                }
            }
            let next_due = now.checked_add(interval);
            if next_due.is_none() {
                tracing::warn!(
                    provider = spec.name,
                    "provider interval exceeds the scheduler clock range"
                );
            }
            Some(ScheduledProvider {
                source: spec.source,
                name: spec.name.to_owned(),
                interval,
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
    async fn check(&mut self, updates: &ProviderUpdates) -> Result<ProviderCacheStatus> {
        if let Some(path) = self.file.clone() {
            let metadata = tokio::task::spawn_blocking(move || std::fs::metadata(path))
                .await
                .map_err(worker_error)?
                .map_err(|_| {
                    ProviderRefreshError::new(
                        "file-metadata",
                        "could not read provider file metadata",
                    )
                })?;
            let fingerprint = Fingerprint {
                modified: metadata.modified().ok(),
                len: metadata.len(),
            };
            if self.fingerprint == Some(fingerprint) {
                return Ok(ProviderCacheStatus::Unchanged);
            }
            // Record the successful application below. A transient failure can
            // be retried even if a writer preserves the file metadata.
            let status = updates.request(self.source, &self.name).await?;
            self.fingerprint = Some(fingerprint);
            return Ok(status);
        }
        updates.request(self.source, &self.name).await
    }
}

async fn schedule(
    mut providers: Vec<ScheduledProvider>,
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
            provider.next_due = now.checked_add(provider.interval);
            match provider.check(&updates).await {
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
                .all(|item| item.interval == Duration::from_secs(60))
        );
        assert!(
            schedule
                .iter()
                .any(|item| item.name == "http" && item.next_due.is_none())
        );
    }
}
