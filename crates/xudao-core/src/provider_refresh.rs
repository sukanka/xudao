use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use xudao_config::{
    Config, MAX_PROVIDER_BYTES, MIN_PROVIDER_REFRESH_INTERVAL_SECS, ProviderCacheStatus,
    ProviderRefreshError, ProxyProviderKind, download_direct_provider, routed_provider_request,
};

use xudao_proxy::http_download::{self, DownloadError};

use crate::engine::EngineState;

const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(MIN_PROVIDER_REFRESH_INTERVAL_SECS);

/// Upper bound on file providers watched by one refresh task.
const MAX_FILE_PROVIDER_WATCHES: usize = 512;

/// Upper bound on file metadata checks in one scheduler iteration.
const MAX_FILE_CHECKS_PER_TICK: usize = 64;

/// Callback used by the daemon to request a validated configuration reload.
///
/// The provider refresher never re-execs on its own. Tests can inject a plain
/// counter while the CLI maps this to the same reload path used for SIGHUP.
#[derive(Clone)]
pub struct ReloadNotifier {
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
}

impl ReloadNotifier {
    pub fn new<F>(notify: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        Self {
            notify: Arc::new(notify),
        }
    }

    fn request(&self) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.notify)()));
        if result.is_err() {
            tracing::error!("provider reload notifier panicked");
        }
    }
}

/// Where a scheduled provider comes from.
///
/// Proxy and rule providers are separate configuration namespaces, so the same
/// provider name may exist in both. Structured logs and tests therefore report
/// the source alongside the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderSource {
    Proxy,
    Rule,
}

impl ProviderSource {
    fn label(self) -> &'static str {
        match self {
            Self::Proxy => "proxy provider",
            Self::Rule => "rule provider",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Rule => "rule",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderKind {
    Http,
    File,
}

#[derive(Clone)]
pub(crate) struct ProviderSpec {
    source: ProviderSource,
    kind: ProviderKind,
    name: String,
    url: Option<String>,
    path: PathBuf,
    headers: BTreeMap<String, Vec<String>>,
    proxy: Option<String>,
    interval: Duration,
}

impl ProviderSpec {
    pub(crate) fn from_config(config: &Config) -> Vec<Self> {
        let proxy = config
            .proxy_providers
            .iter()
            .filter_map(|(name, provider)| {
                let mut spec = Self::new(
                    ProviderSource::Proxy,
                    name,
                    provider.kind,
                    provider.url.as_deref(),
                    provider.path.clone(),
                    provider.interval_secs,
                    provider.headers.clone(),
                )?;
                spec.proxy.clone_from(&provider.proxy);
                Some(spec)
            });
        let rule = config
            .rule_provider_caches
            .iter()
            .filter_map(|(name, cache)| {
                let mut spec = Self::new(
                    ProviderSource::Rule,
                    name,
                    cache.kind,
                    cache.url.as_deref(),
                    cache.path.clone(),
                    cache.interval_secs,
                    cache.headers.clone(),
                )?;
                spec.proxy.clone_from(&cache.proxy);
                Some(spec)
            });
        proxy.chain(rule).collect()
    }

    fn new(
        source: ProviderSource,
        name: &str,
        kind: ProxyProviderKind,
        url: Option<&str>,
        path: PathBuf,
        interval_secs: Option<u64>,
        headers: BTreeMap<String, Vec<String>>,
    ) -> Option<Self> {
        let interval_secs = interval_secs.filter(|secs| *secs > 0)?;
        let (kind, url) = match kind {
            ProxyProviderKind::Http => {
                let url = url?.trim();
                if url.is_empty() {
                    return None;
                }
                (ProviderKind::Http, Some(url.to_string()))
            }
            ProxyProviderKind::File => (ProviderKind::File, None),
        };
        let headers = if kind == ProviderKind::Http {
            headers
        } else {
            BTreeMap::new()
        };
        Some(Self {
            source,
            kind,
            name: name.to_string(),
            url,
            path,
            headers,
            proxy: None,
            interval: Duration::from_secs(interval_secs).max(MIN_REFRESH_INTERVAL),
        })
    }

    fn is_file(&self) -> bool {
        self.kind == ProviderKind::File
    }

    fn source(&self) -> ProviderSource {
        self.source
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    async fn refresh(
        self,
        previous: Option<FileFingerprint>,
        state: Option<Arc<EngineState>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<ProviderRefreshResult, ProviderRefreshFailure> {
        let routed_bytes = if let Some(selector) = self.proxy.as_deref() {
            let (outbound, dialer) = state
                .as_deref()
                .and_then(|state| state.provider_route(selector))
                .ok_or_else(|| ProviderRefreshFailure::Route(selector.to_owned()))?;
            let (url, headers) = routed_provider_request(
                self.source.label(),
                &self.name,
                self.url.as_deref().unwrap_or_default(),
                &self.headers,
            )?;
            Some(http_download::get(outbound, dialer, url, &headers, MAX_PROVIDER_BYTES).await?)
        } else {
            None
        };

        tokio::task::spawn_blocking(move || {
            if self.is_file() {
                let metadata = std::fs::metadata(&self.path).map_err(|error| {
                    ProviderRefreshFailure::File {
                        path: self.path.clone(),
                        error,
                    }
                })?;
                let fingerprint = FileFingerprint::from_metadata(&metadata);
                return Ok(ProviderRefreshResult::File {
                    changed: previous != Some(fingerprint),
                    fingerprint,
                });
            }
            let bytes = match routed_bytes {
                Some(bytes) => bytes,
                None => download_direct_provider(
                    self.source.label(),
                    &self.name,
                    self.url.as_deref().unwrap_or_default(),
                    &self.headers,
                )?,
            };
            let state = state.ok_or_else(|| {
                ProviderRefreshError::new(
                    "provider-validation-source-required",
                    "HTTP refresh needs a loaded configuration source",
                )
            })?;
            let status = state.publish_provider_candidate(&self.path, bytes, || {
                // The cache lock is already held. Holding the read guard through
                // publication keeps the retired schedule out of the next snapshot.
                let stopped = shutdown.borrow();
                if *stopped {
                    return Err(ProviderRefreshError::new(
                        "provider-refresh-retired",
                        "provider refresh schedule was retired",
                    ));
                }
                Ok(stopped)
            })?;
            Ok(ProviderRefreshResult::Cache(status))
        })
        .await
        .map_err(ProviderRefreshFailure::Worker)?
    }
}

/// Last observed metadata for a file provider.
///
/// The modification time and length together catch rewrites and atomic
/// replacements. A read error leaves the previous fingerprint untouched so the
/// next round retries instead of treating the file as changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    modified: Option<SystemTime>,
    len: u64,
}

impl FileFingerprint {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            modified: metadata.modified().ok(),
            len: metadata.len(),
        }
    }
}

fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| FileFingerprint::from_metadata(&metadata))
}

enum ProviderRefreshResult {
    Cache(ProviderCacheStatus),
    File {
        changed: bool,
        fingerprint: FileFingerprint,
    },
}

#[derive(Debug, thiserror::Error)]
enum ProviderRefreshFailure {
    #[error(transparent)]
    Http(#[from] ProviderRefreshError),
    #[error(transparent)]
    Download(#[from] DownloadError),
    #[error("download selector `{0}` did not resolve to an outbound")]
    Route(String),
    #[error("provider refresh worker failed: {0}")]
    Worker(tokio::task::JoinError),
    #[error("failed to read metadata for {}: {error}", path.display())]
    File {
        path: PathBuf,
        error: std::io::Error,
    },
}

impl ProviderRefreshFailure {
    fn code(&self) -> &'static str {
        match self {
            Self::Http(error) => error.code(),
            Self::Download(error) => error.code(),
            Self::Route(_) => "provider-route-unavailable",
            Self::Worker(_) => "refresh-worker",
            Self::File { .. } => "file-metadata",
        }
    }
}

impl fmt::Debug for ProviderSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderSpec")
            .field("source", &self.source)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("path", &self.path)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

struct ScheduledProvider {
    spec: ProviderSpec,
    next_due: Option<Instant>,
    /// Last observed metadata, only for file providers.
    fingerprint: Option<FileFingerprint>,
}

pub(crate) struct ProviderRefreshTask {
    shutdown: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl ProviderRefreshTask {
    #[cfg(test)]
    fn spawn(specs: Vec<ProviderSpec>, reload: ReloadNotifier) -> Self {
        let state = tests::validation_state(&specs);
        Self::spawn_inner(specs, reload, state)
    }

    pub(crate) fn spawn_with_routes(
        specs: Vec<ProviderSpec>,
        reload: ReloadNotifier,
        state: Arc<EngineState>,
    ) -> Self {
        Self::spawn_inner(specs, reload, Some(state))
    }

    fn spawn_inner(
        specs: Vec<ProviderSpec>,
        reload: ReloadNotifier,
        state: Option<Arc<EngineState>>,
    ) -> Self {
        let (bounded, skipped_files) = bound_provider_specs(specs);
        if skipped_files > 0 {
            tracing::warn!(
                watched = MAX_FILE_PROVIDER_WATCHES,
                skipped = skipped_files,
                "file provider watch limit reached; excess providers will not refresh automatically"
            );
        }
        let (shutdown, receiver) = watch::channel(false);
        let handle = tokio::spawn(run(bounded, reload, receiver, state));
        Self { shutdown, handle }
    }
}

/// Cap the number of watched file providers while retaining every HTTP
/// provider; returns the retained specs and the number of skipped files.
fn bound_provider_specs(specs: Vec<ProviderSpec>) -> (Vec<ProviderSpec>, usize) {
    let mut watched_files = 0usize;
    let mut skipped_files = 0usize;
    let mut bounded = Vec::with_capacity(specs.len());
    for spec in specs {
        if spec.is_file() {
            if watched_files >= MAX_FILE_PROVIDER_WATCHES {
                skipped_files += 1;
                continue;
            }
            watched_files += 1;
        }
        bounded.push(spec);
    }
    (bounded, skipped_files)
}

impl Drop for ProviderRefreshTask {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.handle.abort();
    }
}

async fn run(
    specs: Vec<ProviderSpec>,
    reload: ReloadNotifier,
    mut shutdown: watch::Receiver<bool>,
    state: Option<Arc<EngineState>>,
) {
    let now = Instant::now();
    let mut scheduled: Vec<ScheduledProvider> = specs
        .into_iter()
        .map(|spec| {
            let next_due = now.checked_add(spec.interval());
            if next_due.is_none() {
                tracing::warn!(
                    source = spec.source().as_str(),
                    provider = %spec.name(),
                    "provider refresh interval is too large; automatic refresh is disabled"
                );
            }
            let fingerprint = if spec.is_file() {
                file_fingerprint(&spec.path)
            } else {
                None
            };
            ScheduledProvider {
                spec,
                next_due,
                fingerprint,
            }
        })
        .collect();

    while !scheduled.is_empty() && !*shutdown.borrow() {
        let Some(next_due) = scheduled.iter().filter_map(|item| item.next_due).min() else {
            break;
        };
        tokio::select! {
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = sleep_until(next_due) => {}
        }
        if *shutdown.borrow() {
            break;
        }

        let now = Instant::now();
        let mut due = Vec::new();
        let mut file_budget = MAX_FILE_CHECKS_PER_TICK;
        for (index, item) in scheduled.iter_mut().enumerate() {
            let Some(next_due) = item.next_due else {
                continue;
            };
            if next_due > now {
                continue;
            }
            if item.spec.is_file() {
                if file_budget == 0 {
                    // Leave the provider due; the next iteration checks the
                    // remaining files after this bounded batch.
                    continue;
                }
                file_budget -= 1;
            }
            due.push(DueProvider {
                index,
                spec: item.spec.clone(),
                fingerprint: item.fingerprint,
            });
            item.next_due = now.checked_add(item.spec.interval());
            if item.next_due.is_none() {
                tracing::warn!(
                    source = item.spec.source().as_str(),
                    provider = %item.spec.name(),
                    "provider refresh interval is too large; automatic refresh is disabled"
                );
            }
        }
        if due.is_empty() {
            continue;
        }

        let mut outcomes = Vec::with_capacity(due.len());
        for DueProvider {
            index,
            spec,
            fingerprint,
        } in due
        {
            if *shutdown.borrow() {
                break;
            }
            let source = spec.source();
            let name = spec.name().to_string();
            let result = spec
                .refresh(fingerprint, state.clone(), shutdown.clone())
                .await;
            if let Ok(ProviderRefreshResult::File { fingerprint, .. }) = &result {
                scheduled[index].fingerprint = Some(*fingerprint);
            }
            outcomes.push(RefreshOutcome {
                source,
                name,
                result,
            });
        }
        if !*shutdown.borrow() {
            request_reload_if_changed(outcomes, &reload);
        }
    }
    tracing::debug!("provider refresh task stopped");
}

struct DueProvider {
    index: usize,
    spec: ProviderSpec,
    fingerprint: Option<FileFingerprint>,
}

struct RefreshOutcome {
    source: ProviderSource,
    name: String,
    result: Result<ProviderRefreshResult, ProviderRefreshFailure>,
}

fn request_reload_if_changed(outcomes: Vec<RefreshOutcome>, reload: &ReloadNotifier) {
    let mut changed = 0usize;
    for outcome in outcomes {
        let RefreshOutcome {
            source,
            name,
            result,
            ..
        } = outcome;
        let source = source.as_str();
        match result {
            Ok(ProviderRefreshResult::Cache(ProviderCacheStatus::Changed)) => {
                changed += 1;
                tracing::info!(
                    source = %source,
                    provider = %name,
                    changed = true,
                    "provider cache refreshed"
                );
            }
            Ok(ProviderRefreshResult::Cache(ProviderCacheStatus::Unchanged)) => {
                tracing::debug!(
                    source = %source,
                    provider = %name,
                    changed = false,
                    "provider cache unchanged"
                );
            }
            Ok(ProviderRefreshResult::File { changed: true, .. }) => {
                changed += 1;
                tracing::info!(
                    source = %source,
                    provider = %name,
                    changed = true,
                    "provider file changed"
                );
            }
            Ok(ProviderRefreshResult::File { changed: false, .. }) => {
                tracing::debug!(
                    source = %source,
                    provider = %name,
                    changed = false,
                    "provider file unchanged"
                );
            }
            Err(error) => {
                let missing_file = matches!(
                    &error,
                    ProviderRefreshFailure::File { error, .. }
                        if error.kind() == std::io::ErrorKind::NotFound
                );
                if missing_file {
                    tracing::debug!(
                        source = %source,
                        provider = %name,
                        error_code = error.code(),
                        error = %error,
                        "provider file is missing; keeping the last good snapshot"
                    );
                } else {
                    tracing::warn!(
                        source = %source,
                        provider = %name,
                        error_code = error.code(),
                        error = %error,
                        "provider refresh failed; keeping the last good snapshot"
                    );
                }
            }
        }
    }
    if changed > 0 {
        tracing::info!(
            changed = %changed,
            "provider sources changed; requesting configuration reload"
        );
        reload.request();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::{self, JoinHandle};

    use xudao_config::{
        HealthCheckConfig, ProxyProvider, RuleProviderCache, load_from_path_with_base,
    };

    use super::*;

    type MockResponses = Arc<Mutex<VecDeque<(u16, Vec<u8>)>>>;

    struct MockServer {
        address: SocketAddr,
        responses: MockResponses,
        requests: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockServer {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
            listener
                .set_nonblocking(true)
                .expect("nonblocking mock server");
            let address = listener.local_addr().expect("mock server address");
            let responses = Arc::new(Mutex::new(VecDeque::new()));
            let requests = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));

            let thread_responses = Arc::clone(&responses);
            let thread_requests = Arc::clone(&requests);
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            thread_requests.fetch_add(1, Ordering::SeqCst);
                            let mut request = [0u8; 4096];
                            let _ = stream.read(&mut request);
                            let (status, body) = thread_responses
                                .lock()
                                .expect("mock responses")
                                .pop_front()
                                .unwrap_or((500, b"no response".to_vec()));
                            let reason = if status == 200 { "OK" } else { "Error" };
                            let head = format!(
                                "HTTP/1.1 {status} {reason}\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&body);
                            let _ = stream.flush();
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                address,
                responses,
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.address, path)
        }

        fn enqueue(&self, status: u16, body: &str) {
            self.responses
                .lock()
                .expect("mock responses")
                .push_back((status, body.as_bytes().to_vec()));
        }

        fn request_count(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn spec(
        source: ProviderSource,
        name: &str,
        server: &MockServer,
        path: PathBuf,
        interval: Duration,
    ) -> ProviderSpec {
        ProviderSpec {
            source,
            kind: ProviderKind::Http,
            name: name.to_string(),
            url: Some(server.url(&format!("/{name}"))),
            path,
            headers: BTreeMap::new(),
            proxy: None,
            interval,
        }
    }

    pub(super) fn validation_state(specs: &[ProviderSpec]) -> Option<Arc<EngineState>> {
        let http: Vec<_> = specs.iter().filter(|spec| !spec.is_file()).collect();
        if http.is_empty() {
            return None;
        }
        let mut text = String::from("mixed-port: 7890\nrules: ['MATCH,DIRECT']\n");
        let mut missing = Vec::new();
        for (source, section, seed) in [
            (ProviderSource::Proxy, "proxy-providers", "proxies: []\n"),
            (ProviderSource::Rule, "rule-providers", "payload: []\n"),
        ] {
            let mut providers = http.iter().filter(|spec| spec.source == source).peekable();
            if providers.peek().is_none() {
                continue;
            }
            text.push_str(&format!("{section}:\n"));
            for spec in providers {
                if !spec.path.exists() {
                    fs::create_dir_all(spec.path.parent().expect("cache directory"))
                        .expect("create cache directory");
                    fs::write(&spec.path, seed).expect("build validation fixture");
                    missing.push(&spec.path);
                }
                text.push_str(&format!(
                    "  {}:\n    type: http\n    path: {:?}\n    url: {:?}\n",
                    spec.name,
                    spec.path,
                    spec.url.as_deref().expect("url")
                ));
                if source == ProviderSource::Rule {
                    text.push_str("    behavior: domain\n");
                }
            }
        }
        let loaded = xudao_config::parse_mihomo(&text).expect("load validation fixture");
        if http.len() == 1 {
            for path in missing {
                fs::remove_file(path).expect("remove a missing-cache fixture seed");
            }
        }
        Some(
            crate::Engine::new(loaded.config)
                .expect("engine fixture")
                .current(),
        )
    }

    fn file_spec(
        source: ProviderSource,
        name: &str,
        path: PathBuf,
        interval: Duration,
    ) -> ProviderSpec {
        ProviderSpec {
            source,
            kind: ProviderKind::File,
            name: name.to_string(),
            url: None,
            path,
            headers: BTreeMap::new(),
            proxy: None,
            interval,
        }
    }

    fn rule_cache(interval_secs: Option<u64>) -> RuleProviderCache {
        RuleProviderCache {
            kind: ProxyProviderKind::Http,
            url: Some("http://127.0.0.1:9/rules".to_string()),
            path: PathBuf::from("rules.yaml"),
            interval_secs,
            headers: BTreeMap::new(),
            proxy: None,
        }
    }

    fn find_spec<'a>(
        specs: &'a [ProviderSpec],
        source: ProviderSource,
        name: &str,
    ) -> &'a ProviderSpec {
        specs
            .iter()
            .find(|spec| spec.source() == source && spec.name() == name)
            .unwrap_or_else(|| panic!("missing {source:?} provider `{name}`"))
    }

    fn provider(interval_secs: Option<u64>) -> ProxyProvider {
        ProxyProvider {
            kind: ProxyProviderKind::Http,
            url: Some("http://127.0.0.1:9/provider".to_string()),
            path: PathBuf::from("provider.yaml"),
            interval_secs,
            headers: BTreeMap::new(),
            filter: None,
            exclude_filter: None,
            additional_prefix: None,
            health_check: HealthCheckConfig::default(),
            proxy: None,
            nodes: Vec::new(),
        }
    }

    fn free_port() -> u16 {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("probe tcp bind");
        let address = tcp.local_addr().expect("probe address");
        let udp = std::net::UdpSocket::bind(address).expect("probe udp bind");
        drop(udp);
        drop(tcp);
        address.port()
    }

    async fn wait_for(mut condition: impl FnMut() -> bool) {
        for _ in 0..300 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition was not met");
    }

    fn assert_mode_0600(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)
                .expect("cache metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    fn assert_no_temp_files(directory: &Path) {
        let leftovers: Vec<_> = fs::read_dir(directory)
            .expect("cache directory")
            .map(|entry| entry.expect("cache entry").file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn includes_file_providers_and_skips_invalid_intervals() {
        let mut config = Config::default();
        config
            .proxy_providers
            .insert("missing".to_string(), provider(None));
        config
            .proxy_providers
            .insert("zero".to_string(), provider(Some(0)));
        let mut file_provider = provider(Some(300));
        file_provider.kind = ProxyProviderKind::File;
        config
            .proxy_providers
            .insert("file".to_string(), file_provider);
        let mut no_url = provider(Some(300));
        no_url.url = None;
        config.proxy_providers.insert("no-url".to_string(), no_url);
        let mut empty_url = provider(Some(300));
        empty_url.url = Some("  ".to_string());
        config
            .proxy_providers
            .insert("empty-url".to_string(), empty_url);

        config
            .rule_provider_caches
            .insert("rule-missing".to_string(), rule_cache(None));
        config
            .rule_provider_caches
            .insert("rule-zero".to_string(), rule_cache(Some(0)));
        let mut rule_file = rule_cache(Some(300));
        rule_file.kind = ProxyProviderKind::File;
        config
            .rule_provider_caches
            .insert("rule-file".to_string(), rule_file);
        let mut rule_no_url = rule_cache(Some(300));
        rule_no_url.url = None;
        config
            .rule_provider_caches
            .insert("rule-no-url".to_string(), rule_no_url);
        let mut rule_empty_url = rule_cache(Some(300));
        rule_empty_url.url = Some(String::new());
        config
            .rule_provider_caches
            .insert("rule-empty-url".to_string(), rule_empty_url);

        let specs = ProviderSpec::from_config(&config);
        assert_eq!(specs.len(), 2);
        for (source, name) in [
            (ProviderSource::Proxy, "file"),
            (ProviderSource::Rule, "rule-file"),
        ] {
            let spec = find_spec(&specs, source, name);
            assert!(spec.is_file());
            assert_eq!(spec.interval(), Duration::from_secs(300));
        }

        config
            .proxy_providers
            .insert("short".to_string(), provider(Some(5)));
        config
            .rule_provider_caches
            .insert("rule-short".to_string(), rule_cache(Some(5)));
        let specs = ProviderSpec::from_config(&config);
        assert_eq!(specs.len(), 4);
        assert_eq!(
            find_spec(&specs, ProviderSource::Proxy, "short").interval(),
            MIN_REFRESH_INTERVAL
        );
        assert_eq!(
            find_spec(&specs, ProviderSource::Rule, "rule-short").interval(),
            MIN_REFRESH_INTERVAL
        );

        config
            .proxy_providers
            .insert("huge".to_string(), provider(Some(u64::MAX)));
        let specs = ProviderSpec::from_config(&config);
        assert_eq!(specs.len(), 5);
        assert_eq!(
            find_spec(&specs, ProviderSource::Proxy, "huge").interval(),
            Duration::from_secs(u64::MAX)
        );
    }

    #[test]
    fn reports_the_source_for_colliding_proxy_and_rule_names() {
        let mut config = Config::default();
        config
            .proxy_providers
            .insert("shared".to_string(), provider(Some(300)));
        config
            .rule_provider_caches
            .insert("shared".to_string(), rule_cache(Some(120)));

        let specs = ProviderSpec::from_config(&config);
        assert_eq!(specs.len(), 2);
        assert_eq!(
            find_spec(&specs, ProviderSource::Proxy, "shared").interval(),
            Duration::from_secs(300)
        );
        let rule = find_spec(&specs, ProviderSource::Rule, "shared");
        assert_eq!(rule.interval(), Duration::from_secs(120));
        assert!(matches!(rule.source(), ProviderSource::Rule));
    }

    #[test]
    fn file_provider_watch_limit_is_bounded() {
        let mut specs = Vec::new();
        for index in 0..(MAX_FILE_PROVIDER_WATCHES + 3) {
            specs.push(file_spec(
                ProviderSource::Rule,
                &format!("file-{index}"),
                PathBuf::from(format!("file-{index}.yaml")),
                Duration::from_secs(60),
            ));
        }
        specs.push(ProviderSpec {
            source: ProviderSource::Proxy,
            kind: ProviderKind::Http,
            name: "http".to_string(),
            url: Some("http://127.0.0.1:9/provider".to_string()),
            path: PathBuf::from("provider.yaml"),
            headers: BTreeMap::new(),
            proxy: None,
            interval: Duration::from_secs(60),
        });

        let (bounded, skipped) = bound_provider_specs(specs);
        assert_eq!(skipped, 3);
        assert_eq!(
            bounded.iter().filter(|spec| spec.is_file()).count(),
            MAX_FILE_PROVIDER_WATCHES
        );
        assert_eq!(bounded.iter().filter(|spec| !spec.is_file()).count(), 1);
    }

    #[tokio::test]
    async fn unchanged_file_providers_do_not_request_a_reload() {
        let directory = tempfile::tempdir().expect("temp dir");
        let rule_path = directory.path().join("rules.yaml");
        let proxy_path = directory.path().join("provider.yaml");
        fs::write(&rule_path, "payload:\n  - stable.example\n").expect("write rule provider");
        fs::write(
            &proxy_path,
            "proxies:\n  - { name: stable, type: direct }\n",
        )
        .expect("write proxy provider");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![
                file_spec(
                    ProviderSource::Rule,
                    "rules",
                    rule_path,
                    Duration::from_millis(20),
                ),
                file_spec(
                    ProviderSource::Proxy,
                    "provider",
                    proxy_path,
                    Duration::from_millis(20),
                ),
            ],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        drop(task);
    }

    #[tokio::test]
    async fn file_provider_changes_request_one_coalesced_reload_and_leave_files_untouched() {
        let directory = tempfile::tempdir().expect("temp dir");
        let rule_path = directory.path().join("rules.yaml");
        let proxy_path = directory.path().join("provider.yaml");
        fs::write(&rule_path, "payload:\n  - old.example\n").expect("write rule provider");
        fs::write(&proxy_path, "proxies:\n  - { name: old, type: direct }\n")
            .expect("write proxy provider");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![
                file_spec(
                    ProviderSource::Rule,
                    "rules",
                    rule_path.clone(),
                    Duration::from_millis(100),
                ),
                file_spec(
                    ProviderSource::Proxy,
                    "provider",
                    proxy_path.clone(),
                    Duration::from_millis(100),
                ),
            ],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        // Let the task observe the initial metadata before changing anything.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);

        let new_rule = "payload:\n  - new.example\n  - extra.example\n";
        let new_proxy =
            "proxies:\n  - { name: new, type: direct }\n  - { name: extra, type: direct }\n";
        fs::write(&rule_path, new_rule).expect("update rule provider");
        fs::write(&proxy_path, new_proxy).expect("update proxy provider");

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        assert_eq!(
            fs::read_to_string(&rule_path).expect("rule provider"),
            new_rule
        );
        assert_eq!(
            fs::read_to_string(&proxy_path).expect("proxy provider"),
            new_proxy
        );
        drop(task);
    }

    fn rule_set_contains(rules: &[xudao_rules::Rule], address: &str) -> bool {
        let address = address.parse::<std::net::IpAddr>().expect("test address");
        rules.iter().any(|rule| match rule {
            xudao_rules::Rule::RuleSet {
                matcher: xudao_rules::RuleSetMatcher::Ip(matcher),
                ..
            } => matcher.contains(address),
            _ => false,
        })
    }

    #[tokio::test]
    async fn invalid_file_provider_content_keeps_the_old_snapshot() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let directory = tempfile::tempdir().expect("temp dir");
            let rule_path = directory.path().join("rules.txt");
            let proxy_path = directory.path().join("proxies.yaml");
            fs::write(&rule_path, "10.0.0.0/8\n").expect("initial rule provider");
            fs::write(
                &proxy_path,
                "proxies:\n  - { name: old-node, type: direct }\n",
            )
            .expect("initial proxy provider");

            let config_path = directory.path().join("config.yaml");
            let port = free_port();
            fs::write(
                &config_path,
                format!(
                    r#"mixed-port: {port}
rule-providers:
  local:
    type: file
    behavior: ipcidr
    format: text
    path: rules.txt
    interval: 60
proxy-providers:
  local:
    type: file
    path: proxies.yaml
    interval: 60
rules:
  - RULE-SET,local,REJECT
  - MATCH,DIRECT
"#
                ),
            )
            .expect("config file");

            let loaded =
                load_from_path_with_base(&config_path, directory.path()).expect("load config");
            let engine = Arc::new(crate::Engine::new(loaded.config).expect("engine"));
            let mut server = Arc::clone(&engine).start().await.expect("server");
            assert!(rule_set_contains(&engine.rules(), "10.1.2.3"));
            assert_eq!(engine.config().proxy_providers["local"].nodes, ["old-node"]);

            let attempts = Arc::new(AtomicUsize::new(0));
            let applied = Arc::new(AtomicUsize::new(0));
            let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(1);
            let refresh = ProviderRefreshTask::spawn(
                vec![
                    file_spec(
                        ProviderSource::Rule,
                        "local",
                        rule_path.clone(),
                        Duration::from_millis(50),
                    ),
                    file_spec(
                        ProviderSource::Proxy,
                        "local",
                        proxy_path.clone(),
                        Duration::from_millis(50),
                    ),
                ],
                ReloadNotifier::new(move || {
                    let _ = reload_tx.try_send(());
                }),
            );

            let task_attempts = Arc::clone(&attempts);
            let task_applied = Arc::clone(&applied);
            let base = directory.path().to_path_buf();
            let reload_config = config_path.clone();
            let reload_task = tokio::spawn(async move {
                while reload_rx.recv().await.is_some() {
                    task_attempts.fetch_add(1, Ordering::SeqCst);
                    if let Ok(loaded) = load_from_path_with_base(&reload_config, &base)
                        && server.reload(loaded.config).is_ok()
                    {
                        task_applied.fetch_add(1, Ordering::SeqCst);
                    }
                }
                server
            });

            // Let the refresher take its baseline before changing the files.
            tokio::time::sleep(Duration::from_millis(120)).await;
            fs::write(&rule_path, "192.168.0.0/16\n").expect("valid rule change");
            fs::write(
                &proxy_path,
                "proxies:\n  - { name: new-node, type: direct }\n",
            )
            .expect("valid proxy change");
            wait_for(|| applied.load(Ordering::SeqCst) == 1).await;
            assert!(rule_set_contains(&engine.rules(), "192.168.1.1"));
            assert!(!rule_set_contains(&engine.rules(), "10.1.2.3"));
            let current = engine.config();
            assert_eq!(current.proxy_providers["local"].nodes, ["new-node"]);
            assert!(current.resolve_outbound("new-node").is_some());
            assert!(current.resolve_outbound("old-node").is_none());

            fs::write(&rule_path, "not-a-cidr-entry\n").expect("invalid rule change");
            wait_for(|| attempts.load(Ordering::SeqCst) >= 2).await;
            assert_eq!(applied.load(Ordering::SeqCst), 1);
            assert!(rule_set_contains(&engine.rules(), "192.168.1.1"));
            assert!(!rule_set_contains(&engine.rules(), "10.1.2.3"));
            assert_eq!(engine.config().proxy_providers["local"].nodes, ["new-node"]);

            fs::write(&proxy_path, "proxies:\n  - { name: broken\n").expect("invalid proxy change");
            wait_for(|| attempts.load(Ordering::SeqCst) >= 3).await;
            assert_eq!(applied.load(Ordering::SeqCst), 1);
            assert_eq!(engine.config().proxy_providers["local"].nodes, ["new-node"]);
            assert!(rule_set_contains(&engine.rules(), "192.168.1.1"));

            drop(refresh);
            let server = tokio::time::timeout(Duration::from_secs(2), reload_task)
                .await
                .expect("reload task stopped")
                .expect("reload task joined");
            server.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn writes_a_missing_cache_and_notifies_once() {
        let server = MockServer::start();
        let body = "proxies: []\n";
        server.enqueue(200, body);
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("nested/provider.yaml");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Proxy,
                "primary",
                &server,
                path.clone(),
                Duration::from_millis(50),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        assert_eq!(fs::read_to_string(&path).expect("cache"), body);
        assert_mode_0600(&path);
        assert_no_temp_files(path.parent().expect("cache parent"));
        drop(task);
    }

    #[tokio::test]
    async fn unchanged_content_does_not_request_a_reload() {
        let server = MockServer::start();
        let body = "proxies: []\n";
        for _ in 0..4 {
            server.enqueue(200, body);
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, body).expect("write cache");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Proxy,
                "primary",
                &server,
                path,
                Duration::from_millis(40),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| server.request_count() >= 2).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        drop(task);
    }

    #[tokio::test]
    async fn changed_content_requests_one_reload_and_keeps_the_next_round_quiet() {
        let server = MockServer::start();
        for _ in 0..4 {
            server.enqueue(200, "proxies: []\n# refreshed\n");
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, "proxies: []\n").expect("write cache");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Proxy,
                "primary",
                &server,
                path.clone(),
                Duration::from_millis(40),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        assert_eq!(
            fs::read_to_string(&path).expect("cache"),
            "proxies: []\n# refreshed\n"
        );
        wait_for(|| server.request_count() >= 2).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        drop(task);
    }

    #[tokio::test]
    async fn coalesces_multiple_changes_in_one_round() {
        let server = MockServer::start();
        for body in [
            "proxies: []\n# one\n",
            "proxies: []\n# two\n",
            "proxies: []\n# one\n",
            "proxies: []\n# two\n",
        ] {
            server.enqueue(200, body);
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let first = directory.path().join("one.yaml");
        let second = directory.path().join("two.yaml");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![
                spec(
                    ProviderSource::Proxy,
                    "one",
                    &server,
                    first.clone(),
                    Duration::from_millis(40),
                ),
                spec(
                    ProviderSource::Proxy,
                    "two",
                    &server,
                    second.clone(),
                    Duration::from_millis(40),
                ),
            ],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        assert_eq!(
            fs::read_to_string(&first).expect("first cache"),
            "proxies: []\n# one\n"
        );
        assert_eq!(
            fs::read_to_string(&second).expect("second cache"),
            "proxies: []\n# two\n"
        );
        wait_for(|| server.request_count() >= 4).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        drop(task);
    }

    #[tokio::test]
    async fn fetch_failure_keeps_the_cached_copy_and_does_not_request_a_reload() {
        let server = MockServer::start();
        server.enqueue(500, "failure");
        server.enqueue(500, "failure");
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, "proxies: []\n# old\n").expect("write cache");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Proxy,
                "primary",
                &server,
                path.clone(),
                Duration::from_millis(40),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| server.request_count() >= 2).await;
        assert_eq!(
            fs::read_to_string(&path).expect("cache"),
            "proxies: []\n# old\n"
        );
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        drop(task);
    }

    #[tokio::test]
    async fn writes_a_missing_rule_provider_cache_and_notifies_once() {
        let server = MockServer::start();
        let body = "payload:\n  - example.com\n";
        server.enqueue(200, body);
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules/cache.yaml");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Rule,
                "rules",
                &server,
                path.clone(),
                Duration::from_millis(50),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        assert_eq!(fs::read_to_string(&path).expect("cache"), body);
        assert_mode_0600(&path);
        assert_no_temp_files(path.parent().expect("cache parent"));
        drop(task);
    }

    #[tokio::test]
    async fn unchanged_rule_content_does_not_request_a_reload() {
        let server = MockServer::start();
        let body = "payload:\n  - example.com\n";
        for _ in 0..4 {
            server.enqueue(200, body);
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, body).expect("write cache");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Rule,
                "rules",
                &server,
                path,
                Duration::from_millis(40),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| server.request_count() >= 2).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        drop(task);
    }

    #[tokio::test]
    async fn rule_fetch_failure_keeps_the_cached_copy_and_does_not_request_a_reload() {
        let server = MockServer::start();
        server.enqueue(500, "failure");
        server.enqueue(500, "failure");
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("rules.yaml");
        fs::write(&path, "payload:\n  - old.example\n").expect("write cache");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![spec(
                ProviderSource::Rule,
                "rules",
                &server,
                path.clone(),
                Duration::from_millis(40),
            )],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| server.request_count() >= 2).await;
        assert_eq!(
            fs::read_to_string(&path).expect("cache"),
            "payload:\n  - old.example\n"
        );
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        drop(task);
    }

    #[tokio::test]
    async fn coalesces_proxy_and_rule_changes_in_one_round() {
        let server = MockServer::start();
        for body in [
            "proxies: []\n# proxy\n",
            "payload: [new.example]\n",
            "proxies: []\n# proxy\n",
            "payload: [new.example]\n",
        ] {
            server.enqueue(200, body);
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let proxy_path = directory.path().join("proxy.yaml");
        let rule_path = directory.path().join("rules.yaml");
        let reloads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reloads);
        let task = ProviderRefreshTask::spawn(
            vec![
                spec(
                    ProviderSource::Proxy,
                    "shared",
                    &server,
                    proxy_path.clone(),
                    Duration::from_millis(40),
                ),
                spec(
                    ProviderSource::Rule,
                    "shared",
                    &server,
                    rule_path.clone(),
                    Duration::from_millis(40),
                ),
            ],
            ReloadNotifier::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );

        wait_for(|| reloads.load(Ordering::SeqCst) == 1).await;
        assert_eq!(
            fs::read_to_string(&proxy_path).expect("proxy cache"),
            "proxies: []\n# proxy\n"
        );
        assert_eq!(
            fs::read_to_string(&rule_path).expect("rule cache"),
            "payload: [new.example]\n"
        );
        wait_for(|| server.request_count() >= 4).await;
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        drop(task);
    }

    #[test]
    fn refresh_failure_reports_a_stable_error_code_and_keeps_the_cache() {
        let server = MockServer::start();
        server.enqueue(500, "failure");
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("provider.yaml");
        fs::write(&path, "old\n").expect("write cache");

        let error = xudao_config::download_direct_provider(
            "proxy provider",
            "primary",
            &server.url("/primary"),
            &BTreeMap::new(),
        )
        .expect_err("HTTP failure must be reported");

        assert_eq!(error.code(), "fetch-http-status");
        assert_eq!(fs::read_to_string(&path).expect("cache"), "old\n");
    }

    #[tokio::test]
    async fn absurd_interval_disables_refresh_without_panicking() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, receiver) = watch::channel(false);
        let handle = tokio::spawn(run(
            vec![ProviderSpec {
                source: ProviderSource::Proxy,
                kind: ProviderKind::Http,
                name: "primary".to_string(),
                url: Some("http://127.0.0.1:9/provider".to_string()),
                path: directory.path().join("provider.yaml"),
                headers: BTreeMap::new(),
                proxy: None,
                interval: Duration::from_secs(u64::MAX),
            }],
            ReloadNotifier::new(|| {}),
            receiver,
            None,
        ));

        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("refresh task exited")
            .expect("refresh task joined");
    }

    #[tokio::test]
    async fn shutdown_cancels_the_refresh_task() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (shutdown, receiver) = watch::channel(false);
        let handle = tokio::spawn(run(
            vec![ProviderSpec {
                source: ProviderSource::Proxy,
                kind: ProviderKind::Http,
                name: "primary".to_string(),
                url: Some("http://127.0.0.1:9/provider".to_string()),
                path: directory.path().join("provider.yaml"),
                headers: BTreeMap::new(),
                proxy: None,
                interval: Duration::from_secs(3600),
            }],
            ReloadNotifier::new(|| {}),
            receiver,
            None,
        ));

        shutdown.send(true).expect("request shutdown");
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("refresh task stopped")
            .expect("refresh task joined");
    }

    #[test]
    fn provider_replay_rejects_an_invalid_dns_snapshot_before_publication() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let config = base.join("config.yaml");
        let cache = base.join("rules.txt");
        let database = base.join("GeoSite.dat");
        let valid_geo = include_bytes!("../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");
        fs::write(&database, valid_geo).expect("seed GeoSite");
        fs::write(&cache, "old.test\n").expect("seed provider");
        fs::write(&config, r#"
mixed-port: 7890
dns:
  nameserver-policy: {'geosite:geosite-test@cn': ['127.0.0.1']}
rule-providers:
  remote: {type: http, behavior: domain, format: text, url: 'http://127.0.0.1:1/rules', proxy: DIRECT, path: rules.txt}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#).expect("write config");
        let loaded = load_from_path_with_base(&config, base).expect("load configuration");
        let engine = crate::Engine::new(loaded.config).expect("build original snapshot");
        let snapshot = engine.current();
        let rules = engine.rules();

        // Only DNS uses this database. Config parsing succeeds, and building the
        // resolver during replay must veto otherwise valid provider bytes.
        fs::write(&database, b"\xff").expect("invalidate GeoSite");
        let error = snapshot
            .publish_provider_candidate(
                &cache,
                b"new.test\n".to_vec(),
                || -> Result<(), ProviderRefreshError> {
                    panic!("engine validation must precede cache publication")
                },
            )
            .expect_err("reject snapshot");
        assert_eq!(error.code(), "provider-candidate-engine-invalid");
        assert_eq!(fs::read(&cache).expect("old cache"), b"old.test\n");
        assert_eq!(engine.rules(), rules);
        assert!(Arc::ptr_eq(&snapshot, &engine.current()));

        fs::write(database, valid_geo).expect("restore GeoSite");
        let status = snapshot
            .publish_provider_candidate(&cache, b"new.test\n".to_vec(), || Ok(()))
            .expect("retry");
        assert_eq!(status, ProviderCacheStatus::Changed);
        assert_eq!(fs::read(cache).expect("new cache"), b"new.test\n");
        assert!(Arc::ptr_eq(&snapshot, &engine.current()));
    }

    #[test]
    fn loader_resolves_relative_provider_cache_paths() {
        let server = MockServer::start();
        let directory = tempfile::tempdir().expect("temp dir");
        let cache = directory.path().join("cache/sub.yaml");
        fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache directory");
        fs::write(&cache, "proxies: []\n").expect("initial cache");
        let config_path = directory.path().join("config.yaml");
        fs::write(
            &config_path,
            format!(
                concat!(
                    "mode: rule\n",
                    "mixed-port: 7890\n",
                    "proxies: []\n",
                    "rules:\n",
                    "  - MATCH,DIRECT\n",
                    "proxy-providers:\n",
                    "  sub:\n",
                    "    type: http\n",
                    "    path: ./cache/sub.yaml\n",
                    "    url: {}\n",
                    "    interval: 3600\n",
                ),
                server.url("/sub")
            ),
        )
        .expect("config file");

        let loaded = xudao_config::load_from_path_with_base(&config_path, directory.path())
            .expect("load config");
        let provider = &loaded.config.proxy_providers["sub"];
        assert_eq!(provider.path, cache);

        let body = "proxies: []\n# refreshed\n";
        server.enqueue(200, body);
        let bytes = xudao_config::download_direct_provider(
            "proxy provider",
            "sub",
            provider.url.as_deref().expect("provider url"),
            &provider.headers,
        )
        .expect("fetch");
        let status = crate::Engine::new(loaded.config)
            .expect("engine")
            .current()
            .publish_provider_candidate(&cache, bytes, || Ok(()))
            .expect("refresh cache");
        assert_eq!(status, ProviderCacheStatus::Changed);
        assert_eq!(fs::read_to_string(&cache).expect("cache"), body);
        assert_mode_0600(&cache);
        assert_no_temp_files(cache.parent().expect("cache parent"));
    }
}
