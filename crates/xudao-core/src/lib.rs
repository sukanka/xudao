#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod egress;
mod engine;
#[cfg(target_os = "linux")]
mod geo_refresh;
pub mod health;
mod provider_refresh;
mod sniffer;
pub mod tracker;

pub use engine::dashboard::{
    DashboardControl, DashboardError, DashboardRuntimeStatus, DashboardView, RuntimeSettings,
};
#[cfg(target_os = "linux")]
pub use engine::profile::{ProfileStore, ProfileWriter};
pub use engine::{CoreError, Engine, ProxyView, QuicFallbackSnapshot, ReloadToken, RunningServer};
pub use provider_refresh::ReloadNotifier;
pub use xudao_config::ProviderSource;

/// Prepare a cold load with routed provider bootstrap and required geo downloads.
#[cfg(target_os = "linux")]
pub async fn prepare_config(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, ConfigLoad::ColdStart(GeoPolicy::Strict)).await
}

/// Prepare a cold Linux daemon start, deferring transient geo failures for live retry.
#[cfg(target_os = "linux")]
pub async fn prepare_config_for_run(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, ConfigLoad::ColdStart(GeoPolicy::ColdRun)).await
}

/// Prepare a read-only CLI check using the same saved choices as a cold start.
#[cfg(target_os = "linux")]
pub async fn prepare_config_offline(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    tokio::task::spawn_blocking(move || {
        let store = ProfileStore::new(&base);
        xudao_config::prepare_offline_config(&path, &base, &|| store.load_selections())
    })
    .await
    .map_err(CoreError::ConfigWorker)?
    .map_err(CoreError::from)
}

/// Prepare a reload without a running engine. Daemons should use
/// [`Engine::prepare_config_for_reload`] to retain the active socket policy.
#[cfg(target_os = "linux")]
pub async fn prepare_config_for_reload(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, ConfigLoad::Reload(None)).await
}

#[cfg(target_os = "linux")]
impl Engine {
    /// Use the published generation for DIRECT provider seeds and geo downloads.
    /// The candidate's interface and capture settings have not passed validation yet.
    pub async fn prepare_config_for_reload(
        &self,
        path: std::path::PathBuf,
        base: std::path::PathBuf,
    ) -> Result<xudao_config::PreparedConfig, CoreError> {
        self.prepare_config_for_reload_with_token(path, base)
            .await
            .map(|(prepared, _)| prepared)
    }

    /// Prepare a reload and pin the generation it was based on. Publication can
    /// then reject a stale candidate instead of overwriting a newer one.
    pub async fn prepare_config_for_reload_with_token(
        &self,
        path: std::path::PathBuf,
        base: std::path::PathBuf,
    ) -> Result<(xudao_config::PreparedConfig, engine::ReloadToken), CoreError> {
        let token = self.reload_token();
        let prepared =
            prepare_config_inner(path, base, ConfigLoad::Reload(Some(token.state()))).await?;
        Ok((prepared, token))
    }
}

#[cfg(target_os = "linux")]
enum ConfigLoad {
    ColdStart(GeoPolicy),
    Reload(Option<std::sync::Arc<engine::EngineState>>),
}

#[cfg(target_os = "linux")]
async fn prepare_config_inner(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
    load: ConfigLoad,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        use xudao_config::ProviderSeedResponseFetcher;
        let fetch =
            |outbound: &xudao_proxy::Outbound, dialer: &xudao_proxy::Dialer, url, headers| {
                runtime
                    .block_on(xudao_proxy::http_download::get_provider(
                        outbound,
                        dialer,
                        url,
                        &headers,
                        xudao_config::MAX_PROVIDER_BYTES,
                    ))
                    .map_err(provider_refresh::download_error)
            };
        let geo_policy = match load {
            ConfigLoad::ColdStart(policy) => policy,
            ConfigLoad::Reload(live) => {
                let live = live.as_deref();
                let literal_direct = |url, headers, capture| {
                    let dialer = download_dialer(live, capture);
                    fetch(&xudao_proxy::Outbound::Direct, &dialer, url, headers)
                };
                return with_geo_fetcher(live, |geo_fetch| {
                    xudao_config::prepare_daemon_config_response(
                        &path,
                        &base,
                        Some(&literal_direct),
                        geo_fetch,
                    )
                })
                .map_err(CoreError::from);
            }
        };

        let engine = std::cell::RefCell::<Option<std::sync::Arc<engine::EngineState>>>::new(None);
        let routed: &ProviderSeedResponseFetcher<'_> = &|config, outbound, url, headers| {
            if outbound.eq_ignore_ascii_case(xudao_config::DIRECT)
                && matches!(
                    config.outbounds.get(outbound),
                    Some(xudao_config::Outbound::Direct)
                )
                && url.domain().is_none()
            {
                let dialer = xudao_proxy::Dialer::new(engine::outbound_mark_for(config), None)
                    .with_tcp_options(engine::tcp_options_for(config));
                return fetch(&xudao_proxy::Outbound::Direct, &dialer, url, headers);
            }
            let mut cached = engine.borrow_mut();
            let invalid = || {
                xudao_config::ProviderRefreshError::new(
                    "provider-route-engine-invalid",
                    "engine rejected the provider startup routing table",
                )
            };
            if cached
                .as_ref()
                .is_none_or(|state| state.config.as_ref() != config)
            {
                let state = Engine::new(config.clone()).map_err(|_| invalid())?;
                *cached = Some(state.current());
            }
            let state = cached.as_ref().ok_or_else(invalid)?;
            let (outbound, dialer) = state.provider_route(outbound)?;
            fetch(outbound, dialer, url, headers)
        };
        geo_policy
            .with_fetcher(None, |geo_fetch| {
                let store = ProfileStore::new(&base);
                xudao_config::prepare_daemon_config_with_profile_response(
                    &path,
                    &base,
                    routed,
                    Some(&|| store.load_selections()),
                    geo_fetch,
                )
            })
            .map_err(CoreError::from)
    })
    .await
    .map_err(CoreError::ConfigWorker)?
}

#[cfg(target_os = "linux")]
fn download_dialer(live: Option<&engine::EngineState>, capture: bool) -> xudao_proxy::Dialer {
    match live {
        Some(state) => state.direct_download_dialer(),
        None => xudao_proxy::Dialer::new(capture.then_some(xudao_datapath::OUTBOUND_MARK), None),
    }
}

#[cfg(target_os = "linux")]
fn with_geo_fetcher<T>(
    live: Option<&engine::EngineState>,
    use_fetcher: impl FnOnce(&xudao_config::GeoFetcher<'_>) -> T,
) -> T {
    GeoPolicy::Strict.with_fetcher(live, use_fetcher)
}

#[cfg(target_os = "linux")]
enum GeoPolicy {
    Strict,
    ColdRun,
}

#[cfg(target_os = "linux")]
impl GeoPolicy {
    fn with_fetcher<T>(
        &self,
        live: Option<&engine::EngineState>,
        use_fetcher: impl FnOnce(&xudao_config::GeoFetcher<'_>) -> T,
    ) -> T {
        let runtime = tokio::runtime::Handle::current();
        use_fetcher(&|url, capture| {
            let dialer = download_dialer(live, capture);
            let download =
                xudao_proxy::http_download::get_geo(&dialer, url, xudao_config::MAX_GEO_FILE_BYTES);
            runtime.block_on(self.download(download))
        })
    }

    async fn download(
        &self,
        download: impl Future<Output = Result<Vec<u8>, xudao_proxy::http_download::DownloadError>>,
    ) -> Result<Vec<u8>, xudao_config::ConfigError> {
        use xudao_config::ConfigError;

        let result = match self {
            Self::Strict => download.await,
            Self::ColdRun => tokio::time::timeout(std::time::Duration::from_secs(5), download)
                .await
                .map_err(|_| ConfigError::DeferredGeoDownload("fetch-timeout"))?,
        };
        result.map_err(|error| {
            if matches!(self, Self::ColdRun) && error.can_defer_geo() {
                ConfigError::DeferredGeoDownload(error.code())
            } else {
                ConfigError::Invalid(format!(
                    "could not download a managed geo database [geo-download:{}]",
                    error.code()
                ))
            }
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use tokio::time::{Instant, sleep};
    use xudao_config::ConfigError;
    use xudao_proxy::http_download::DownloadError;

    use super::GeoPolicy;

    #[tokio::test(start_paused = true)]
    async fn only_cold_run_limits_each_geo_download_to_five_seconds() {
        let slow = || async {
            sleep(Duration::from_secs(6)).await;
            Ok(vec![1])
        };
        for _ in 0..2 {
            let start = Instant::now();
            assert!(matches!(
                GeoPolicy::ColdRun.download(slow()).await,
                Err(ConfigError::DeferredGeoDownload("fetch-timeout"))
            ));
            assert_eq!(start.elapsed(), Duration::from_secs(5));
        }
        assert_eq!(GeoPolicy::Strict.download(slow()).await.unwrap(), [1]);
    }

    #[tokio::test]
    async fn only_cold_run_defers_transient_geo_errors() {
        let unavailable = || std::future::ready(Err(DownloadError::Transport));
        assert!(matches!(
            GeoPolicy::ColdRun.download(unavailable()).await,
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        ));
        assert!(matches!(
            GeoPolicy::Strict.download(unavailable()).await,
            Err(ConfigError::Invalid(message)) if message.contains("[geo-download:fetch-transport]")
        ));
        assert!(matches!(
            GeoPolicy::ColdRun.download(std::future::ready(Err(DownloadError::Tls))).await,
            Err(ConfigError::Invalid(message)) if message.contains("[geo-download:fetch-tls]")
        ));
    }
}
