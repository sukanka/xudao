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

#[cfg(target_os = "linux")]
pub use engine::profile::{ProfileStore, ProfileWriter};
pub use engine::{CoreError, Engine, RunningServer};
pub use provider_refresh::ReloadNotifier;
pub use xudao_config::ProviderSource;

/// Prepare a cold load with routed provider bootstrap and unpublished geo downloads.
#[cfg(target_os = "linux")]
pub async fn prepare_config(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, ConfigLoad::ColdStart).await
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
        prepare_config_inner(path, base, ConfigLoad::Reload(Some(self.current()))).await
    }
}

#[cfg(target_os = "linux")]
enum ConfigLoad {
    ColdStart,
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
        let fetch =
            |outbound: &xudao_proxy::Outbound, dialer: &xudao_proxy::Dialer, url, headers| {
                runtime
                    .block_on(xudao_proxy::http_download::get(
                        outbound,
                        dialer,
                        url,
                        &headers,
                        xudao_config::MAX_PROVIDER_BYTES,
                    ))
                    .map_err(provider_refresh::download_error)
            };
        if let ConfigLoad::Reload(live) = load {
            let live = live.as_deref();
            let literal_direct = |url, headers, capture| {
                let dialer = download_dialer(live, capture);
                fetch(&xudao_proxy::Outbound::Direct, &dialer, url, headers)
            };
            return with_geo_fetcher(live, |geo_fetch| {
                xudao_config::prepare_daemon_config(&path, &base, Some(&literal_direct), geo_fetch)
            })
            .map_err(CoreError::from);
        }

        let engine = std::cell::RefCell::<Option<std::sync::Arc<engine::EngineState>>>::new(None);
        let routed: &xudao_config::ProviderSeedFetcher<'_> = &|config, outbound, url, headers| {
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
        with_geo_fetcher(None, |geo_fetch| {
            let store = ProfileStore::new(&base);
            xudao_config::prepare_daemon_config_with_profile(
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
        // Keep geo origins and redirects on system DNS. Engine DNS can depend
        // on the data being fetched, and its bootstrap defaults are public.
        Some(state) => state.dialer_with_resolver(None),
        None => xudao_proxy::Dialer::new(capture.then_some(xudao_datapath::OUTBOUND_MARK), None),
    }
}

#[cfg(target_os = "linux")]
fn with_geo_fetcher<T>(
    live: Option<&engine::EngineState>,
    use_fetcher: impl FnOnce(&xudao_config::GeoFetcher<'_>) -> T,
) -> T {
    let runtime = tokio::runtime::Handle::current();
    use_fetcher(&|url, capture| {
        let dialer = download_dialer(live, capture);
        runtime
            .block_on(xudao_proxy::http_download::get_geo(
                &dialer,
                url,
                xudao_config::MAX_GEO_FILE_BYTES,
            ))
            .map_err(|error| {
                xudao_config::ConfigError::Invalid(format!(
                    "could not download a managed geo database [geo-download:{}]",
                    error.code()
                ))
            })
    })
}
