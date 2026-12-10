#![forbid(unsafe_code)]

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

/// Prepare a cold load with static provider routes and unpublished geo downloads.
#[cfg(target_os = "linux")]
pub async fn prepare_config(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, true).await
}

/// Prepare a reload with literal-IP DIRECT provider bootstrap and geo acquisition.
#[cfg(target_os = "linux")]
pub async fn prepare_config_for_reload(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, false).await
}

#[cfg(target_os = "linux")]
async fn prepare_config_inner(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
    cold_start: bool,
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
                    .map_err(|error| {
                        xudao_config::ProviderRefreshError::new(error.code(), error.to_string())
                    })
            };
        let literal_direct = |url, headers, capture: bool| {
            let dialer =
                xudao_proxy::Dialer::new(capture.then_some(xudao_datapath::OUTBOUND_MARK), None);
            fetch(&xudao_proxy::Outbound::Direct, &dialer, url, headers)
        };

        let engine = std::cell::OnceCell::new();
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
            let state = engine.get_or_init(|| {
                Engine::new(config.clone())
                    .map(|engine| engine.current())
                    .map_err(|_| {
                        xudao_config::ProviderRefreshError::new(
                            "provider-route-engine-invalid",
                            "engine rejected the provider startup routing table",
                        )
                    })
            });
            let state = state.as_ref().map_err(Clone::clone)?;
            let (outbound, dialer) = state.provider_route(outbound)?;
            fetch(outbound, dialer, url, headers)
        };
        with_geo_fetcher(|geo_fetch| {
            if cold_start {
                let store = ProfileStore::new(&base);
                xudao_config::prepare_daemon_config_with_profile(
                    &path,
                    &base,
                    routed,
                    Some(&|| store.load_selections()),
                    geo_fetch,
                )
            } else {
                xudao_config::prepare_daemon_config(&path, &base, Some(&literal_direct), geo_fetch)
            }
        })
        .map_err(CoreError::from)
    })
    .await
    .map_err(CoreError::ConfigWorker)?
}

#[cfg(target_os = "linux")]
fn with_geo_fetcher<T>(use_fetcher: impl FnOnce(&xudao_config::GeoFetcher<'_>) -> T) -> T {
    let runtime = tokio::runtime::Handle::current();
    use_fetcher(&|url, capture| {
        let dialer =
            xudao_proxy::Dialer::new(capture.then_some(xudao_datapath::OUTBOUND_MARK), None);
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
