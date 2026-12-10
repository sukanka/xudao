#![forbid(unsafe_code)]

mod engine;
pub mod health;
mod provider_refresh;
mod sniffer;
pub mod tracker;

#[cfg(target_os = "linux")]
pub use engine::profile::{ProfileStore, ProfileWriter};
pub use engine::{CoreError, Engine, RunningServer};
pub use provider_refresh::ReloadNotifier;
pub use xudao_config::ProviderSource;

/// Prepare a cold configuration load using the runtime transport for provider seeds.
#[cfg(target_os = "linux")]
pub async fn prepare_config(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    prepare_config_inner(path, base, true).await
}

/// Prepare a reload without substituting startup defaults for live selections.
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
        if !cold_start {
            let bootstrap = |url, headers, capture: bool| {
                let dialer = xudao_proxy::Dialer::new(
                    capture.then_some(xudao_datapath::OUTBOUND_MARK),
                    None,
                );
                fetch(&xudao_proxy::Outbound::Direct, &dialer, url, headers)
            };
            return xudao_config::prepare_from_path(&path, &base, Some(&bootstrap))
                .map_err(CoreError::from);
        }

        let engine = std::cell::OnceCell::new();
        let bootstrap = |config: &xudao_config::Config, outbound: &str, url, headers| {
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
        let store = ProfileStore::new(&base);
        xudao_config::prepare_from_path_with_profile(
            &path,
            &base,
            &bootstrap,
            Some(&|| store.load_selections()),
        )
        .map_err(CoreError::from)
    })
    .await
    .map_err(CoreError::ConfigWorker)?
}
