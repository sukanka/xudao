#![forbid(unsafe_code)]

mod engine;
pub mod health;
mod provider_refresh;
mod sniffer;
pub mod tracker;

pub use engine::{CoreError, Engine, RunningServer};
pub use provider_refresh::ReloadNotifier;
pub use xudao_config::ProviderSource;

/// Load and validate provider data before any newly downloaded seeds are written.
/// A literal-IP DIRECT origin can use the runtime dialer during this stage.
#[cfg(target_os = "linux")]
pub async fn prepare_config(
    path: std::path::PathBuf,
    base: std::path::PathBuf,
) -> Result<xudao_config::PreparedConfig, CoreError> {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let bootstrap = |url, headers, capture: bool| {
            let dialer =
                xudao_proxy::Dialer::new(capture.then_some(xudao_datapath::OUTBOUND_MARK), None);
            runtime
                .block_on(xudao_proxy::http_download::get(
                    &xudao_proxy::Outbound::Direct,
                    &dialer,
                    url,
                    &headers,
                    xudao_config::MAX_PROVIDER_BYTES,
                ))
                .map_err(|error| {
                    xudao_config::ProviderRefreshError::new(error.code(), error.to_string())
                })
        };
        xudao_config::prepare_from_path(&path, &base, Some(&bootstrap)).map_err(CoreError::from)
    })
    .await
    .map_err(CoreError::ConfigWorker)?
}
