//! Runtime control plane for the local dashboard API.
//!
//! The API may read truthful runtime state, reload the installed profile, and
//! change a small set of settings that apply to new flows. Every publication
//! takes the running generation lock, so dashboard mutations serialize with
//! SIGHUP reloads and provider updates. Nothing here writes the configuration
//! file or accepts a client-supplied path or payload.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use thiserror::Error;
use xudao_config::{ApiConfig, FindProcessMode, LogLevel, Mode};

#[cfg(target_os = "linux")]
use xudao_config::{Config, GeoDatabase, GeoFetcher, MAX_GEO_FILE_BYTES};
#[cfg(target_os = "linux")]
use xudao_proxy::http_download::get_geo_via;

use super::{CoreError, Engine, EngineState, ReloadPolicy, validate_reload_topology};

/// Stable failure classes for the control API. Messages contain no operator
/// input, paths, URLs or credentials.
#[derive(Debug, Error)]
pub enum DashboardError {
    #[error("the runtime controller is unavailable")]
    Unavailable,
    #[error("another dashboard configuration operation is already in progress")]
    Busy,
    #[error("the active configuration generation changed")]
    GenerationChanged,
    #[error("{0} changes require a process restart")]
    RestartRequired(&'static str),
    #[error("the reloaded configuration is invalid")]
    ReloadInvalid,
    #[error("could not apply the reloaded configuration")]
    ReloadFailed,
    #[error("the requested runtime settings are invalid")]
    InvalidSettings,
    #[error("the requested runtime settings could not be applied")]
    SettingsFailed,
    #[error("the requested mode is incompatible with required eBPF")]
    ModeConflict,
    #[error("managed geo updates are not configured")]
    GeoUnsupported,
    #[error("managed geo auto-update is not enabled")]
    GeoDisabled,
    #[error("geo database download failed [{0}]")]
    GeoDownload(&'static str),
    #[error("geo database update failed")]
    GeoFailed,
}

/// Runtime evidence for the dashboard configuration view. `None` means the
/// daemon had no running generation to observe; `Some(0)` means capture is
/// configured but inactive.
#[derive(Debug, Clone, Default)]
pub struct DashboardRuntimeStatus {
    pub available: bool,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    pub tun_active: Option<bool>,
    pub tun_device: Option<String>,
}

/// Settings that a dashboard may change without a configuration reload.
#[derive(Debug, Clone, Default)]
pub struct RuntimeSettings {
    pub mode: Option<Mode>,
    pub sniffing: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub unified_delay: Option<bool>,
    pub find_process_mode: Option<FindProcessMode>,
    pub interface_name: Option<String>,
}

impl RuntimeSettings {
    /// Whether any setting needs a rebuilt routing snapshot.
    pub fn rebuilds_snapshot(&self) -> bool {
        self.sniffing.is_some()
            || self.tcp_concurrent.is_some()
            || self.unified_delay.is_some()
            || self.find_process_mode.is_some()
            || self.interface_name.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.mode.is_none() && !self.rebuilds_snapshot()
    }
}

/// Owned handle installed by the daemon after its listeners start.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct DashboardControl {
    engine: Weak<Engine>,
    profile: PathBuf,
    base: PathBuf,
    api: Option<ApiConfig>,
    /// Filter level installed by the process; a later change stays pending.
    filter_log_level: LogLevel,
    /// Serialize snapshot publications with each other without holding the
    /// generation lock across preparation or network downloads.
    operations: tokio::sync::Mutex<()>,
}

impl DashboardControl {
    /// The configuration file this daemon was started from. The API accepts a
    /// reload only for this exact path.
    pub fn profile_path(&self) -> &Path {
        &self.profile
    }

    /// Read the bound transparent listener and TUN truth without blocking on a
    /// reload. A busy generation returns no evidence instead of stale claims.
    pub fn runtime_status(&self) -> DashboardRuntimeStatus {
        let Some(engine) = self.engine.upgrade() else {
            return DashboardRuntimeStatus::default();
        };
        let Some(generation) = engine.running() else {
            return DashboardRuntimeStatus::default();
        };
        let Ok(live) = generation.try_lock() else {
            return DashboardRuntimeStatus::default();
        };
        let mut status = DashboardRuntimeStatus {
            available: true,
            ..DashboardRuntimeStatus::default()
        };
        #[cfg(target_os = "linux")]
        {
            let port = live
                ._hybrid
                .as_ref()
                .map(|hybrid| hybrid.local_addr().port())
                .or_else(|| {
                    live._tproxy
                        .first()
                        .map(|server| server.local_addr().port())
                })
                .unwrap_or(0);
            status.redir_port = Some(port);
            status.tproxy_port = Some(port);
            if let Some(hybrid) = &live._hybrid {
                let device = hybrid.device();
                status.tun_active = Some(!device.is_empty());
                status.tun_device = (!device.is_empty()).then(|| device.to_string());
            } else {
                status.tun_active = Some(false);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            status.redir_port = Some(0);
            status.tproxy_port = Some(0);
            status.tun_active = Some(false);
        }
        status
    }

    /// Reload the installed profile with the normal preparation, validation and
    /// atomic publication path. The configuration file is only read.
    #[cfg(target_os = "linux")]
    pub async fn reload(self: &Arc<Self>) -> Result<(), DashboardError> {
        let engine = self.engine.upgrade().ok_or(DashboardError::Unavailable)?;
        let _operation = self
            .operations
            .try_lock()
            .map_err(|_| DashboardError::Busy)?;
        let prepared = engine
            .prepare_config_for_reload(self.profile.clone(), self.base.clone())
            .await
            .map_err(reload_failure)?;
        // The API socket and credentials are bound once at startup.
        if prepared.loaded.config.api != self.api {
            return Err(DashboardError::RestartRequired("API"));
        }
        let next_log_level = prepared.loaded.config.log_level;
        let generation = engine.running().ok_or(DashboardError::Unavailable)?;
        {
            let weak = Arc::downgrade(&generation);
            let mut live = generation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if live.refresh.is_none() {
                return Err(DashboardError::Unavailable);
            }
            live.reload_prepared_locked(prepared, &weak)
                .map_err(reload_failure)?;
        }
        if next_log_level != self.filter_log_level {
            tracing::warn!(
                "log-level changes require a process restart; keeping the current filter"
            );
        }
        if let Err(error) = engine.checkpoint_profile().await {
            tracing::warn!(%error, "cannot save reloaded profile [profile-write-failed]");
        }
        tracing::info!(cause = "dashboard", "configuration reloaded");
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn reload(self: &Arc<Self>) -> Result<(), DashboardError> {
        Err(DashboardError::Unavailable)
    }

    /// Run the managed geo transaction now: retry databases left pending by a
    /// cold start, then apply a due scheduled refresh. `Ok(false)` means the
    /// download cache is already current.
    #[cfg(target_os = "linux")]
    pub async fn refresh_geo(self: &Arc<Self>) -> Result<bool, DashboardError> {
        let engine = self.engine.upgrade().ok_or(DashboardError::Unavailable)?;
        let _operation = self
            .operations
            .try_lock()
            .map_err(|_| DashboardError::Busy)?;
        let result = tokio::task::spawn_blocking(move || refresh_geo_blocking(&engine))
            .await
            .map_err(|_| DashboardError::GeoFailed)?;
        match &result {
            Ok(true) => tracing::info!(
                code = "dashboard-geo-updated",
                "managed geo databases updated"
            ),
            Ok(false) => {
                tracing::info!(
                    code = "dashboard-geo-current",
                    "managed geo data is current"
                )
            }
            Err(error) => {
                tracing::warn!(code = "dashboard-geo-failed", reason = %error, "managed geo update failed")
            }
        }
        result
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn refresh_geo(self: &Arc<Self>) -> Result<bool, DashboardError> {
        Err(DashboardError::GeoUnsupported)
    }

    /// Apply settings that new flows pick up from a rebuilt snapshot. Every
    /// requested value is validated and published together, or none is.
    pub async fn apply_settings(
        self: &Arc<Self>,
        settings: RuntimeSettings,
    ) -> Result<bool, DashboardError> {
        if settings.is_empty() {
            return Err(DashboardError::InvalidSettings);
        }
        let engine = self.engine.upgrade().ok_or(DashboardError::Unavailable)?;
        let _operation = self
            .operations
            .try_lock()
            .map_err(|_| DashboardError::Busy)?;
        let current = engine.current();
        let mut next = (*current.config).clone();
        if let Some(enable) = settings.sniffing {
            next.sniffer.enable = enable;
        }
        if let Some(concurrent) = settings.tcp_concurrent {
            next.tcp_concurrent = Some(concurrent);
        }
        if let Some(unified) = settings.unified_delay {
            next.unified_delay = Some(unified);
        }
        if let Some(mode) = settings.find_process_mode {
            next.find_process_mode = Some(mode);
        }
        if let Some(interface) = settings.interface_name {
            next.interface_name = (!interface.trim().is_empty()).then_some(interface);
        }
        let next_mode = settings.mode.unwrap_or_else(|| current.mode());
        if *current.config == next && next_mode == current.mode() {
            return Ok(false);
        }

        let generation = engine.running().ok_or(DashboardError::Unavailable)?;
        let mut live = generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !Arc::ptr_eq(&current, &live.engine.current()) {
            return Err(DashboardError::GenerationChanged);
        }
        if live.refresh.is_none() {
            return Err(DashboardError::Unavailable);
        }
        validate_reload_topology(&current.config, &next, live.embedded).map_err(
            |error| match error {
                CoreError::RestartRequired(name) => DashboardError::RestartRequired(name),
                _ => DashboardError::InvalidSettings,
            },
        )?;
        let state = EngineState::build(next, Arc::clone(&current.shared), None)
            .map_err(classify_settings)?;
        // The runtime mode can differ from the file's last reloaded mode.
        if state.mode() != next_mode {
            state
                .set_mode(next_mode, None)
                .map_err(|_| DashboardError::ModeConflict)?;
        }
        let staged = live
            .prepare_kernel(&current, &state)
            .map_err(classify_settings)?;
        current.retire();
        live.install_state(&current, &state, staged, ReloadPolicy::Standard);
        drop(live);
        tracing::info!(cause = "dashboard", "runtime settings applied");
        Ok(true)
    }
}

impl Engine {
    /// Attach the dashboard controller to a running daemon. Must be called
    /// after the server publishes its generation and before the API listens.
    pub fn install_dashboard(
        self: &Arc<Self>,
        profile: PathBuf,
        base: PathBuf,
        api: Option<ApiConfig>,
    ) -> Result<(), DashboardError> {
        let filter_log_level = self.config().log_level;
        let dashboard = Arc::new(DashboardControl {
            engine: Arc::downgrade(self),
            profile,
            base,
            api,
            filter_log_level,
            operations: tokio::sync::Mutex::new(()),
        });
        let mut running = self
            .running
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(control) = running.as_mut() else {
            return Err(DashboardError::Unavailable);
        };
        control.dashboard = Some(dashboard);
        Ok(())
    }

    /// The installed dashboard controller, if this engine is serving.
    pub fn dashboard(&self) -> Option<Arc<DashboardControl>> {
        self.running
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|control| control.dashboard.clone())
    }
}

#[cfg(target_os = "linux")]
fn classify_reload(error: CoreError) -> DashboardError {
    use xudao_config::ConfigError;

    match error {
        CoreError::RestartRequired(name) => DashboardError::RestartRequired(name),
        CoreError::Config(
            ConfigError::Read { .. }
            | ConfigError::TooLarge { .. }
            | ConfigError::Toml(_)
            | ConfigError::Yaml(_)
            | ConfigError::Invalid(_)
            | ConfigError::Unsupported(_)
            | ConfigError::DeferredGeoDownload(_),
        )
        | CoreError::InvalidConfig(_) => DashboardError::ReloadInvalid,
        _ => DashboardError::ReloadFailed,
    }
}

#[cfg(target_os = "linux")]
fn reload_failure(error: CoreError) -> DashboardError {
    let error = classify_reload(error);
    tracing::warn!(
        code = "dashboard-reload-failed",
        reason = %error,
        "configuration reload failed; keeping current config"
    );
    error
}

fn classify_settings(error: CoreError) -> DashboardError {
    match error {
        CoreError::RestartRequired(name) => DashboardError::RestartRequired(name),
        CoreError::Config(_) | CoreError::InvalidConfig(_) => DashboardError::InvalidSettings,
        _ => DashboardError::SettingsFailed,
    }
}

#[cfg(target_os = "linux")]
fn managed_geo_configured(config: &Config) -> bool {
    config.geodata_mode == Some(true)
        && config.geodata_loader.as_deref() == Some("standard")
        && !config.geox_url.is_empty()
}

#[cfg(target_os = "linux")]
fn refresh_geo_blocking(engine: &Arc<Engine>) -> Result<bool, DashboardError> {
    let current = engine.current();
    if !managed_geo_configured(&current.config) {
        return Err(DashboardError::GeoUnsupported);
    }

    // A cold-start miss is retried independently of the auto-update policy.
    let mut updated = false;
    for db in GeoDatabase::ALL {
        let state = engine.current();
        if !state.config.geo_pending(db) {
            continue;
        }
        let Some((prepared, candidate)) = stage_geo(&state, Some(db))? else {
            continue;
        };
        install_geo(engine, &state, prepared, &candidate)?;
        updated = true;
    }
    if updated {
        return Ok(true);
    }

    if !current.config.geo_refresh_enabled() {
        return Err(DashboardError::GeoDisabled);
    }
    let state = engine.current();
    let Some((prepared, candidate)) = stage_geo(&state, None)? else {
        return Ok(false);
    };
    install_geo(engine, &state, prepared, &candidate)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn stage_geo(
    state: &Arc<EngineState>,
    db: Option<GeoDatabase>,
) -> Result<Option<(xudao_config::PreparedGeoUpdate, Arc<EngineState>)>, DashboardError> {
    let reason = std::cell::Cell::new("geo-stage-failed");
    let fetch: &GeoFetcher<'_> = &|url, _| {
        let host = url.host_str().ok_or_else(|| {
            xudao_config::ConfigError::Invalid("invalid managed geo URL [geo-url]".into())
        })?;
        let port = url.port_or_known_default().ok_or_else(|| {
            xudao_config::ConfigError::Invalid("invalid managed geo URL [geo-url]".into())
        })?;
        let (outbound, dialer) = state
            .geo_route(host, port)
            .map_err(|code| xudao_config::ConfigError::Invalid(format!("geo route [{code}]")))?;
        tokio::runtime::Handle::current()
            .block_on(get_geo_via(outbound, &dialer, url, MAX_GEO_FILE_BYTES))
            .map_err(|error| {
                reason.set(error.code());
                xudao_config::ConfigError::Invalid(format!("geo download [{}]", error.code()))
            })
    };
    state.stage_geo_refresh(db, fetch).map_err(|_| {
        if reason.get() == "geo-stage-failed" {
            DashboardError::GeoFailed
        } else {
            DashboardError::GeoDownload(reason.get())
        }
    })
}

#[cfg(target_os = "linux")]
fn install_geo(
    engine: &Arc<Engine>,
    current: &Arc<EngineState>,
    prepared: xudao_config::PreparedGeoUpdate,
    candidate: &Arc<EngineState>,
) -> Result<(), DashboardError> {
    let generation = engine.running().ok_or(DashboardError::Unavailable)?;
    let mut live = generation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if live.refresh.is_none() || !Arc::ptr_eq(current, &live.engine.current()) {
        return Err(DashboardError::GenerationChanged);
    }
    match live.install_geo(current, prepared, candidate) {
        Ok(true) => Ok(()),
        Ok(false) => Err(DashboardError::GenerationChanged),
        Err(_) => Err(DashboardError::GeoFailed),
    }
}
