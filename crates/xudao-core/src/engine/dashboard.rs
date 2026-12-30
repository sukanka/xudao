//! Runtime control plane for the local dashboard API.
//!
//! The API may read truthful runtime state, reload the installed profile, and
//! change a small set of settings that apply to new flows. Every publication
//! takes the running generation lock, so dashboard mutations serialize with
//! SIGHUP reloads and provider updates. Nothing here writes the configuration
//! file or accepts a client-supplied path or payload.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use thiserror::Error;
use xudao_config::{ApiConfig, FindProcessMode, LogLevel, Mode, SnifferConfig};

#[cfg(target_os = "linux")]
use xudao_config::{Config, GeoDatabase, GeoFetcher, MAX_GEO_FILE_BYTES};
#[cfg(target_os = "linux")]
use xudao_proxy::http_download::get_geo_via;

use super::{
    CoreError, Engine, EngineState, ReloadPolicy, ReloadToken, RunningGeneration,
    validate_reload_topology,
};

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
    #[error("{0} has no effect with the current configuration")]
    NoEffect(&'static str),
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
    /// Actual bound ports keyed by listener name, including ephemeral ports.
    pub listener_ports: BTreeMap<String, u16>,
}

/// One coherent published generation for the configuration view.
#[derive(Debug, Clone)]
pub struct DashboardView {
    pub config: Arc<Config>,
    pub mode: Mode,
    pub runtime: DashboardRuntimeStatus,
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
    operations: Arc<tokio::sync::Mutex<()>>,
}

impl DashboardControl {
    /// The configuration file this daemon was started from. The API accepts a
    /// reload only for this exact path.
    pub fn profile_path(&self) -> &Path {
        &self.profile
    }

    /// Take one controller operation without waiting on the async runtime. The
    /// owned guard is moved into the blocking worker so cancellation cannot
    /// release it early.
    fn try_operation(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, DashboardError> {
        Arc::clone(&self.operations)
            .try_lock_owned()
            .map_err(|_| DashboardError::Busy)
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
        runtime_status_from(&live)
    }

    /// Read the configuration, effective mode and runtime evidence from one
    /// coherent generation. A busy generation still returns one snapshot, with
    /// runtime evidence marked unknown.
    pub fn view(&self) -> Option<DashboardView> {
        let engine = self.engine.upgrade()?;
        if let Some(generation) = engine.running()
            && let Ok(live) = generation.try_lock()
        {
            let state = live.engine.current();
            return Some(DashboardView {
                config: Arc::clone(&state.config),
                mode: state.mode(),
                runtime: runtime_status_from(&live),
            });
        }
        let (config, mode) = engine.config_and_mode();
        Some(DashboardView {
            config,
            mode,
            runtime: DashboardRuntimeStatus::default(),
        })
    }

    /// Reload the installed profile with the normal preparation, validation and
    /// atomic publication path. The configuration file is only read.
    #[cfg(target_os = "linux")]
    pub async fn reload(self: &Arc<Self>) -> Result<(), DashboardError> {
        let engine = self.engine.upgrade().ok_or(DashboardError::Unavailable)?;
        let operation = self.try_operation()?;
        let (prepared, token) = engine
            .prepare_config_for_reload_with_token(self.profile.clone(), self.base.clone())
            .await
            .map_err(reload_failure)?;
        // The API socket and credentials are bound once at startup.
        if prepared.loaded.config.api != self.api {
            return Err(DashboardError::RestartRequired("API"));
        }
        let next_log_level = prepared.loaded.config.log_level;
        let filter_log_level = self.filter_log_level;
        // Publication, checkpoint and profile I/O stay off async workers. The
        // owned operation guard lives in this worker, not in the HTTP future.
        tokio::task::spawn_blocking(move || {
            let _operation = operation;
            reload_blocking(&engine, prepared, &token, next_log_level, filter_log_level)
        })
        .await
        .map_err(|_| DashboardError::ReloadFailed)??;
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
        let operation = self.try_operation()?;
        let result = tokio::task::spawn_blocking(move || {
            let _operation = operation;
            refresh_geo_blocking(&engine)
        })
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
        let operation = self.try_operation()?;
        // Snapshot rebuild and kernel staging are blocking work. The owned
        // operation guard lives in the worker until it exits.
        tokio::task::spawn_blocking(move || {
            let _operation = operation;
            apply_settings_blocking(&engine, settings)
        })
        .await
        .map_err(|_| DashboardError::SettingsFailed)?
    }
}

fn apply_settings_blocking(
    engine: &Arc<Engine>,
    settings: RuntimeSettings,
) -> Result<bool, DashboardError> {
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
        if !interface.trim().is_empty() && !valid_interface_name(&interface) {
            return Err(DashboardError::InvalidSettings);
        }
        next.interface_name = (!interface.trim().is_empty()).then_some(interface);
    }
    // A sniffer without protocols or pure-IP parsing cannot inspect anything.
    if settings.sniffing == Some(true)
        && !current.config.sniffer.enable
        && !sniffer_effective(&next.sniffer)
    {
        return Err(DashboardError::NoEffect("sniffing"));
    }
    let config_changed = *current.config != next;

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
    // A mode-only mutation changes this snapshot in place, so inherit the
    // effective mode only while holding the generation lock.
    let current_mode = current.mode();
    let next_mode = settings.mode.unwrap_or(current_mode);
    if !config_changed && next_mode == current_mode {
        return Ok(false);
    }

    // The published snapshot drained Config.rules into its matcher. Restore the
    // complete ordered list, including suspended geo and provider ranges, only
    // after the no-op decision.
    next.rules = current.rules_for_update().into_owned();
    validate_reload_topology(&current.config, &next, live.embedded).map_err(
        |error| match error {
            CoreError::RestartRequired(name) => DashboardError::RestartRequired(name),
            _ => DashboardError::InvalidSettings,
        },
    )?;
    let state = EngineState::build(next, Arc::clone(&current.shared), Some(current.as_ref()))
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
    RunningGeneration::retire_and_inherit_health(&current, &state);
    live.install_state(&current, &state, staged, ReloadPolicy::Standard);
    drop(live);
    tracing::info!(cause = "dashboard", "runtime settings applied");
    Ok(true)
}

fn sniffer_effective(config: &SnifferConfig) -> bool {
    config.parse_pure_ip && !config.protocols.is_empty()
}

/// Mirror the configuration loader's Linux outbound-interface validation so
/// direct controller callers cannot bypass it.
fn valid_interface_name(name: &str) -> bool {
    name.len() <= 15
        && !matches!(name, "." | "..")
        && !name
            .bytes()
            .any(|byte| matches!(byte, 0 | b'/' | b':' | b' ' | b'\t'..=b'\r'))
}

fn runtime_status_from(live: &RunningGeneration) -> DashboardRuntimeStatus {
    let mut status = DashboardRuntimeStatus {
        available: true,
        listener_ports: live
            .listeners
            .iter()
            .map(|(name, address)| (name.clone(), address.port()))
            .collect(),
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

#[cfg(target_os = "linux")]
fn reload_blocking(
    engine: &Arc<Engine>,
    prepared: xudao_config::PreparedConfig,
    token: &ReloadToken,
    next_log_level: LogLevel,
    filter_log_level: LogLevel,
) -> Result<(), DashboardError> {
    let generation = engine.running().ok_or(DashboardError::Unavailable)?;
    let weak = Arc::downgrade(&generation);
    {
        let mut live = generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if live.refresh.is_none() {
            return Err(DashboardError::Unavailable);
        }
        live.reload_prepared_locked(prepared, &weak, Some(token))
            .map_err(reload_failure)?;
    }
    if next_log_level != filter_log_level {
        tracing::warn!("log-level changes require a process restart; keeping the current filter");
    }
    if let Err(error) = tokio::runtime::Handle::current().block_on(engine.checkpoint_profile()) {
        tracing::warn!(%error, "cannot save reloaded profile [profile-write-failed]");
    }
    Ok(())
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
            operations: Arc::new(tokio::sync::Mutex::new(())),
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
        CoreError::StaleReload => DashboardError::GenerationChanged,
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
