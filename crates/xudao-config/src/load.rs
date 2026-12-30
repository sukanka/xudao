use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard};

use indexmap::IndexSet;

use crate::BuildResult;
use crate::embedded::{GeoDescriptors, PrivateFiles, bounded_bytes};
use crate::error::ConfigError;
#[cfg(target_os = "linux")]
use crate::managed_geo::{GeoFetcher, GeoPublication, ManagedGeo};
use crate::mihomo;
use crate::model::{
    Config, DIRECT, EBPF_MAX_RULES_HARD, FindProcessMode, GroupKind, Mode, Outbound, ProxyGroup,
    REJECT, dns_hijack_entry,
};
use crate::native;
use crate::provider_files::{
    CACHE_PUBLICATION, DirectSeedFetcher, ObservedProviders, PENDING_ROUTE, ProviderFiles,
    ProviderSeedFetcher, SeedFetcher, SelectionLoader, cache_conflicts_with_input, cache_target,
    publish_seeds,
};
#[cfg(target_os = "linux")]
use crate::provider_files::{DirectSeedResponseFetcher, ProviderSeedResponseFetcher};
use crate::provider_update::{ProviderInputs, ProviderSource};
use crate::refresh::{ProviderCacheStatus, ProviderRefreshError, store_provider_cache};

pub const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ROUTED_SEED_ROUNDS: usize = 16;
const MAX_BLOCK_UDP_443_DOMAINS: usize = 64;
#[cfg(any(target_os = "android", target_os = "linux"))]
const MAX_PRIVATE_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigLoadOptions {
    /// Permit HTTP provider definitions, including ones with existing caches.
    /// Managed geo acquisition also requires a separately supplied transport.
    pub allow_network: bool,
}

impl Default for ConfigLoadOptions {
    fn default() -> Self {
        Self {
            allow_network: !cfg!(target_os = "android"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Toml,
    MihomoYaml,
}

impl ConfigFormat {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("toml") => Some(Self::Toml),
            Some("yaml" | "yml") => Some(Self::MihomoYaml),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
}

pub fn load_from_path(path: &Path) -> Result<LoadedConfig, ConfigError> {
    let base = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    load_from_path_with_base(path, base)
}

/// Load a configuration, using `base` as its data directory.
///
/// mihomo resolves provider paths against its `-d` data directory, which may
/// differ from the configuration file's parent directory. On Linux the packaged
/// `/etc/xudao` data directory is read-only, so relative HTTP provider cache
/// paths resolve below `/var/lib/xudao`; file providers and geo databases remain
/// inputs below the data directory. Eligible Linux mihomo files can also read
/// accepted managed Geo data from a matching source without fetching it.
pub fn load_from_path_with_base(path: &Path, base: &Path) -> Result<LoadedConfig, ConfigError> {
    prepare_from_path(path, base, None)?.publish()
}

/// Configuration and validated, unpublished cache-miss downloads.
pub struct PreparedConfig {
    pub loaded: LoadedConfig,
    /// The same choices that governed cold provider bootstrap, checked against expanded groups by the CLI.
    pub selections: BTreeMap<String, String>,
    /// Distinguish an unreadable selector snapshot from an absent or empty one.
    pub selection_load_failed: bool,
    /// Canonical names of groups whose configured default was dropped during expansion.
    pub ignored_group_defaults: BTreeSet<String>,
    seeds: BTreeMap<PathBuf, Vec<u8>>,
    observed: ObservedProviders,
    #[cfg(target_os = "linux")]
    geo: Option<GeoPublication>,
}

/// Keeps in-process refresh publication out of a prepared configuration's commit.
pub struct ProviderCachePublication {
    _lock: MutexGuard<'static, ()>,
}

impl ProviderCachePublication {
    /// Protect a previously loaded configuration from overwriting a more recent
    /// provider commit when an embedder uses the plain configuration reload API.
    pub fn for_loaded(source: Option<&ProviderConfigSource>) -> Result<Self, ConfigError> {
        use sha2::{Digest, Sha256};
        let lock = CACHE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(source) = source {
            source.require_complete_inputs()?;
            #[cfg(target_os = "linux")]
            if let Some(geo) = &source.managed_geo {
                geo.verify_active()?;
            }
            for (path, digest) in &source.inputs.digests {
                let bytes = match &source.private {
                    Some(private) => private.read(path, crate::MAX_PROVIDER_BYTES)?,
                    None => crate::fetch::read_bounded("provider", "", path)?,
                };
                if <[u8; 32]>::from(Sha256::digest(bytes)) != *digest {
                    return Err(ConfigError::Invalid(
                        "provider file changed since configuration load [provider-cache-conflict]"
                            .into(),
                    ));
                }
            }
            // Same-body refreshes can change or clear usage without changing any digest.
            source.inputs.reload_subscriptions();
        }
        Ok(Self { _lock: lock })
    }

    /// Publish validated seeds without replacing a concurrently created cache.
    pub fn publish(&self, prepared: PreparedConfig) -> Result<LoadedConfig, ConfigError> {
        prepared.observed.verify()?;
        #[cfg(target_os = "linux")]
        if let Some(geo) = &prepared.geo {
            geo.verify()?;
        }
        if let Some(source) = &prepared.loaded.config.provider_source {
            for path in prepared.seeds.keys() {
                source
                    .check_cache_path(path)
                    .map_err(|error| ConfigError::Invalid(format!("{error} [{}]", error.code())))?;
            }
        }
        publish_seeds(&prepared.seeds, || {
            #[cfg(target_os = "linux")]
            if let Some(mut geo) = prepared.geo {
                geo.publish()?;
            }
            Ok(())
        })?;
        prepared
            .loaded
            .config
            .persist_seed_subscriptions(&prepared.seeds);
        Ok(prepared.loaded)
    }
}

impl PreparedConfig {
    /// Check that a reload has all provider and managed geo inputs and lock publication.
    pub fn begin_publication(&self) -> Result<ProviderCachePublication, ConfigError> {
        let publication = self.lock_publication()?;
        if let Some(source) = &self.loaded.config.provider_source {
            source.require_complete_inputs()?;
        }
        Ok(publication)
    }

    fn lock_publication(&self) -> Result<ProviderCachePublication, ConfigError> {
        let lock = CACHE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.observed.verify()?;
        Ok(ProviderCachePublication { _lock: lock })
    }

    pub fn publish(self) -> Result<LoadedConfig, ConfigError> {
        self.lock_publication()?.publish(self)
    }
}

/// Parse using the normal provider parsers, holding downloads until publication.
pub fn prepare_from_path(
    path: &Path,
    base: &Path,
    bootstrap: Option<&DirectSeedFetcher<'_>>,
) -> Result<PreparedConfig, ConfigError> {
    prepare_from_path_with_options(path, base, bootstrap, ConfigLoadOptions::default())
}

/// Prepare a Linux daemon load with literal-IP DIRECT provider bootstrap and
/// an explicitly supplied geo transport.
#[cfg(target_os = "linux")]
pub fn prepare_daemon_config(
    path: &Path,
    base: &Path,
    bootstrap: Option<&DirectSeedFetcher<'_>>,
    geo_fetch: &GeoFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    let adapted = bootstrap
        .map(|fetcher| move |url, headers, capture| fetcher(url, headers, capture).map(Into::into));
    source_from_path(path, base, ConfigLoadOptions::default())?.prepare_file(
        adapted
            .as_ref()
            .map(|fetcher| SeedFetcher::LiteralDirect(fetcher)),
        Some(geo_fetch),
    )
}

/// Prepare a Linux daemon load that keeps metadata from each DIRECT response.
#[cfg(target_os = "linux")]
pub fn prepare_daemon_config_response(
    path: &Path,
    base: &Path,
    bootstrap: Option<&DirectSeedResponseFetcher<'_>>,
    geo_fetch: &GeoFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    source_from_path(path, base, ConfigLoadOptions::default())?
        .prepare_file(bootstrap.map(SeedFetcher::LiteralDirect), Some(geo_fetch))
}

/// Prepare a cold Linux CLI load with static provider routes and the daemon's
/// geo transport.
#[cfg(target_os = "linux")]
pub fn prepare_daemon_config_with_routes(
    path: &Path,
    base: &Path,
    bootstrap: &ProviderSeedFetcher<'_>,
    geo_fetch: &GeoFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    prepare_daemon_config_with_profile(path, base, bootstrap, None, geo_fetch)
}

/// Use the same selector snapshot for cold provider bootstrap and the final engine.
#[cfg(target_os = "linux")]
pub fn prepare_daemon_config_with_profile(
    path: &Path,
    base: &Path,
    bootstrap: &ProviderSeedFetcher<'_>,
    selections: Option<&SelectionLoader<'_>>,
    geo_fetch: &GeoFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    let adapted =
        move |config: &Config, outbound: &str, url: url::Url, headers: http::HeaderMap| {
            bootstrap(config, outbound, url, headers).map(Into::into)
        };
    source_from_path(path, base, ConfigLoadOptions::default())?.prepare_file(
        Some(SeedFetcher::Routed(&adapted, selections)),
        Some(geo_fetch),
    )
}

/// Prepare a Linux daemon load that keeps metadata from each routed response.
#[cfg(target_os = "linux")]
pub fn prepare_daemon_config_with_profile_response(
    path: &Path,
    base: &Path,
    bootstrap: &ProviderSeedResponseFetcher<'_>,
    selections: Option<&SelectionLoader<'_>>,
    geo_fetch: &GeoFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    source_from_path(path, base, ConfigLoadOptions::default())?.prepare_file(
        Some(SeedFetcher::Routed(bootstrap, selections)),
        Some(geo_fetch),
    )
}

/// Validate a Linux CLI candidate against existing files, without fetching or deferring misses.
#[cfg(target_os = "linux")]
pub fn prepare_offline_config(
    path: &Path,
    base: &Path,
    selections: &SelectionLoader<'_>,
) -> Result<PreparedConfig, ConfigError> {
    let prepared = source_from_path(path, base, ConfigLoadOptions::default())?
        .prepare_file(Some(SeedFetcher::CacheOnly(selections)), None)?;
    let config = &prepared.loaded.config;
    // The normal library load can leave rules unexpanded or skip DNS-only GeoSite entries.
    let missing = if config
        .rules
        .iter()
        .any(|rule| crate::geo::rule_needs_geoip(rule, false))
    {
        Some("GeoIP")
    } else if config
        .rules
        .iter()
        .any(|rule| crate::geo::rule_needs_geosite(rule, false))
        || (config.geosite_path.is_none() && config.dns_geosite_matchers(&config.rules)?.is_none())
    {
        Some("GeoSite")
    } else {
        None
    };
    if let Some(database) = missing {
        return Err(ConfigError::Invalid(format!(
            "offline check requires a local {database}.dat or a matching managed cache [geo-cache-missing]"
        )));
    }
    Ok(prepared)
}

/// Apply the provider network policy before cache lookup or bootstrap in either frontend.
pub fn prepare_from_path_with_options(
    path: &Path,
    base: &Path,
    bootstrap: Option<&DirectSeedFetcher<'_>>,
    options: ConfigLoadOptions,
) -> Result<PreparedConfig, ConfigError> {
    let adapted = bootstrap
        .map(|fetcher| move |url, headers, capture| fetcher(url, headers, capture).map(Into::into));
    prepare_path(
        path,
        base,
        adapted
            .as_ref()
            .map(|fetcher| SeedFetcher::LiteralDirect(fetcher)),
        options,
    )
}

/// Prepare a file load with the runtime transport for static provider routes.
pub fn prepare_from_path_with_routes(
    path: &Path,
    base: &Path,
    bootstrap: &ProviderSeedFetcher<'_>,
) -> Result<PreparedConfig, ConfigError> {
    prepare_from_path_with_profile(path, base, bootstrap, None)
}

/// Prepare routed seeds and the final configuration from a single selector snapshot.
pub fn prepare_from_path_with_profile(
    path: &Path,
    base: &Path,
    bootstrap: &ProviderSeedFetcher<'_>,
    selections: Option<&SelectionLoader<'_>>,
) -> Result<PreparedConfig, ConfigError> {
    let adapted =
        move |config: &Config, outbound: &str, url: url::Url, headers: http::HeaderMap| {
            bootstrap(config, outbound, url, headers).map(Into::into)
        };
    prepare_path(
        path,
        base,
        Some(SeedFetcher::Routed(&adapted, selections)),
        ConfigLoadOptions::default(),
    )
}

fn prepare_path(
    path: &Path,
    base: &Path,
    bootstrap: Option<SeedFetcher<'_>>,
    options: ConfigLoadOptions,
) -> Result<PreparedConfig, ConfigError> {
    let source = source_from_path(path, base, options)?;
    #[cfg(target_os = "linux")]
    {
        source.prepare_file(bootstrap, None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        source.prepare(bootstrap, |_, _, _| Ok(()))
    }
}

fn source_from_path(
    path: &Path,
    base: &Path,
    options: ConfigLoadOptions,
) -> Result<ProviderConfigSource, ConfigError> {
    let read = |path: &Path| {
        let file = std::fs::File::open(path).map_err(|source| ConfigError::Read {
            path: path.into(),
            source,
        })?;
        read_config(file, path, MAX_CONFIG_BYTES)
    };
    let text = read(path)?;

    let format = ConfigFormat::from_path(path).ok_or_else(|| {
        ConfigError::Unsupported(format!(
            "cannot infer config format from `{}`; use .toml, .yaml, or .yml",
            path.display()
        ))
    })?;

    ProviderConfigSource::new(text, format, Some(base), options, None).with_include(path, read)
}

/// Load a private VPN snapshot using the supplied capability for every input.
/// Relative providers and geo databases resolve beside the configuration file.
/// The callback normalizes the parsed model before shared semantic validation.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn load_private_config(
    path: &Path,
    open: Arc<crate::PrivateFileOpener>,
    normalize: impl FnOnce(&mut Config, &mut Vec<String>) -> Result<(), ConfigError>,
) -> Result<LoadedConfig, ConfigError> {
    let base = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| ConfigError::Invalid("expected an absolute configuration path".into()))?;
    let format = ConfigFormat::from_path(path)
        .ok_or_else(|| ConfigError::Invalid("unknown configuration file extension".into()))?;
    let private = PrivateFiles(open);
    let text = read_config(private.open(path)?, path, MAX_PRIVATE_CONFIG_BYTES)?;
    let source = ProviderConfigSource::new(
        text,
        format,
        Some(base),
        ConfigLoadOptions {
            allow_network: false,
        },
        Some(private.clone()),
    )
    .with_include(path, |path| {
        read_config(private.open(path)?, path, MAX_PRIVATE_CONFIG_BYTES)
    })?;
    let mut files = source.files(None);
    let loaded = source.load(&mut files, |_, config, warnings| {
        normalize(config, warnings)
    })?;
    let (_, observed) = files.into_staging();
    observed.verify()?;
    Ok(loaded)
}

fn read_config(file: std::fs::File, path: &Path, limit: u64) -> Result<String, ConfigError> {
    String::from_utf8(bounded_bytes(file, path, limit)?).map_err(|_| ConfigError::Read {
        path: path.into(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ),
    })
}

pub fn parse_native(text: &str) -> Result<LoadedConfig, ConfigError> {
    parse_text(text, ConfigFormat::Toml)
}

pub fn parse_mihomo(text: &str) -> Result<LoadedConfig, ConfigError> {
    parse_text(text, ConfigFormat::MihomoYaml)
}

fn parse_text(text: &str, format: ConfigFormat) -> Result<LoadedConfig, ConfigError> {
    ProviderConfigSource::new(text, format, None, ConfigLoadOptions::default(), None)
        .prepare(None, |_, _, _| Ok(()))?
        .publish()
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NativeOverlay {
    pub(crate) toml: Arc<str>,
    pub(crate) include_path: PathBuf,
    // Snapshot public input paths once. Private loads cannot use HTTP providers.
    cache_exclusions: Option<[PathBuf; 2]>,
}

impl NativeOverlay {
    pub(crate) fn check_cache_path(&self, path: &Path) -> Result<(), ProviderRefreshError> {
        let Some(inputs) = &self.cache_exclusions else {
            return Ok(());
        };
        match cache_target(path) {
            Ok(cache) if inputs.contains(&cache) => Err(ProviderRefreshError::new(
                "provider-cache-path",
                "HTTP provider cache would overwrite a configuration file",
            )),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ProviderRefreshError::new(
                "provider-cache-path",
                "cannot resolve HTTP provider cache path",
            )),
        }
    }
}

/// Original source for repeatable validation of provider cache candidates.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfigSource {
    // A composed source uses the mihomo pipeline. Keep both accepted inputs for
    // candidate replay without reopening either configuration file.
    pub(crate) text: Arc<str>,
    overlay: Option<NativeOverlay>,
    pub(crate) format: ConfigFormat,
    pub(crate) base: Option<PathBuf>,
    pub(crate) inputs: ProviderInputs,
    options: ConfigLoadOptions,
    pub(crate) private: Option<PrivateFiles>,
    public_inputs: Option<Vec<PathBuf>>,
    geo: GeoDescriptors,
    #[cfg(target_os = "linux")]
    pub(crate) managed_geo: Option<ManagedGeo>,
}

impl std::fmt::Debug for ProviderConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfigSource")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl ProviderConfigSource {
    /// A provider without an accepted body after cold startup.
    pub fn is_provider_deferred(&self, source: ProviderSource, name: &str) -> bool {
        self.inputs.is_deferred(source, name)
    }

    /// Cold bootstrap left the route to the daemon, and no body has been accepted yet.
    pub fn provider_initialization_pending(&self, source: ProviderSource, name: &str) -> bool {
        self.deferred_code(source, name) == Some(PENDING_ROUTE)
    }

    /// Canonical names of groups using an empty fallback while awaiting subscriptions.
    pub fn temporary_group_fallbacks(&self) -> &BTreeSet<String> {
        &self.inputs.groups_without_static_members
    }

    /// Stable code for the initial failure, present until a body is committed.
    pub fn provider_initial_failure(
        &self,
        source: ProviderSource,
        name: &str,
    ) -> Option<&'static str> {
        self.deferred_code(source, name)
            .filter(|code| *code != PENDING_ROUTE)
    }

    fn deferred_code(&self, source: ProviderSource, name: &str) -> Option<&'static str> {
        self.inputs
            .deferred
            .get(&(source, name.to_owned()))
            .map(|entry| entry.code)
    }

    /// Saved choice held across incremental updates while its subscription recovers.
    pub fn guarded_saved_selection(&self, group: &str) -> Option<&str> {
        self.inputs
            .guarded_selections
            .get(group)
            .filter(|choice| choice.saved)
            .map(|choice| choice.member.as_str())
    }

    fn require_complete_inputs(&self) -> Result<(), ConfigError> {
        // These entry points cannot inspect the active snapshot. An absent file
        // may still have last-good data in the running generation.
        if !self.inputs.deferred.is_empty() {
            return Err(ConfigError::Invalid(
                "reload requires available provider bodies [provider-cache-conflict]".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        if self
            .managed_geo
            .as_ref()
            .is_some_and(|geo| geo.pending.contains(&true))
        {
            return Err(ConfigError::Invalid(
                "reload requires available managed geo databases [geo-cache-missing]".into(),
            ));
        }
        Ok(())
    }

    /// Retained raw public input paths for publication-time alias checks.
    pub(crate) fn cache_exclusions(&self) -> Option<Arc<[PathBuf]>> {
        self.public_inputs
            .as_ref()
            .map(|paths| Arc::from(paths.as_slice()))
    }

    fn new(
        text: impl Into<Arc<str>>,
        format: ConfigFormat,
        base: Option<&Path>,
        options: ConfigLoadOptions,
        private: Option<PrivateFiles>,
    ) -> Self {
        Self {
            text: text.into(),
            overlay: None,
            format,
            base: base.map(Path::to_owned),
            options,
            private,
            public_inputs: None,
            inputs: ProviderInputs::default(),
            geo: GeoDescriptors::default(),
            #[cfg(target_os = "linux")]
            managed_geo: None,
        }
    }

    fn with_include(
        mut self,
        path: &Path,
        read: impl FnOnce(&Path) -> Result<String, ConfigError>,
    ) -> Result<Self, ConfigError> {
        let include = if self.format == ConfigFormat::Toml {
            native::include_path(&self.text, path)?
        } else {
            None
        };
        if self.private.is_none() && self.options.allow_network {
            let absolute =
                |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
            let mut inputs = vec![absolute(path)];
            if let Some(include) = &include {
                inputs.push(absolute(include));
            }
            self.public_inputs = Some(inputs);
        }
        if let Some(include) = include {
            let yaml = read(&include)?;
            let cache_exclusions = if self.private.is_none() && self.options.allow_network {
                let canonical = |path: &Path| {
                    path.canonicalize().map_err(|source| ConfigError::Read {
                        path: path.to_owned(),
                        source,
                    })
                };
                Some([canonical(path)?, canonical(&include)?])
            } else {
                None
            };
            self.overlay = Some(NativeOverlay {
                toml: self.text,
                include_path: include,
                cache_exclusions,
            });
            self.text = yaml.into();
            self.format = ConfigFormat::MihomoYaml;
        }
        Ok(self)
    }

    pub(crate) fn files<'a>(&self, bootstrap: Option<SeedFetcher<'a>>) -> ProviderFiles<'a> {
        let mut files = ProviderFiles::with_options(bootstrap, self.options, self.private.clone());
        files.set_input_paths(self.public_inputs.clone());
        files
    }

    fn load(
        &self,
        files: &mut ProviderFiles<'_>,
        normalize: impl FnOnce(&mut Self, &mut Config, &mut Vec<String>) -> Result<(), ConfigError>,
    ) -> Result<LoadedConfig, ConfigError> {
        let base = self.base.as_deref();
        let mut result = match self.format {
            ConfigFormat::Toml => native::parse_with_files(&self.text, base, files)?,
            ConfigFormat::MihomoYaml => {
                let mut rounds = 0;
                loop {
                    let (mut result, groups) =
                        mihomo::parse_with_files(&self.text, self.overlay.as_ref(), base, files)?;
                    crate::provider_routes::guard_deferred_selections(
                        &groups,
                        &mut result.config,
                        files.inputs.get_mut(),
                        files.selections.as_ref(),
                    );
                    if rounds == MAX_ROUTED_SEED_ROUNDS
                        || !files.resume_routed_seeds(&groups, &result.config)?
                    {
                        break result;
                    }
                    rounds += 1;
                    files.restart_parse();
                }
            }
        };
        let mut source = self.clone();
        normalize(&mut source, &mut result.config, &mut result.warnings)?;
        if let Some(key) = result.unsupported_inbound_access
            && result
                .config
                .inbounds
                .iter()
                .any(|inbound| !inbound.transparent)
        {
            return Err(ConfigError::Unsupported(format!(
                "mihomo `{key}` cannot be enforced on proxy listeners. Enforce this policy externally before removing `{key}` [mihomo-inbound-access]"
            )));
        }
        #[cfg(not(any(target_os = "android", target_os = "linux")))]
        let geo = self.geo.clone();
        #[cfg(any(target_os = "android", target_os = "linux"))]
        let geo = {
            let mut geo = self.geo.clone();
            if let (Some(private), Some(base)) = (&self.private, base) {
                result.config.geoip_path = geo.pin(
                    private,
                    base,
                    result.config.geoip_path.as_deref(),
                    &["GeoIP.dat", "geoip.dat"],
                )?;
                result.config.geosite_path = geo.pin(
                    private,
                    base,
                    result.config.geosite_path.as_deref(),
                    &["GeoSite.dat", "geosite.dat"],
                )?;
            }
            geo
        };
        let track_provider_source = !geo.is_empty()
            || source.has_managed_geo()
            || !result.config.proxy_providers.is_empty()
            || !result.config.rule_provider_caches.is_empty();
        if track_provider_source {
            let mut inputs = files.inputs.take();
            inputs.identify_shared_paths(&result.config, self.private.is_some());
            if self.private.is_none() {
                inputs.init_subscriptions(&result.config, &files.subscriptions);
            }
            inputs.validate(&result.config)?;
            for ((kind, name), entry) in &inputs.deferred {
                let status = if entry.code == PENDING_ROUTE {
                    "awaits initialization through its live selector"
                } else {
                    "is unavailable after initial download"
                };
                result.warnings.push(format!(
                    "{} {name:?} {status} [{}]",
                    kind.label(),
                    entry.code
                ));
            }
            source.inputs = inputs;
            source.geo = geo;
        } else {
            // Inline-only configurations retain no refresh source, but their
            // rule-set bindings still need the same target validation.
            files.inputs.take().validate(&result.config)?;
        }
        source.finish(result, track_provider_source)
    }

    fn prepare(
        &self,
        bootstrap: Option<SeedFetcher<'_>>,
        prepare_geo: impl FnOnce(&mut Self, &mut Config, &mut Vec<String>) -> Result<(), ConfigError>,
    ) -> Result<PreparedConfig, ConfigError> {
        let mut files = self.files(bootstrap);
        let loaded = self.load(&mut files, prepare_geo)?;
        let selection_load_failed = files.selections.is_none();
        let selections = files.selections.take().unwrap_or_default();
        let ignored_group_defaults = std::mem::take(&mut files.ignored_group_defaults);
        let (seeds, observed) = files.into_staging();
        Ok(PreparedConfig {
            loaded,
            selections,
            selection_load_failed,
            ignored_group_defaults,
            seeds,
            observed,
            #[cfg(target_os = "linux")]
            geo: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn prepare_file(
        &self,
        bootstrap: Option<SeedFetcher<'_>>,
        fetch: Option<&GeoFetcher<'_>>,
    ) -> Result<PreparedConfig, ConfigError> {
        let mut geo = None;
        let mut prepared = self.prepare(bootstrap, |source, config, warnings| {
            if source.format == ConfigFormat::MihomoYaml
                && let Some(base) = &source.base
            {
                let fetch = fetch.filter(|_| source.options.allow_network);
                let (managed, publication) =
                    ManagedGeo::prepare_initial(config, base, fetch, warnings)?;
                source.managed_geo = managed;
                geo = publication;
            }
            Ok(())
        })?;
        prepared.geo = geo;
        Ok(prepared)
    }

    pub(crate) fn check_cache_path(&self, path: &Path) -> Result<(), ProviderRefreshError> {
        if let Some(overlay) = &self.overlay {
            overlay.check_cache_path(path)?;
        }
        if let Some(inputs) = &self.public_inputs {
            match cache_conflicts_with_input(path, inputs) {
                Ok(true) => {
                    return Err(ProviderRefreshError::new(
                        "provider-cache-path",
                        "HTTP provider cache would overwrite a configuration file",
                    ));
                }
                Ok(false) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(ProviderRefreshError::new(
                        "provider-cache-path",
                        "cannot resolve HTTP provider cache path",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Replay the loaded configuration with a staged body, then allow the engine
    /// to validate the candidate snapshot before publishing the cache.
    pub fn publish_candidate<G>(
        self: &Arc<Self>,
        path: &Path,
        bytes: Vec<u8>,
        verify: impl FnOnce(Config) -> Result<G, ProviderRefreshError>,
    ) -> Result<ProviderCacheStatus, ProviderRefreshError> {
        if !self.options.allow_network {
            return Err(ProviderRefreshError::new(
                "provider-network-disabled",
                "HTTP providers are disabled for this configuration",
            ));
        }
        if bytes.len() as u64 > crate::MAX_PROVIDER_BYTES {
            return Err(ProviderRefreshError::new(
                "fetch-too-large",
                "provider response exceeds the cache size limit",
            ));
        }
        let _publication = CACHE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.check_cache_path(path)?;
        if crate::fetch::read_bounded("provider", "", path).is_ok_and(|current| current == bytes) {
            return Ok(ProviderCacheStatus::Unchanged);
        }
        let conflict = |_| {
            ProviderRefreshError::new(
                "provider-cache-conflict",
                "provider file changed or became unavailable during validation",
            )
        };
        let mut files = self
            .files(None)
            .with_candidate(path, bytes)
            .map_err(conflict)?;
        let loaded = self.load(&mut files, |_, _, _| Ok(())).map_err(|_| {
            ProviderRefreshError::new(
                "provider-candidate-invalid",
                "download rejected by provider or configuration validation",
            )
        })?;
        let config = loaded.config;
        let matches_provider = config.proxy_providers.values().any(|provider| {
            provider.kind == crate::ProxyProviderKind::Http && provider.path == path
        }) || config.rule_provider_caches.values().any(|provider| {
            provider.kind == crate::ProxyProviderKind::Http && provider.path == path
        });
        if !matches_provider {
            return Err(ProviderRefreshError::new(
                "provider-cache-unregistered",
                "cache is outside the loaded provider configuration",
            ));
        }
        let _verified = verify(config)?;
        let (seeds, observed) = files.into_staging();
        observed.verify().map_err(conflict)?;
        let bytes = seeds.get(path).ok_or_else(|| {
            ProviderRefreshError::new("provider-cache-missing", "no staged provider payload")
        })?;
        self.check_cache_path(path)?;
        store_provider_cache("provider", "", path, bytes)
    }

    fn finish(
        self,
        mut result: BuildResult,
        track_provider_source: bool,
    ) -> Result<LoadedConfig, ConfigError> {
        #[cfg(target_os = "linux")]
        let mut source = self;
        #[cfg(not(target_os = "linux"))]
        let source = self;
        #[cfg(target_os = "linux")]
        if let Some(geo) = &source.managed_geo {
            geo.apply_paths(&mut result.config);
        }
        source.expand_geo(&mut result.config, &mut result.warnings)?;
        #[cfg(target_os = "linux")]
        if let Some(geo) = &mut source.managed_geo {
            geo.prepare_dns(&result.config)?;
        }
        if source.private.is_none() && !source.has_managed_geo() {
            if result.config.geosite_path.is_none() {
                result.config.geosite_path =
                    crate::geo::discover_geosite_path(source.base.as_deref());
            }
            if result.config.geoip_path.is_none() && result.config.dns.fallback_country().is_some()
            {
                result.config.geoip_path =
                    crate::geo::discover_geoip_path(None, source.base.as_deref());
            }
        }
        let (format, embedded) = (source.format, source.private.is_some());
        if track_provider_source {
            result.config.provider_source = Some(Arc::new(source));
        }
        validate(&result.config, &mut result.warnings, format, embedded)?;
        if let Some(warning) = result.config.normalize_tun_ebpf()? {
            result.warnings.push(warning.into());
        }
        Ok(LoadedConfig {
            config: result.config,
            warnings: result.warnings,
        })
    }

    pub(crate) fn expand_geo(
        &self,
        config: &mut Config,
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        let rules = std::mem::take(&mut config.rules);
        #[cfg(target_os = "linux")]
        let rules = if let Some(geo) = &self.managed_geo {
            geo.expand(rules, warnings)?
        } else if self.private.is_some() {
            crate::geo::expand_with_geo_paths(
                rules,
                || config.geoip_path.clone(),
                || config.geosite_path.clone(),
                warnings,
            )?
        } else {
            crate::geo::expand_geo_rules(
                rules,
                config.geoip_path.as_deref(),
                config.geosite_path.as_deref(),
                self.base.as_deref(),
                warnings,
            )?
        };
        #[cfg(not(target_os = "linux"))]
        let rules = if self.private.is_some() {
            crate::geo::expand_with_geo_paths(
                rules,
                || config.geoip_path.clone(),
                || config.geosite_path.clone(),
                warnings,
            )?
        } else {
            crate::geo::expand_geo_rules(
                rules,
                config.geoip_path.as_deref(),
                config.geosite_path.as_deref(),
                self.base.as_deref(),
                warnings,
            )?
        };
        config.rules = crate::geo::expand_asn_rules(
            rules,
            self.base.as_deref(),
            self.private.is_some(),
            warnings,
        )?;
        Ok(())
    }

    fn has_managed_geo(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.managed_geo.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        false
    }
}

pub(crate) fn validate_max_tcp_connections(limit: Option<usize>) -> Result<(), ConfigError> {
    if limit.is_some_and(|value| !(1..=65_536).contains(&value)) {
        return Err(ConfigError::Invalid(
            "general.max_tcp_connections must be in 1..=65536 [max-tcp-connections]".into(),
        ));
    }
    Ok(())
}

pub(crate) fn outbound_interface_name(
    value: Option<String>,
    embedded: bool,
) -> Result<Option<String>, ConfigError> {
    let Some(name) = value.filter(|name| !name.trim().is_empty()) else {
        return Ok(None);
    };
    // VpnService discards pins during normalization. For Linux sockets, follow
    // dev_valid_name without imposing the narrower TUN and eBPF character set.
    if !embedded
        && (name.len() > 15
            || matches!(name.as_str(), "." | "..")
            || name
                .bytes()
                .any(|byte| matches!(byte, b'\0' | b'/' | b':' | b' ' | b'\t'..=b'\r')))
    {
        return Err(ConfigError::Invalid(
            "general.interface_name must be a valid Linux interface name of 1 to 15 bytes [interface-name]".into(),
        ));
    }
    Ok(Some(name))
}

pub(crate) fn validate(
    config: &Config,
    warnings: &mut Vec<String>,
    format: ConfigFormat,
    embedded: bool,
) -> Result<(), ConfigError> {
    if !embedded && config.inbounds.is_empty() {
        return Err(ConfigError::Invalid(
            "no inbound listeners are configured".to_string(),
        ));
    }
    if crate::geo::has_unexpanded_asn(&config.rules) {
        return Err(ConfigError::Unsupported(
            "IP-ASN rules could not be expanded; reload with a local ASN database".to_string(),
        ));
    }
    if config
        .inbounds
        .iter()
        .filter(|inbound| inbound.transparent)
        .count()
        > 1
    {
        return Err(ConfigError::Invalid(
            "only one transparent inbound is supported".to_string(),
        ));
    }

    let mut listens = BTreeSet::new();
    let mut inbound_names = BTreeSet::new();
    for inbound in &config.inbounds {
        if inbound.name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "inbound name must not be empty".to_string(),
            ));
        }
        if !inbound_names.insert(inbound.name.to_ascii_lowercase()) {
            return Err(ConfigError::Invalid(format!(
                "duplicate inbound name `{}`",
                inbound.name
            )));
        }
        if inbound.protocols.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "inbound `{}` enables no protocols",
                inbound.name
            )));
        }
        if inbound.transparent && inbound.listen.port() == 0 {
            return Err(ConfigError::Invalid(format!(
                "transparent inbound `{}` must use a fixed non-zero port",
                inbound.name
            )));
        }
        if inbound.transparent && !inbound.block_quic {
            let hybrid = config.tun.as_ref().is_some_and(|tun| tun.enable);
            if !hybrid {
                warnings.push(format!(
                    "transparent inbound `{}` does not block QUIC; UDP/443 will bypass the proxy",
                    inbound.name
                ));
            }
        }
        if !listens.insert(inbound.listen) {
            return Err(ConfigError::Invalid(format!(
                "duplicate inbound listen address {}",
                inbound.listen
            )));
        }
    }

    let mut names = RouteNames::new(&config.outbounds)?;

    let implicit_global = implicit_global_available(config);
    for (index, rule) in config.rules.iter().enumerate() {
        if !is_rule_route_target(config, rule.target(), implicit_global) {
            return Err(ConfigError::Invalid(format!(
                "rule {} targets unknown outbound or group `{}`",
                index + 1,
                rule.target()
            )));
        }
    }
    config.validate_routing()?;
    validate_groups(config, &mut names)?;
    validate_policy_targets(config, names)?;
    config.validate_provider_routes()?;

    if config.mode == Mode::Rule && config.rules.is_empty() {
        warnings.push("mode is `rule` but no rules are configured".to_string());
    }
    if !matches!(config.rules.last(), Some(xudao_rules::Rule::Match { .. })) {
        warnings.push("no final MATCH rule; unmatched traffic will be rejected".to_string());
    }
    if format == ConfigFormat::MihomoYaml
        && !embedded
        && config.routing_mark.is_some_and(|mark| mark != 0)
    {
        warnings.push(
            "top-level `routing-mark` is ignored for outbound sockets. xudao manages its own capture marks".into(),
        );
    }
    if config.dns.enable && config.dns.listen.is_none() {
        warnings
            .push("dns.listen is not set; using 127.0.0.1:1053 for the DNS service".to_string());
    }
    if let Some(listen) = config.dns.listen
        && listen.port() == 0
    {
        let linux_capture = cfg!(target_os = "linux")
            && !embedded
            && (config.inbounds.iter().any(|inbound| inbound.transparent)
                || config.tun.as_ref().is_some_and(|tun| tun.enable));
        if !(linux_capture || embedded && listen.ip().is_loopback()) {
            return Err(ConfigError::Invalid(
                "dns.listen must use a fixed non-zero port".to_string(),
            ));
        }
    }

    if let Some(api) = &config.api
        && !api.listen.ip().is_loopback()
        && api
            .secret
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
    {
        let (listen, secret) = match format {
            ConfigFormat::Toml => ("api.listen", "api.secret"),
            ConfigFormat::MihomoYaml => ("external-controller", "secret"),
        };
        let auth = if api.secret.is_some() {
            "with a whitespace-only secret"
        } else {
            "without a secret"
        };
        warnings.push(format!(
            "Binding `{listen}` to {} {auth} may allow remote control of xudao. Set a non-blank `{secret}` or bind to loopback (127.0.0.1 or [::1]) [api-secret-blank]",
            api.listen
        ));
    }
    if let Some(tun) = &config.tun
        && tun.enable
    {
        if let Some(device) = &tun.device {
            validate_tun_device(device)?;
        }
        if let Some(mtu) = tun.mtu
            && mtu < 576
        {
            return Err(ConfigError::Invalid(format!(
                "tun.mtu {mtu} is too small; the minimum is 576"
            )));
        }
        if !tun.include_interface.is_empty() && !tun.exclude_interface.is_empty() {
            return Err(ConfigError::Invalid(
                "tun.include-interface and tun.exclude-interface cannot both be configured [tun-interface-scope]"
                    .to_string(),
            ));
        }
        for name in tun
            .include_interface
            .iter()
            .chain(tun.exclude_interface.iter())
        {
            if !is_valid_linux_interface_name(name) {
                return Err(ConfigError::Invalid(format!(
                    "tun capture interface `{name}` is not a valid Linux interface name (1-15 characters: letters, digits, `_`, `-`, `.`)"
                )));
            }
        }
        validate_forwarded_scope(tun, &config.ebpf)?;
        if let Some(stack) = tun
            .stack
            .as_deref()
            .filter(|stack| !stack.trim().is_empty())
        {
            warnings.push(format!(
                "tun.stack `{stack}` is ignored; the Linux hybrid datapath uses a raw L3 TUN device"
            ));
        }
        if (tun.auto_route == Some(false) || tun.auto_redirect == Some(false))
            && tun.mtu.is_some_and(|mtu| mtu < 1280)
        {
            return Err(ConfigError::Invalid(
                "TCP-over-TUN requires tun.mtu of at least 1280".into(),
            ));
        }
        if tun.auto_route == Some(false) {
            warnings.push("tun.auto-route=false requires operator-managed routes into the TUN and a bypass for outbound mark 0x4 [tun-manual-routing]".into());
        }
        let mut requests_dns = false;
        for entry in &tun.dns_hijack {
            match dns_hijack_entry(entry) {
                Some((_, 53)) => requests_dns = true,
                Some(_) => warnings.push(format!(
                    "tun.dns-hijack entry `{entry}` is ignored; capture supports port 53"
                )),
                None => warnings.push(format!(
                    "tun.dns-hijack entry `{entry}` is ignored; expected any:53, udp://any:53, or tcp://any:53"
                )),
            }
        }
        if requests_dns && !config.dns.enable {
            warnings.push(
                "tun.dns-hijack requires dns.enable; forwarded DNS hijack is disabled".to_string(),
            );
        }
    }
    validate_ebpf(config, warnings)?;

    if config.find_process_mode == Some(FindProcessMode::Off)
        && config.rules.iter().any(rule_uses_process_metadata)
    {
        warnings.push(
            "PROCESS-NAME, PROCESS-PATH, and UID rules are disabled by find-process-mode = \"off\" and will not match"
                .to_string(),
        );
    }
    if config
        .inbounds
        .iter()
        .any(|inbound| inbound.transparent && inbound.block_quic)
        && config.outbounds.values().any(
            |outbound| matches!(outbound, Outbound::Hysteria2(settings) if settings.uses_server_port(443)),
        )
    {
        return Err(ConfigError::Invalid(
            "Hysteria2 uses UDP/443; set block_quic = false in the transparent inbound".to_string(),
        ));
    }
    if config.mode == Mode::Global
        && !config
            .outbounds
            .keys()
            .any(|name| !name.eq_ignore_ascii_case(DIRECT) && !name.eq_ignore_ascii_case(REJECT))
    {
        warnings.push(
            "mode is `global` but no proxy outbound is configured; DIRECT will be used".to_string(),
        );
    }

    Ok(())
}

/// Imported TUN route filters outside the shared schema also affect which
/// traffic enters the VPN. An active filter cannot be approximated by a warning.
pub(crate) fn vpn_route_key(key: &str) -> bool {
    let key = key.replace('_', "-");
    let key = key
        .strip_prefix("inet4-")
        .or_else(|| key.strip_prefix("inet6-"))
        .unwrap_or(&key);
    matches!(
        key,
        "route-address"
            | "route-address-set"
            | "route-exclude-address"
            | "route-exclude-address-set"
    )
}

// The LAN classifier runs before forwarded scope checks. Socket delivery and
// local TCP selection already follow their own capture gates.
fn validate_forwarded_scope(
    tun: &crate::TunConfig,
    ebpf: &crate::EbpfConfig,
) -> Result<bool, ConfigError> {
    let scoped = ebpf.attachment_requested()
        && (!tun.route_address.is_empty()
            || !tun.include_interface.is_empty()
            || !tun.exclude_interface.is_empty()
            || !tun.include_mac_address.is_empty()
            || !tun.exclude_mac_address.is_empty());
    if scoped && ebpf.require {
        return Err(ConfigError::Invalid(
            "required forwarded eBPF classification cannot enforce TUN route, interface or MAC scopes [ebpf-tun-scope]".into(),
        ));
    }
    Ok(scoped)
}

fn validate_ebpf(config: &Config, warnings: &mut Vec<String>) -> Result<(), ConfigError> {
    let ebpf = &config.ebpf;
    if ebpf.max_rules == 0 {
        return Err(ConfigError::Invalid(
            "ebpf.max_rules must be greater than zero".to_string(),
        ));
    }
    if ebpf.max_rules > EBPF_MAX_RULES_HARD {
        return Err(ConfigError::Invalid(format!(
            "ebpf.max_rules {} exceeds the hard limit of {EBPF_MAX_RULES_HARD}",
            ebpf.max_rules
        )));
    }
    if ebpf.enable && ebpf.require && !ebpf.any_attachment_requested() {
        return Err(ConfigError::Invalid(
            "ebpf.require is true but ebpf.interfaces is empty and ebpf.local_tcp is false and ebpf.udp_socket is false and ebpf.tcp_socket is false; list an ingress interface, enable ebpf.local_tcp, enable ebpf.udp_socket, or enable ebpf.tcp_socket"
                .to_string(),
        ));
    }
    if ebpf.udp_socket_requested() && !config.tun.as_ref().is_some_and(|tun| tun.enable) {
        return Err(ConfigError::Invalid(
            "ebpf.udp_socket requires tun.enable = true as the transparent capture switch; enable tun or disable ebpf.udp_socket [ebpf-udp-socket-tun]"
                .to_string(),
        ));
    }
    if ebpf.tcp_socket_requested() && !config.tun.as_ref().is_some_and(|tun| tun.enable) {
        return Err(ConfigError::Invalid(
            "ebpf.tcp_socket requires tun.enable = true as the transparent capture switch; enable tun or disable ebpf.tcp_socket [ebpf-tcp-socket-tun]"
                .to_string(),
        ));
    }

    let tun_device = config.tun.as_ref().and_then(|tun| tun.device.as_deref());
    let mut seen = BTreeSet::new();
    for interface in &ebpf.interfaces {
        if !is_valid_linux_interface_name(interface) {
            return Err(ConfigError::Invalid(format!(
                "ebpf.interfaces entry `{interface}` is not a valid Linux interface name (1-15 characters: letters, digits, `_`, `-`, `.`)"
            )));
        }
        if interface == "lo" {
            return Err(ConfigError::Invalid(
                "ebpf.interfaces must not include `lo`; loopback traffic uses the userspace path"
                    .to_string(),
            ));
        }
        if tun_device == Some(interface.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "ebpf.interfaces must not include the configured TUN device `{interface}`"
            )));
        }
        if !seen.insert(interface.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "ebpf.interfaces contains duplicate interface `{interface}`"
            )));
        }
    }

    if !ebpf.enable {
        if !ebpf.interfaces.is_empty() {
            warnings.push(
                "ebpf.interfaces is set but ebpf.enable is false; the interface list is inert"
                    .to_string(),
            );
        }
        if ebpf.local_tcp {
            warnings.push(
                "ebpf.local_tcp is set but ebpf.enable is false; local-output admission is inert"
                    .to_string(),
            );
        }
        if ebpf.udp_socket {
            warnings.push(
                "ebpf.udp_socket is set but ebpf.enable is false; socket-based UDP delivery is inert"
                    .to_string(),
            );
        }
        if ebpf.tcp_socket {
            warnings.push(
                "ebpf.tcp_socket is set but ebpf.enable is false; socket-based TCP delivery is inert"
                    .to_string(),
            );
        }
        if ebpf.require {
            warnings.push(
                "ebpf.require is true but ebpf.enable is false; the requirement is inert"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn is_valid_linux_interface_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() <= 15
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn validate_tun_device(device: &str) -> Result<(), ConfigError> {
    if is_valid_linux_interface_name(device) {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!(
            "tun.device `{device}` is not a valid Linux interface name (1-15 characters: letters, digits, `_`, `-`, `.`)"
        )))
    }
}

fn rule_uses_process_metadata(rule: &xudao_rules::Rule) -> bool {
    match rule {
        xudao_rules::Rule::ProcessName { .. }
        | xudao_rules::Rule::ProcessPath { .. }
        | xudao_rules::Rule::ProcessNameWildcard { .. }
        | xudao_rules::Rule::ProcessPathWildcard { .. }
        | xudao_rules::Rule::ProcessNameRegex { .. }
        | xudao_rules::Rule::ProcessPathRegex { .. }
        | xudao_rules::Rule::Uid { .. } => true,
        xudao_rules::Rule::And { rules, .. }
        | xudao_rules::Rule::Or { rules, .. }
        | xudao_rules::Rule::Not { rules, .. } => rules.iter().any(rule_uses_process_metadata),
        _ => false,
    }
}

#[derive(Default)]
pub(crate) struct RouteNames {
    outbounds: BTreeSet<String>,
    // Insertion positions index the group slice built in validate_groups.
    groups: IndexSet<String>,
}

impl RouteNames {
    pub(crate) fn new(outbounds: &BTreeMap<String, Outbound>) -> Result<Self, ConfigError> {
        let mut names = Self::default();
        for (name, outbound) in outbounds {
            if !names.outbounds.insert(name.to_ascii_lowercase()) {
                return Err(ConfigError::Invalid(format!(
                    "outbound name `{name}` collides with another name ignoring case"
                )));
            }
            let reserved = name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT);
            if reserved
                && !matches!(
                    outbound,
                    crate::model::Outbound::Direct | crate::model::Outbound::Reject
                )
            {
                return Err(ConfigError::Invalid(format!(
                    "outbound name `{name}` is reserved"
                )));
            }
        }

        Ok(names)
    }

    pub(crate) fn add_group(&mut self, name: &str) -> Result<(), ConfigError> {
        if name.eq_ignore_ascii_case(DIRECT) || name.eq_ignore_ascii_case(REJECT) {
            return Err(ConfigError::Invalid(format!(
                "proxy group name `{name}` is reserved"
            )));
        }
        let key = name.to_ascii_lowercase();
        if self.outbounds.contains(&key) {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` collides with an outbound name"
            )));
        }
        if !self.groups.insert(key) {
            return Err(ConfigError::Invalid(format!(
                "duplicate proxy group name `{name}`"
            )));
        }
        Ok(())
    }
}

fn is_rule_target(config: &Config, name: &str) -> bool {
    config.resolve_outbound(name).is_some() || find_group(config, name).is_some()
}

/// The engine synthesizes GLOBAL as a runtime selector unless a configured
/// outbound, group or group member uses that name case-insensitively, or a
/// pending DNS group keeps the bootstrap table incomplete.
pub(crate) fn explicit_global(config: &Config) -> bool {
    config
        .groups
        .keys()
        .chain(config.outbounds.keys())
        .chain(config.groups.values().flat_map(|group| &group.members))
        .any(|name| name.eq_ignore_ascii_case("GLOBAL"))
}

pub(crate) fn implicit_global_available(config: &Config) -> bool {
    !config.startup_pending_dns_groups.contains("global") && !explicit_global(config)
}

/// Rule targets may name the implicit runtime selector. Group membership,
/// strict fallbacks and download selectors keep using [`is_rule_target`].
pub(crate) fn is_rule_route_target(config: &Config, name: &str, implicit_global: bool) -> bool {
    // The reference only synthesizes the literal uppercase selector for rules.
    (implicit_global && name == "GLOBAL") || is_rule_target(config, name)
}

impl Config {
    /// Resolve conflicts before compiling a kernel plan or comparing live topology.
    /// File loads and programmatic snapshots must select the same capture paths.
    pub fn normalize_tun_ebpf(&mut self) -> Result<Option<&'static str>, ConfigError> {
        let Some(tun) = self.tun.as_ref().filter(|tun| tun.enable) else {
            return Ok(None);
        };
        let ebpf = &mut self.ebpf;
        let scoped = validate_forwarded_scope(tun, ebpf)?;
        // Only manual routing can keep a separate local TCP listener for misses.
        let manual = tun.auto_route == Some(false);
        if (manual || tun.auto_redirect == Some(false))
            && (ebpf.attachment_requested()
                || ebpf.tcp_socket_requested()
                || ebpf.udp_socket_requested()
                || (!manual && ebpf.local_tcp_requested()))
        {
            if ebpf.require {
                return Err(ConfigError::Invalid(
                    "required eBPF capture conflicts with TCP-over-TUN routing [ebpf-tun-routing]"
                        .into(),
                ));
            }
            ebpf.interfaces.clear();
            ebpf.tcp_socket = false;
            ebpf.udp_socket = false;
            if !manual {
                ebpf.local_tcp = false;
            }
            return Ok(Some(
                "incompatible eBPF capture paths disabled for TCP-over-TUN routing [ebpf-tun-routing]",
            ));
        }
        if scoped {
            ebpf.interfaces.clear();
            return Ok(Some(
                "forwarded eBPF classification disabled to enforce TUN capture scopes [ebpf-tun-scope]",
            ));
        }
        Ok(None)
    }

    /// Validate strict mode and domain routing targets after provider and group expansion.
    pub fn validate_routing(&self) -> Result<(), ConfigError> {
        let routing = &self.routing;
        if routing.strict && routing.unknown_domain.is_none() {
            return Err(ConfigError::Invalid(
                "routing.strict requires routing.unknown_domain [routing-strict]".into(),
            ));
        }
        if !cfg!(target_os = "linux") && !routing.block_udp_443_domains.is_empty() {
            return Err(ConfigError::Unsupported(
                "routing.block_udp_443_domains is only supported on Linux [routing-unsupported]"
                    .into(),
            ));
        }
        if routing.block_udp_443_domains.len() > MAX_BLOCK_UDP_443_DOMAINS {
            return Err(ConfigError::Invalid(format!(
                "routing.block_udp_443_domains accepts at most \
                 {MAX_BLOCK_UDP_443_DOMAINS} exact names [routing-block-udp]"
            )));
        }
        for (index, raw) in routing.block_udp_443_domains.iter().enumerate() {
            validate_exact_site_name(raw).map_err(|reason| {
                ConfigError::Invalid(format!(
                    "routing.block_udp_443_domains[{index}] {reason} [routing-block-udp]"
                ))
            })?;
        }
        for (key, target) in [
            ("unknown_domain", &routing.unknown_domain),
            ("ambiguous_domain", &routing.ambiguous_domain),
            ("conflicting_metadata", &routing.conflicting_metadata),
        ] {
            if let Some(target) = target
                && (target.trim().is_empty() || !is_rule_target(self, target))
            {
                return Err(ConfigError::Invalid(format!(
                    "routing.{key} must name a configured outbound or group [routing-target]"
                )));
            }
        }
        Ok(())
    }
}

/// Validate one exact site name for `routing.block_udp_443_domains`.
///
/// Only an ASCII DNS hostname is accepted. One trailing root dot and ASCII
/// case are normalized by the matcher; wildcards, suffixes, IP literals, ports,
/// URIs and empty labels are rejected here.
fn validate_exact_site_name(raw: &str) -> Result<(), &'static str> {
    if raw.len() > 254 {
        return Err("must be at most 253 bytes plus at most one trailing dot");
    }
    if raw.trim() != raw {
        return Err("must not have leading or trailing whitespace");
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() {
        return Err("must be a non-empty exact DNS name");
    }
    if name.len() > 253 {
        return Err("must be at most 253 bytes plus at most one trailing dot");
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err("must not be an IP address");
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err("must not contain empty labels");
        }
        if label.len() > 63 {
            return Err("has a label longer than 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("labels must not start or end with `-`");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("must contain only ASCII letters, digits, `-` and `.`");
        }
    }
    Ok(())
}

fn validate_policy_targets(config: &Config, names: RouteNames) -> Result<(), ConfigError> {
    if config.policies.is_empty() {
        return Ok(());
    }
    // Reuse the composed route index, excluding aliases by outbound type. Core
    // resolves group choices against the saved snapshot at isolated launch.
    let mut proxies = names.outbounds;
    for (name, outbound) in &config.outbounds {
        if matches!(outbound, Outbound::Direct | Outbound::Reject) {
            proxies.remove(&name.to_ascii_lowercase());
        }
    }
    for policy in config.policies.values() {
        for path in &policy.allowed_paths {
            let key = path.to_ascii_lowercase();
            if !proxies.contains(&key) && !names.groups.contains(&key) {
                return Err(ConfigError::Invalid(
                    "policy allowed_paths must name configured proxies or groups [policy-path]"
                        .into(),
                ));
            }
        }
        for leaf in policy.regions.keys().chain(policy.costs.keys()) {
            if !proxies.contains(&leaf.to_ascii_lowercase()) {
                return Err(ConfigError::Invalid(
                    "policy regions and costs must name configured proxy leaves [policy-metadata]"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_groups(config: &Config, names: &mut RouteNames) -> Result<(), ConfigError> {
    let provider_nodes: BTreeSet<_> = config
        .proxy_providers
        .values()
        .flat_map(|provider| provider.nodes.iter().map(|name| name.to_ascii_lowercase()))
        .collect();
    let mut groups = Vec::with_capacity(config.groups.len());
    for (name, group) in &config.groups {
        names.add_group(name)?;
        groups.push((name.as_str(), group));
        if group.members.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` has no members"
            )));
        }
        if let Some(fallback) = &group.empty_fallback {
            let key = fallback.to_ascii_lowercase();
            if !names.outbounds.contains(&key) || provider_nodes.contains(&key) {
                return Err(ConfigError::Invalid(format!(
                    "proxy group `{name}` empty-fallback `{fallback}` must name a concrete configured outbound [provider-empty-fallback]"
                )));
            }
        }
        if group.interval_secs == Some(0) {
            return Err(ConfigError::Invalid(format!(
                "proxy group `{name}` interval must be greater than zero"
            )));
        }
        if group.kind != GroupKind::Select
            && let Some(url) = &group.url
        {
            let url = url.trim();
            if !(url.starts_with("http://")
                || url.starts_with("https://")
                || url.starts_with("HTTP://")
                || url.starts_with("HTTPS://"))
            {
                return Err(ConfigError::Invalid(format!(
                    "proxy group `{name}` health check URL must use http:// or https://"
                )));
            }
        }
    }

    validate_group_members(&groups, names)
}

fn validate_group_members(
    groups: &[(&str, &ProxyGroup)],
    names: &RouteNames,
) -> Result<(), ConfigError> {
    #[derive(Clone, Copy)]
    enum Visit {
        Unseen,
        Active,
        Complete,
    }

    // Resume each parent at its next member to preserve DFS error order. Only
    // active groups occupy the stack, and completed subgraphs are shared by all roots.
    let mut visits = vec![Visit::Unseen; groups.len()];
    let mut stack = Vec::new();
    for (root, (_, group)) in groups.iter().enumerate() {
        if matches!(visits[root], Visit::Complete) {
            continue;
        }
        visits[root] = Visit::Active;
        stack.push((root, group.members.iter()));
        while let Some((current, members)) = stack.last_mut() {
            let Some(member) = members.next() else {
                visits[*current] = Visit::Complete;
                stack.pop();
                continue;
            };
            let key = member.to_ascii_lowercase();
            if names.outbounds.contains(&key) {
                continue;
            }
            let Some(child) = names.groups.get_index_of(&key) else {
                let (canonical, _) = groups[*current];
                return Err(ConfigError::Invalid(format!(
                    "proxy group `{canonical}` references unknown member `{member}`"
                )));
            };
            let (canonical, group) = groups[child];
            match visits[child] {
                Visit::Complete => continue,
                Visit::Active => {
                    return Err(ConfigError::Invalid(format!(
                        "proxy group cycle involving `{canonical}`"
                    )));
                }
                Visit::Unseen => {
                    visits[child] = Visit::Active;
                    stack.push((child, group.members.iter()));
                }
            }
        }
    }
    Ok(())
}

fn find_group<'a>(config: &'a Config, name: &str) -> Option<(&'a str, &'a ProxyGroup)> {
    config
        .groups
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(key, group)| (key.as_str(), group))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOML_CONFIG: &str = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "DIRECT"
"#;

    const YAML_CONFIG: &str = r#"
mixed-port: 7890
rules:
  - MATCH,DIRECT
"#;

    #[test]
    fn parses_both_frontends() {
        let toml_config = parse_native(TOML_CONFIG).expect("toml");
        let yaml_config = parse_mihomo(YAML_CONFIG).expect("yaml");
        assert_eq!(toml_config.config.inbounds.len(), 1);
        assert_eq!(yaml_config.config.inbounds.len(), 1);
    }

    #[test]
    fn both_frontends_preserve_group_declaration_order() {
        let native = parse_native(
            r#"
version = 1
inbounds.mixed.listen = '127.0.0.1:7890'
[proxy-groups.Zippy]
type = 'url-test'
proxies = ['REJECT', 'DIRECT']
hidden = true
[proxy-groups.GLOBAL]
type = 'select'
proxies = ['Zippy', 'Backup']
hidden = true
[proxy-groups.Backup]
type = 'fallback'
proxies = ['DIRECT', 'REJECT']
"#,
        )
        .expect("native groups");
        let mihomo = parse_mihomo(
            r#"
mixed-port: 7890
proxy-groups:
  - {name: Zippy, type: url-test, proxies: [REJECT, DIRECT], hidden: true}
  - {name: GLOBAL, type: select, proxies: [Zippy, Backup], hidden: true}
  - {name: Backup, type: fallback, proxies: [DIRECT, REJECT]}
"#,
        )
        .expect("mihomo groups");
        for config in [native.config, mihomo.config] {
            assert_eq!(config.group_order, ["Zippy", "GLOBAL", "Backup"]);
            assert_eq!(
                config.groups.keys().next().map(String::as_str),
                Some("Backup")
            );
            assert_eq!(config.groups["GLOBAL"].members, ["Zippy", "Backup"]);
            assert_eq!(config.groups["Zippy"].members, ["REJECT", "DIRECT"]);
            assert!(config.groups["Zippy"].hidden);
            assert!(config.groups["GLOBAL"].hidden);
            assert!(!config.groups["Backup"].hidden);
        }
        assert!(Config::default().group_order.is_empty());
        assert!(
            parse_native(
                "version = 1\ninbounds.mixed.listen = '127.0.0.1:7890'\n[proxy-groups.bad]\ntype = 'select'\nproxies = ['DIRECT']\nhidden = 'yes'\n[[rules]]\ntype = 'match'\ntarget = 'bad'\n"
            )
            .is_err()
        );
        assert!(
            parse_mihomo(
                "mixed-port: 7890\nproxy-groups: [{name: bad, type: select, proxies: [DIRECT], hidden: 'yes'}]\nrules: ['MATCH,bad']\n"
            )
            .is_err()
        );
    }

    #[test]
    fn validates_repeated_diamonds_and_a_long_acyclic_chain() {
        let mut config = Config::default();
        let mut add = |name: String, members| {
            let group = ProxyGroup::new(&name, GroupKind::Select, members);
            config.groups.insert(name, group);
        };
        for i in 0..10 {
            add(
                format!("Branch{i}"),
                vec![format!("left{i}"), format!("RIGHT{i}")],
            );
            for side in ["Left", "Right"] {
                add(format!("{side}{i}"), vec![format!("branch{}", i + 1)]);
            }
        }
        add("Branch10".into(), vec!["direct".into()]);

        for i in 0..512 {
            add(format!("Chain{i:03}"), vec![format!("chain{:03}", i + 1)]);
        }
        add("Chain512".into(), vec!["reject".into()]);

        let mut names = RouteNames::new(&config.outbounds).unwrap();
        validate_groups(&config, &mut names).expect("valid groups without a policy depth limit");
    }

    #[test]
    fn group_errors_preserve_depth_first_order_and_original_spelling() {
        for (member, expected) in [
            ("TyPo", "proxy group `Sub` references unknown member `TyPo`"),
            ("sUb", "proxy group cycle involving `Sub`"),
            ("ROOT", "proxy group cycle involving `Root`"),
        ] {
            let text = format!(
                r#"{TOML_CONFIG}
[proxy-groups.Done]
type = 'select'
proxies = ['DIRECT']
[proxy-groups.Root]
type = 'select'
proxies = ['done', 'sub', 'later-missing']
[proxy-groups.Sub]
type = 'select'
proxies = ['DONE', '{member}']
"#
            );
            let error = parse_native(&text).expect_err("invalid nested member");
            assert_eq!(error.to_string(), format!("invalid config: {expected}"));
        }
    }

    #[test]
    fn routing_is_opt_in_and_mihomo_keeps_its_unknown_key_warning() {
        let defaults = crate::RoutingConfig::default();
        assert_eq!(Config::default().routing, defaults);
        assert_eq!(parse_native(TOML_CONFIG).unwrap().config.routing, defaults);
        assert_eq!(parse_mihomo(YAML_CONFIG).unwrap().config.routing, defaults);
        let yaml = format!("{YAML_CONFIG}routing: {{strict: true, unknown_domain: REJECT}}");
        let loaded = parse_mihomo(&yaml).expect("unsupported YAML key");
        assert_eq!(loaded.config.routing, defaults);
        assert_eq!(
            loaded.warnings,
            ["top-level mihomo config has unsupported keys: routing"]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_routing_accepts_rule_targets_without_a_file_path() {
        let loaded = parse_native(&format!(
            "{TOML_CONFIG}\n[outbounds.Exit]\ntype = 'direct'\n\
             [proxy-groups.Pool]\ntype = 'select'\nproxies = ['Exit']\n\
             [routing]\nstrict = true\nunknown_domain = 'reject'\n\
             ambiguous_domain = 'EXIT'\nconflicting_metadata = 'pool'\n\
             block_udp_443_domains = ['Example.ORG.']"
        ))
        .expect("routing targets");
        assert!(loaded.warnings.is_empty());
        assert_eq!(
            loaded.config.routing,
            crate::RoutingConfig {
                strict: true,
                unknown_domain: Some("reject".into()),
                ambiguous_domain: Some("EXIT".into()),
                conflicting_metadata: Some("pool".into()),
                block_udp_443_domains: vec!["Example.ORG.".into()],
            }
        );
        let loaded = parse_native(&format!(
            "{TOML_CONFIG}[routing]\nambiguous_domain = 'DIRECT'"
        ))
        .expect("standalone ambiguous target");
        let routing = loaded.config.routing;
        assert!(!routing.strict && routing.unknown_domain.is_none());
        assert_eq!(routing.ambiguous_domain.as_deref(), Some("DIRECT"));
        assert!(routing.conflicting_metadata.is_none());
        assert!(routing.block_udp_443_domains.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_routing_rejects_invalid_settings() {
        for field in ["unknown_domain", "ambiguous_domain", "conflicting_metadata"] {
            for target in ["", "  ", "missing"] {
                let text = format!("{TOML_CONFIG}[routing]\n{field} = '{target}'");
                let error = parse_native(&text).expect_err("invalid target").to_string();
                assert!(
                    error.contains(field) && error.contains("[routing-target]"),
                    "{error}"
                );
            }
        }
        let text = format!("{TOML_CONFIG}[routing]\nstrict = true\nambiguous_domain = 'DIRECT'");
        let error = parse_native(&text).expect_err("missing unknown_domain");
        assert!(error.to_string().contains("[routing-strict]"));
        for setting in [
            "routing.strcit = true",
            "routing.strict = 'false'",
            "routing.unknown_domain = 1",
            "routing = []",
            "routing = [true, 'DIRECT']",
        ] {
            let text = format!("{setting}\n{TOML_CONFIG}");
            assert!(
                matches!(parse_native(&text), Err(ConfigError::Toml(_))),
                "{setting}"
            );
        }
        for value in [
            "",
            " ",
            " example.org",
            "example.org ",
            "*.example.org",
            "+.example.org",
            ".example.org",
            "example.org..",
            "1.2.3.4",
            "example.org:443",
            "https://example.org",
            "-example.org",
            "example-.org",
            "exa mple.org",
            "exämple.org",
        ] {
            let text = format!("{TOML_CONFIG}[routing]\nblock_udp_443_domains = ['{value}']");
            let error = parse_native(&text)
                .expect_err("invalid blocked domain")
                .to_string();
            assert!(error.contains("[routing-block-udp]"), "{value}: {error}");
        }
        let long_label = format!("{}.test", "a".repeat(64));
        let overlong = format!("{}.test", "a".repeat(250));
        let many = (0..65)
            .map(|index| format!("'s{index}.test'"))
            .collect::<Vec<_>>()
            .join(", ");
        for body in [
            format!("block_udp_443_domains = ['{long_label}']"),
            format!("block_udp_443_domains = ['{overlong}']"),
            format!("block_udp_443_domains = [{many}]"),
        ] {
            let text = format!("{TOML_CONFIG}[routing]\n{body}");
            let error = parse_native(&text)
                .expect_err("invalid blocked domain list")
                .to_string();
            assert!(error.contains("[routing-block-udp]"), "{body}: {error}");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn native_routing_is_rejected_outside_linux() {
        let error = parse_native(&format!("{TOML_CONFIG}[routing]")).expect_err("Linux only");
        assert!(error.to_string().contains("[routing-unsupported]"));
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn private_vpn_profiles_reject_even_empty_native_routing_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(dir.path().join("mihomo.yaml"), YAML_CONFIG).unwrap();
        for text in [
            format!("{TOML_CONFIG}[routing]"),
            "version = 1\ninclude = 'mihomo.yaml'\n[routing]\nstrict = false".into(),
        ] {
            std::fs::write(&path, text).unwrap();
            let error =
                load_private_config(&path, Arc::new(|path| std::fs::File::open(path)), |_, _| {
                    Ok(())
                })
                .expect_err("VPN profiles do not support routing");
            assert!(error.to_string().contains("[routing-unsupported]"));
        }
    }

    #[test]
    fn dns_protection_is_opt_in_and_does_not_add_resolvers() {
        let defaults = Config::default().dns;
        assert!(!defaults.strict && !defaults.respect_rules);
        for result in [
            parse_native(TOML_CONFIG),
            parse_mihomo(YAML_CONFIG),
            parse_native(&format!("{TOML_CONFIG}[dns]\nenable = true")),
            parse_mihomo(&format!("{YAML_CONFIG}dns: {{}}")),
        ] {
            let dns = result.expect("omitted DNS flags").config.dns;
            assert!(!dns.strict && !dns.respect_rules);
        }
        for result in [
            parse_native(&format!(
                "{TOML_CONFIG}[dns]\nenable = true\nstrict = true\nrespect_rules = true"
            )),
            parse_native(&format!(
                "{TOML_CONFIG}[dns]\nenable = true\nstrict = true\nrespect-rules = true"
            )),
            parse_mihomo(&format!(
                "{YAML_CONFIG}dns: {{strict: true, respect-rules: true}}"
            )),
        ] {
            let dns = result.expect("strict DNS").config.dns;
            assert!(dns.enable && dns.strict && dns.respect_rules);
            assert!(dns.nameservers.is_empty() && dns.fallback.is_empty());
            assert!(dns.default_nameservers.is_empty() && dns.proxy_server_nameservers.is_empty());
            assert!(dns.direct_nameservers.is_empty());
        }
    }

    #[test]
    fn strict_dns_requires_enabled_dns() {
        for result in [
            parse_native(&format!("{TOML_CONFIG}[dns]\nstrict = true")),
            parse_native(&format!(
                "{TOML_CONFIG}[dns]\nenable = false\nstrict = true"
            )),
            parse_mihomo(&format!(
                "{YAML_CONFIG}dns: {{enable: false, strict: true}}"
            )),
        ] {
            let error = result.expect_err("strict DNS must not be disabled");
            assert!(
                error.to_string().contains("[dns-strict-disabled]"),
                "{error}"
            );
        }
    }

    #[test]
    fn dns_protection_requires_boolean_values() {
        for key in ["strict", "respect_rules", "respect-rules"] {
            for value in ["'true'", "1", "[]", "{}"] {
                parse_native(&format!(
                    "{TOML_CONFIG}[dns]\nenable = true\n{key} = {value}"
                ))
                .expect_err(key);
            }
        }
        for key in ["enable", "strict", "respect-rules"] {
            for value in ["'true'", "1", "[]", "{}", "null", "~", ""] {
                parse_mihomo(&format!("{YAML_CONFIG}dns:\n  {key}: {value}\n")).expect_err(key);
            }
        }
    }

    #[test]
    fn native_dns_infrastructure_and_filters_match_mihomo() {
        let yaml = parse_mihomo(&format!(
            r#"{YAML_CONFIG}dns:
  strict: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  default-nameserver: ['192.0.2.1', '2001:db8::1']
  proxy-server-nameserver: ['udp://192.0.2.2:53#DIRECT']
  direct-nameserver: ['system#proxy']
  fake-ip-filter: ['+.internal.test', '*.lan']
  fake-ip-filter-mode: whitelist
"#
        ))
        .expect("mihomo DNS");
        let fields = r#"default_nameservers = ['192.0.2.1', '2001:db8::1']
proxy_server_nameservers = ['udp://192.0.2.2:53#DIRECT']
direct_nameservers = ['system#proxy']
fake_ip_filter = ['+.internal.test', '*.lan']
fake_ip_filter_mode = 'WHITELIST'
"#;
        for fields in [
            fields.to_owned(),
            fields.replace("nameservers", "nameserver"),
        ] {
            for settings in [&fields, &fields.replace('_', "-")] {
                let loaded = parse_native(&format!(
                    "{TOML_CONFIG}[dns]\nenable = true\nstrict = true\nlisten = '127.0.0.1:1053'\nmode = 'fake-ip'\n{settings}"
                )).expect("native DNS");
                assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
                assert_eq!(loaded.config.dns.cache_max_size, 8192, "{settings}");
                let mut expected = yaml.config.dns.clone();
                // YAML defaults to mihomo's 4096 entries; native keeps 8192.
                expected.cache_max_size = loaded.config.dns.cache_max_size;
                assert_eq!(loaded.config.dns, expected, "{settings}");
            }
        }
    }

    #[test]
    fn dns_infrastructure_and_filters_reject_invalid_values() {
        for key in [
            "default_nameservers",
            "proxy_server_nameservers",
            "direct_nameservers",
        ] {
            let error = parse_native(&format!(
                "{TOML_CONFIG}[dns]\n{key} = ['bad://private-value']"
            ))
            .expect_err(key)
            .to_string();
            assert!(
                error.contains(key) && !error.contains("private-value"),
                "{error}"
            );
        }
        for setting in [
            "default-nameserver = '192.0.2.1'",
            "proxy_server_nameservers = [false]",
            "direct_nameservers = {}",
            "fake_ip_filter = '*.lan'",
            "fake-ip-filter = [1]",
            "fake_ip_filter_mode = 'typo'",
            "fake-ip-filter-mode = false",
            "default_nameservers = []\ndefault-nameserver = []",
        ] {
            parse_native(&format!("{TOML_CONFIG}[dns]\n{setting}")).expect_err(setting);
        }
        for setting in [
            "fake-ip-filter-mode: typo",
            "fake-ip-filter-mode: null",
            "fake-ip-filter-mode: [whitelist]",
            "fake-ip-filter: [false]",
            "fake-ip-filter: null",
            "default-nameserver: '192.0.2.1'",
            "proxy-server-nameserver: [null]",
            "direct-nameserver: [1]",
        ] {
            parse_mihomo(&format!("{YAML_CONFIG}dns:\n  {setting}\n")).expect_err(setting);
        }
    }

    #[test]
    fn max_tcp_connections_is_optional_and_accepts_both_bounds_without_warnings() {
        assert_eq!(Config::default().max_tcp_connections, None);
        for result in [parse_native(TOML_CONFIG), parse_mihomo(YAML_CONFIG)] {
            assert_eq!(
                result.expect("omitted limit").config.max_tcp_connections,
                None
            );
        }
        for limit in [1, 65_536] {
            for loaded in [
                parse_native(&format!(
                    "{TOML_CONFIG}\n[general]\nmax_tcp_connections = {limit}"
                )),
                parse_native(&format!(
                    "{TOML_CONFIG}\n[general]\nmax-tcp-connections = {limit}"
                )),
                parse_mihomo(&format!("{YAML_CONFIG}\nmax-tcp-connections: {limit}")),
            ] {
                let loaded = loaded.expect("valid TCP admission limit");
                assert_eq!(loaded.config.max_tcp_connections, Some(limit));
                assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
            }
        }
    }

    #[test]
    fn max_tcp_connections_requires_an_integer_in_range() {
        for value in [
            "0",
            "65537",
            "-1",
            "1.0",
            "1e3",
            "'1'",
            "true",
            "null",
            "18446744073709551616",
        ] {
            for result in [
                parse_native(&format!(
                    "{TOML_CONFIG}\n[general]\nmax_tcp_connections = {value}"
                )),
                parse_mihomo(&format!("{YAML_CONFIG}\nmax-tcp-connections: {value}")),
            ] {
                let error = result.expect_err(value);
                if matches!(value, "0" | "65537") {
                    assert!(
                        error.to_string().contains("[max-tcp-connections]"),
                        "{error}"
                    );
                }
            }
        }
        for null in ["", "~"] {
            assert!(parse_mihomo(&format!("{YAML_CONFIG}\nmax-tcp-connections: {null}")).is_err());
        }
    }

    #[test]
    fn adaptive_quic_is_opt_in_and_accepts_both_toml_spellings() {
        assert!(!Config::default().adaptive_quic);
        for result in [parse_native(TOML_CONFIG), parse_mihomo(YAML_CONFIG)] {
            let loaded = result.expect("omitted adaptive QUIC");
            assert!(!loaded.config.adaptive_quic);
            assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        }
        for loaded in [
            parse_native(&format!("{TOML_CONFIG}[general]\nadaptive_quic = true")),
            parse_native(&format!("{TOML_CONFIG}[general]\nadaptive-quic = true")),
            parse_mihomo(&format!("{YAML_CONFIG}adaptive-quic: true")),
        ] {
            let loaded = loaded.expect("enabled adaptive QUIC");
            assert!(loaded.config.adaptive_quic);
            assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        }
        for loaded in [
            parse_native(&format!("{TOML_CONFIG}[general]\nadaptive_quic = false")),
            parse_native(&format!("{TOML_CONFIG}[general]\nadaptive-quic = false")),
            parse_mihomo(&format!("{YAML_CONFIG}adaptive-quic: false")),
        ] {
            let loaded = loaded.expect("disabled adaptive QUIC");
            assert!(!loaded.config.adaptive_quic);
            assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        }
    }

    #[test]
    fn adaptive_quic_rejects_malformed_values_in_both_formats() {
        for key in ["adaptive_quic", "adaptive-quic"] {
            for value in ["'true'", "1", "[]", "{}"] {
                parse_native(&format!("{TOML_CONFIG}[general]\n{key} = {value}")).expect_err(key);
            }
        }
        for value in ["'true'", "1", "[]", "{}", "null", "~", ""] {
            parse_mihomo(&format!("{YAML_CONFIG}adaptive-quic: {value}")).expect_err(value);
        }
    }

    #[test]
    fn include_applies_overrides_and_reloads_adaptive_quic() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            directory.path().join("profile.yaml"),
            "adaptive-quic: true\nrules: ['MATCH,DIRECT']\n",
        )
        .expect("write YAML");
        let include =
            "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7890'\n";
        std::fs::write(&path, include).expect("write TOML");
        // Omitting the setting inherits the included value, and a reload re-reads it.
        for _ in 0..2 {
            assert!(
                load_from_path(&path)
                    .expect("inherited adaptive QUIC")
                    .config
                    .adaptive_quic
            );
        }
        // An explicit `false`, under either TOML spelling, wins over the include.
        for key in ["adaptive_quic", "adaptive-quic"] {
            std::fs::write(&path, format!("{include}[general]\n{key} = false\n"))
                .expect("write TOML");
            let loaded = load_from_path(&path).expect("overridden adaptive QUIC");
            assert!(!loaded.config.adaptive_quic, "{key}");
            assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        }
        // A malformed native value fails the composed load instead of inheriting.
        std::fs::write(
            &path,
            format!("{include}[general]\nadaptive_quic = 'true'\n"),
        )
        .expect("write TOML");
        assert!(load_from_path(&path).is_err());
    }

    #[test]
    fn include_native_zero_dns_cache_size_uses_native_default() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7890'\n[dns]\ncache_max_size = 0\n",
        )
        .expect("write TOML");
        for profile in [
            "rules: ['MATCH,DIRECT']\n",
            "dns: {nameserver: [1.1.1.1]}\nrules: ['MATCH,DIRECT']\n",
            "dns: {nameserver: [1.1.1.1], cache-max-size: 4096}\nrules: ['MATCH,DIRECT']\n",
        ] {
            std::fs::write(directory.path().join("profile.yaml"), profile).expect("write YAML");
            let loaded = load_from_path(&path).expect("composed DNS cache default");
            assert_eq!(loaded.config.dns.cache_max_size, 8192, "{profile}");
        }
    }

    #[test]
    fn include_preserves_dns_rule_set_bindings() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            directory.path().join("profile.yaml"),
            r#"
mixed-port: 7890
rule-providers:
  names: {type: file, behavior: domain, path: names.yaml}
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [1.1.1.1]
  nameserver-policy:
    "rule-set:names": [223.5.5.5]
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("write YAML");
        std::fs::write(
            directory.path().join("names.yaml"),
            "payload:\n  - '+.overlay.test'\n",
        )
        .expect("provider");
        std::fs::write(
            &path,
            "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7891'\n",
        )
        .expect("write TOML");
        let loaded = load_from_path(&path).expect("composed DNS rule-set");
        assert!(loaded.config.dns_rule_sets["names"].matches("a.overlay.test"));
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn private_profiles_default_ebpf_off_on_linux_hosts() {
        let directory = tempfile::tempdir().expect("temp dir");
        for (name, text) in [
            (
                "config.toml",
                "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[[rules]]\ntype = \"match\"\ntarget = \"DIRECT\"\n",
            ),
            ("config.yaml", "mixed-port: 7890\nrules: ['MATCH,DIRECT']\n"),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, text).expect("write private config");
            let loaded =
                load_private_config(&path, Arc::new(|path| std::fs::File::open(path)), |_, _| {
                    Ok(())
                })
                .expect("load private config");
            assert!(!loaded.config.ebpf.enable, "{name}");
            assert!(!loaded.config.ebpf.attachment_requested(), "{name}");
        }
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn private_profiles_keep_an_explicit_ebpf_opt_in() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            "version = 1\n[inbounds.mixed]\nlisten = \"127.0.0.1:7890\"\n[ebpf]\nenable = true\ninterfaces = [\"lan0\"]\n[[rules]]\ntype = \"match\"\ntarget = \"DIRECT\"\n",
        )
        .expect("write private config");
        let loaded =
            load_private_config(&path, Arc::new(|path| std::fs::File::open(path)), |_, _| {
                Ok(())
            })
            .expect("load private config");
        assert!(loaded.config.ebpf.enable);
        assert!(loaded.config.ebpf.attachment_requested());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ephemeral_dns_listen_is_valid_with_linux_capture() {
        for capture in [
            "[inbounds.tproxy]\nlisten = \"0.0.0.0:7891\"\ntransparent = true",
            "[tun]\nenable = true",
        ] {
            let config =
                format!("{TOML_CONFIG}\n[dns]\nenable = true\nlisten = \"[::]:0\"\n{capture}");
            let loaded = parse_native(&config).expect("capture supports ephemeral DNS");
            assert_eq!(
                loaded.config.dns.listen,
                Some("[::]:0".parse().expect("address"))
            );
        }
    }

    #[test]
    fn noncapture_dns_listen_requires_a_fixed_port() {
        let no_capture = format!("{TOML_CONFIG}\n[tun]\nenable = false\n[dns]\nenable = true");
        let config = format!("{no_capture}\nlisten = \"127.0.0.1:0\"");
        let error = parse_native(&config).expect_err("noncapture requires a fixed DNS port");
        assert!(matches!(error, ConfigError::Invalid(message)
            if message == "dns.listen must use a fixed non-zero port"));
        let config = format!("{no_capture}\nlisten = \"127.0.0.1:1053\"");
        parse_native(&config).expect("fixed noncapture DNS port");
    }

    #[test]
    fn rejects_unknown_rule_target() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[[rules]]
type = "match"
target = "missing"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn rejects_quic_block_with_hysteria2_on_443() {
        let config = r#"
version = 1
[inbounds.tproxy]
listen = "127.0.0.1:7891"
transparent = true
[outbounds.hy]
type = "hysteria2"
server = "127.0.0.1"
port = 443
password = "fixture"
[[rules]]
type = "match"
target = "hy"
"#;
        assert!(parse_native(config).is_err());
    }

    fn parse_interface_name(value: &str) -> [Result<LoadedConfig, ConfigError>; 3] {
        [
            parse_native(&format!(
                "{TOML_CONFIG}\n[general]\ninterface_name = \"{value}\""
            )),
            parse_native(&format!(
                "{TOML_CONFIG}\n[general]\ninterface-name = \"{value}\""
            )),
            parse_mihomo(&format!("{YAML_CONFIG}\ninterface-name: \"{value}\"")),
        ]
    }

    #[test]
    fn interface_name_needs_no_tun_or_device_probe_and_passes_strict_checks() {
        for value in ["wan.101", "wan+backup", "123456789012345", "", "   "] {
            for result in parse_interface_name(value) {
                let loaded = result.expect("valid outbound interface");
                let expected = (!value.trim().is_empty()).then_some(value);
                assert_eq!(loaded.config.interface_name.as_deref(), expected);
                assert!(loaded.config.tun.is_none());
                assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
            }
        }
    }

    #[test]
    fn interface_name_rejects_invalid_linux_device_names_in_both_formats() {
        for value in [
            "bad/name",
            r"wan\u0000x",
            "1234567890123456",
            "12345678901234é",
            ".",
            "..",
            "wan:0",
            "wan 0",
        ] {
            for result in parse_interface_name(value) {
                let error = result.expect_err(value).to_string();
                assert!(error.contains("[interface-name]"), "{value}: {error}");
            }
        }
    }

    #[test]
    fn rejects_invalid_tun_device() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[tun]
enable = true
device = "bad/name"
[[rules]]
type = "match"
target = "DIRECT"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn rejects_invalid_group_health_url() {
        let config = r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[proxy-groups.auto]
type = "url-test"
proxies = ["DIRECT"]
url = "ftp://example.com/generate_204"
[[rules]]
type = "match"
target = "auto"
"#;
        assert!(parse_native(config).is_err());
    }

    #[test]
    fn resolves_provider_paths_relative_to_the_base_directory() {
        let data = tempfile::tempdir().expect("data dir");
        let configs = tempfile::tempdir().expect("config dir");
        std::fs::write(
            data.path().join("rules.yaml"),
            "payload:\n  - example.com\n",
        )
        .expect("write provider");
        let config_path = configs.path().join("config.yaml");
        std::fs::write(
            &config_path,
            r#"
mixed-port: 7890
rule-providers:
  local:
    type: file
    behavior: domain
    path: rules.yaml
rules:
  - RULE-SET,local,DIRECT
  - MATCH,DIRECT
"#,
        )
        .expect("write config");

        let loaded = load_from_path_with_base(&config_path, data.path()).expect("load config");
        assert_eq!(loaded.config.rules.len(), 2);

        assert!(load_from_path(&config_path).is_err());
    }

    fn parse_controller(
        format: ConfigFormat,
        listen: &str,
        secret: Option<&str>,
    ) -> Result<LoadedConfig, ConfigError> {
        let mut text = match format {
            ConfigFormat::Toml => format!("{TOML_CONFIG}[api]\nlisten = '{listen}'\n"),
            ConfigFormat::MihomoYaml => format!("{YAML_CONFIG}external-controller: '{listen}'\n"),
        };
        if let Some(value) = secret {
            let separator = match format {
                ConfigFormat::Toml => " = ",
                ConfigFormat::MihomoYaml => ": ",
            };
            text.push_str(&format!("secret{separator}'{value}'\n"));
        }
        parse_text(&text, format)
    }

    #[test]
    fn off_loopback_controllers_warn_once_for_blank_secrets() {
        for (format, listen_key, secret_key) in [
            (ConfigFormat::Toml, "`api.listen`", "`api.secret`"),
            (
                ConfigFormat::MihomoYaml,
                "`external-controller`",
                "`secret`",
            ),
        ] {
            for listen in [
                "0.0.0.0:9090",
                "192.0.2.1:9090",
                "[::]:9090",
                "[2001:db8::1]:9090",
            ] {
                for secret in [None, Some(""), Some(" \t "), Some("\u{2003}")] {
                    let loaded = parse_controller(format, listen, secret).expect("blank secret");
                    let api = loaded.config.api.expect("controller");
                    assert_eq!(api.listen, listen.parse().expect("socket"));
                    assert_eq!(api.secret.as_deref(), secret.filter(|s| !s.is_empty()));
                    assert_eq!(loaded.warnings.len(), 1);
                    let message = &loaded.warnings[0];
                    assert!(message.contains("[api-secret-blank]"));
                    assert!(message.contains(listen_key) && message.contains(listen));
                    assert!(message.contains(secret_key) && message.contains("loopback"));
                    assert!(message.contains("remote control"));
                    if let Some(value) = api.secret {
                        assert!(message.contains("whitespace-only"));
                        assert!(!message.contains(&value));
                    } else {
                        assert!(message.contains("without a secret"));
                    }
                }
                let loaded = parse_controller(format, listen, Some(" fixture-secret "))
                    .expect("authenticated API");
                assert!(loaded.warnings.is_empty());
                let api = loaded.config.api.expect("controller");
                assert_eq!(api.listen, listen.parse().expect("socket"));
                assert_eq!(api.secret.as_deref(), Some(" fixture-secret "));
            }
        }
    }

    #[test]
    fn loopback_controllers_keep_optional_authentication() {
        for format in [ConfigFormat::Toml, ConfigFormat::MihomoYaml] {
            for listen in ["127.0.0.1:9090", "127.0.0.2:9090", "[::1]:9090"] {
                for secret in [None, Some(""), Some(" \t "), Some("fixture-secret")] {
                    let loaded = parse_controller(format, listen, secret).expect("loopback API");
                    assert!(loaded.warnings.is_empty());
                    let api = loaded.config.api.expect("controller");
                    assert_eq!(api.listen, listen.parse().expect("socket"));
                    assert_eq!(api.secret.as_deref(), secret.filter(|s| !s.is_empty()));
                }
            }
        }
    }

    #[test]
    fn native_proxy_binds_are_independent_of_controller_access() {
        let mut config = TOML_CONFIG.replace("127.0.0.1", "0.0.0.0");
        config.push_str("[api]\nlisten = '[::]:9090'\n");
        let loaded = parse_native(&config).expect("explicit proxy bind");
        assert_eq!(
            loaded.config.inbounds[0].listen,
            "0.0.0.0:7890".parse().expect("socket")
        );
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn private_profile_access_checks_apply_only_to_retained_listeners() {
        let directory = tempfile::tempdir().expect("temp dir");
        let yaml = directory.path().join("config.yaml");
        let toml = directory.path().join("config.toml");
        let profile = r#"
mixed-port: 7890
external-controller: ':9090'
authentication: ['user:pass']
lan-allowed-ips: [192.0.2.0/24]
lan-disallowed-ips: [192.0.2.1/32]
rules: ['MATCH,DIRECT']
"#;
        std::fs::write(&yaml, profile).expect("write private profile");
        std::fs::write(&toml, format!("{TOML_CONFIG}[api]\nlisten = '[::]:9090'\n"))
            .expect("write private profile");
        let load = |path: &Path, keep_proxy: bool, keep_api: bool| {
            load_private_config(
                path,
                Arc::new(|path| std::fs::File::open(path)),
                |config, _| {
                    if !keep_proxy {
                        config.inbounds.clear();
                    }
                    if !keep_api {
                        config.api = None;
                    }
                    Ok(())
                },
            )
        };
        for path in [&yaml, &toml] {
            let loaded = load(path, false, false).expect("Android removes desktop listeners");
            assert!(loaded.config.inbounds.is_empty());
            assert!(loaded.config.api.is_none());
            assert!(
                loaded
                    .warnings
                    .iter()
                    .all(|warning| warning.contains("Android ignores"))
            );

            let loaded = load(path, false, true).expect("retained controller");
            assert!(loaded.config.api.is_some());
            assert!(
                loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("[api-secret-blank]"))
            );
            assert!(
                loaded
                    .warnings
                    .iter()
                    .all(|warning| !warning.contains("user:pass"))
            );
        }
        for keep_api in [false, true] {
            let error = load(&yaml, true, keep_api).expect_err("retained proxy");
            assert!(error.to_string().contains("[mihomo-inbound-access]"));
        }
    }

    #[test]
    fn malformed_toml_keeps_native_diagnostics_with_include() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        for text in [
            "include = 'private.yaml'",
            "version = 1\ninclude = 'private.yaml'\ninclude = 'other.yml'",
            "version = 1\ninclude = 'private.yaml",
        ] {
            std::fs::write(&path, text).expect("write TOML");
            for result in [parse_native(text), load_from_path(&path)] {
                let error = result.expect_err("invalid TOML");
                assert!(matches!(error, ConfigError::Toml(_)));
                let message = error.without_parse_values().to_string();
                assert!(message.contains("[config-parse]"));
                assert!(!message.contains("private"));
            }
        }
    }

    #[test]
    fn standalone_api_requires_listen_without_exposing_the_secret() {
        let error = parse_native("version = 1\n[api]\nsecret = 'private-value'")
            .expect_err("missing listener")
            .to_string();
        assert!(error.contains("api.listen"));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn include_is_local_non_recursive_and_requires_a_file_context() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        for declaration in [
            "include = 'https://private.invalid/a.yaml'",
            "include = 'file:///private.yml'",
            "include = 'private.toml'",
            "include = ['private.yaml']",
            "include = { path = 'private.yaml' }",
            "include = 'private*.yaml'",
        ] {
            let text = format!("version = 1\n{declaration}\n");
            std::fs::write(&path, &text).expect("write TOML");
            for error in [parse_native(&text), load_from_path(&path)] {
                let error = error.expect_err("invalid include").to_string();
                assert!(error.contains("[config-include]"), "{error}");
                assert!(!error.contains("private"));
            }
        }

        let text = "version = 1\ninclude = 'profile.YmL'\n";
        assert!(
            parse_native(text)
                .expect_err("no file context")
                .to_string()
                .contains("[config-include]")
        );
        std::fs::write(&path, text).expect("write TOML");
        std::fs::write(
            directory.path().join("profile.YmL"),
            "include: private.yml\n",
        )
        .expect("write YAML");
        let error = load_from_path(&path)
            .expect_err("nested include")
            .to_string();
        assert!(error.contains("[config-include]"));
        assert!(!error.contains("private"));
        let yaml = directory.path().join("profile.YmL");
        std::fs::write(&yaml, "port: private-value\n").expect("malformed YAML");
        let error = load_from_path(&path).expect_err("bad port").to_string();
        assert!(error.contains("profile.YmL"));
        assert!(error.contains("line 1, column 7"), "{error}");
        assert!(error.contains("[config-parse]"));
        assert!(!error.contains("private-value"));
        assert!(matches!(load_from_path(&yaml), Err(ConfigError::Yaml(_))));
    }

    #[test]
    fn include_preserves_explicit_defaults_and_native_aliases() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            directory.path().join("profile.yaml"),
            r#"
external-controller: ':9090'
secret: original
log-level: error
profile: {store-selected: true, store-fake-ip: true}
dns: {nameserver: ['1.1.1.1'], use-hosts: true, prefer-h3: true}
hosts: {Example.org.: other.example.org, keep.example: 192.0.2.1}
tun: {enable: true, name: test0, auto-route: true, mtu: 1400}
ebpf: {enable: false, local-tcp: true, interfaces: [lan0]}
sniffer: {enable: true, skip-domain: [example.org], sniff: {tls: {ports: [443]}}}
rules: ['MATCH,removed']
"#,
        )
        .expect("write YAML");
        let text = r#"version = 1
include = 'profile.yaml'
rules = []
[general]
log-level = 'info'
[api]
secret = ''
[inbounds.local]
listen = '127.0.0.1:7890'
[profile]
store_selected = false
[dns]
nameservers = []
use-hosts = false
[dns.hosts]
'example.org' = '192.0.2.2'
[tun]
enable = false
device = ''
auto_route = false
[ebpf]
local-tcp = false
interfaces = []
[sniffer]
skip-domain = []
[sniffer.sniff.TLS]
ports = []
"#;
        std::fs::write(&path, text).expect("write TOML");
        let loaded = load_from_path(&path).expect("composed");
        let config = loaded.config;
        assert!(config.rules.is_empty());
        assert_eq!(config.log_level, crate::LogLevel::Info);
        assert!(
            config
                .api
                .is_some_and(|api| api.listen.port() == 9090 && api.secret.is_none())
        );
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.contains("[api-secret-blank]"))
        );
        assert!(config.profile.store_fake_ip && !config.profile.store_selected);
        assert!(config.dns.enable && !config.dns.use_hosts && config.dns.nameservers.is_empty());
        assert_eq!(config.dns.prefer_h3, Some(true));
        assert!(config.dns.host_aliases.is_empty());
        assert_eq!(config.dns.hosts.len(), 2);
        let tun = config.tun.expect("inherited tun");
        assert!(!tun.enable && tun.device.is_none());
        assert_eq!(tun.auto_route, Some(false));
        assert_eq!(tun.mtu, Some(1400));
        assert!(!config.ebpf.local_tcp && config.ebpf.interfaces.is_empty());
        assert!(config.sniffer.enable && config.sniffer.skip_domain.is_empty());
        assert!(config.sniffer.protocols[&crate::SnifferProtocol::Tls].is_empty());
    }

    #[test]
    fn include_keeps_yaml_automatic_groups_and_native_overrides_replace_them() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(
            directory.path().join("profile.yaml"),
            r#"
mixed-port: 7890
proxies:
  - {name: zeta, type: socks5, server: 127.0.0.1, port: 1}
  - {name: alpha, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: auto, type: select, include-all: true, hidden: true}
  - {name: replaced, type: select, include-all: true, hidden: false}
  - {name: shown, type: select, include-all: true}
rules: ['MATCH,auto']
"#,
        )
        .expect("write YAML");
        std::fs::write(
            &path,
            "version = 1\ninclude = 'profile.yaml'\n[proxy-groups.replaced]\ntype = 'select'\nproxies = ['DIRECT']\nhidden = true\n",
        )
        .expect("write TOML");
        let config = load_from_path(&path).expect("composed").config;
        assert_eq!(config.groups["auto"].members, ["alpha", "zeta"]);
        assert!(config.groups["auto"].providers.is_empty());
        assert!(config.groups["auto"].hidden);
        assert_eq!(config.groups["replaced"].members, ["DIRECT"]);
        assert!(config.groups["replaced"].providers.is_empty());
        assert!(config.groups["replaced"].hidden);
        assert!(!config.groups["shown"].hidden);
    }

    fn socket_flags(ebpf: &crate::EbpfConfig, field: &str) -> (bool, bool) {
        match field {
            "udp_socket" => (ebpf.udp_socket, ebpf.udp_socket_requested()),
            "tcp_socket" => (ebpf.tcp_socket, ebpf.tcp_socket_requested()),
            other => panic!("unexpected socket field {other}"),
        }
    }

    #[test]
    fn include_socket_delivery_overrides_with_explicit_false() {
        for field in ["udp_socket", "tcp_socket"] {
            let yaml_key = field.replace('_', "-");
            let directory = tempfile::tempdir().expect("temp dir");
            let path = directory.path().join("config.toml");
            std::fs::write(
                directory.path().join("profile.yaml"),
                format!(
                    "tun: {{enable: true}}\nebpf: {{enable: true, {yaml_key}: true}}\nrules: ['MATCH,DIRECT']\n"
                ),
            )
            .expect("write YAML");
            std::fs::write(
                &path,
                format!(
                    "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7890'\n[ebpf]\n{field} = false\n"
                ),
            )
            .expect("write TOML");
            let loaded = load_from_path(&path).expect("composed");
            assert_eq!(
                socket_flags(&loaded.config.ebpf, field),
                (false, false),
                "{field}"
            );
        }
    }

    #[test]
    fn include_inherits_yaml_socket_delivery_when_toml_omits_it() {
        for field in ["udp_socket", "tcp_socket"] {
            let yaml_key = field.replace('_', "-");
            let directory = tempfile::tempdir().expect("temp dir");
            let path = directory.path().join("config.toml");
            std::fs::write(
                directory.path().join("profile.yaml"),
                format!(
                    "tun: {{enable: true}}\nebpf: {{enable: true, {yaml_key}: true}}\nrules: ['MATCH,DIRECT']\n"
                ),
            )
            .expect("write YAML");
            std::fs::write(
                &path,
                "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7890'\n[ebpf]\nenable = true\n",
            )
            .expect("write TOML");
            let loaded = load_from_path(&path).expect("composed");
            assert_eq!(
                socket_flags(&loaded.config.ebpf, field),
                (true, true),
                "{field}"
            );
        }
    }

    #[test]
    fn include_rejects_non_boolean_socket_delivery_override() {
        for field in ["udp_socket", "tcp_socket"] {
            let yaml_key = field.replace('_', "-");
            let directory = tempfile::tempdir().expect("temp dir");
            let path = directory.path().join("config.toml");
            std::fs::write(
                directory.path().join("profile.yaml"),
                format!(
                    "tun: {{enable: true}}\nebpf: {{enable: true, {yaml_key}: null}}\nrules: ['MATCH,DIRECT']\n"
                ),
            )
            .expect("write YAML");
            std::fs::write(
                &path,
                "version = 1\ninclude = 'profile.yaml'\n[inbounds.local]\nlisten = '127.0.0.1:7890'\n",
            )
            .expect("write TOML");
            let error = load_from_path(&path)
                .expect_err("null socket override should be rejected")
                .to_string();
            assert!(error.contains("[config-parse]"), "{field}: {error}");
        }
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn private_include_uses_opener_and_checks_only_effective_listeners() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        let yaml = directory.path().join("input");
        std::fs::write(&path, "version = 1\ninclude = '/virtual/profile.yaml'\n[api]\nlisten = '127.0.0.1:9090'\n[inbounds.local]\nlisten = '127.0.0.1:7891'\n").expect("write TOML");
        std::fs::write(
            &yaml,
            "secret: saved\nauthentication: [private]\ntun: {enable: true}\n",
        )
        .expect("write YAML");
        let open: Arc<crate::PrivateFileOpener> = Arc::new(move |path| {
            if path == Path::new("/virtual/profile.yaml") {
                return std::fs::File::open(&yaml);
            }
            std::fs::File::open(path)
        });
        let error = load_private_config(&path, open.clone(), |_, _| Ok(()))
            .expect_err("retained access control");
        assert!(error.to_string().contains("[mihomo-inbound-access]"));
        load_private_config(&path, open, |config, _| {
            assert_eq!(
                config.api.as_ref().and_then(|api| api.secret.as_deref()),
                Some("saved")
            );
            assert_eq!(config.inbounds[0].name, "local");
            assert!(config.tun.as_ref().is_some_and(|tun| tun.enable));
            config.inbounds.clear();
            Ok(())
        })
        .expect("normalized private profile");
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn include_obeys_each_loaders_size_limit() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("config.toml");
        std::fs::write(&path, "version = 1\ninclude = 'profile.yaml'\n").expect("TOML");
        let file = std::fs::File::create(directory.path().join("profile.yaml")).expect("YAML");
        file.set_len(MAX_PRIVATE_CONFIG_BYTES + 1)
            .expect("private limit");
        let error =
            load_private_config(&path, Arc::new(|path| std::fs::File::open(path)), |_, _| {
                Ok(())
            })
            .expect_err("private cap");
        assert!(matches!(
            error,
            ConfigError::TooLarge {
                limit: MAX_PRIVATE_CONFIG_BYTES,
                ..
            }
        ));
        file.set_len(MAX_CONFIG_BYTES + 1).expect("public limit");
        assert!(matches!(
            load_from_path(&path),
            Err(ConfigError::TooLarge {
                limit: MAX_CONFIG_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn include_rejects_ambiguous_static_routes_before_bootstrap() {
        let dir = tempfile::tempdir().expect("temp dir");
        let outer = dir.path().join("config.toml");
        std::fs::write(
            &outer,
            "version = 1\ninclude = 'profile.yaml'\n[outbounds.Exit]\ntype = 'direct'\n",
        )
        .expect("TOML");
        std::fs::write(
            dir.path().join("profile.yaml"),
            r#"
mixed-port: 7890
proxy-groups: [{name: exit, type: select, proxies: [REJECT]}]
proxy-providers:
  feed: {type: http, path: feed.yaml, url: 'https://example.invalid/feed', proxy: exit}
"#,
        )
        .expect("YAML");
        let error = prepare_from_path_with_routes(&outer, dir.path(), &|_, _, _, _| {
            panic!("ambiguous selector reached the transport")
        })
        .err()
        .expect("ambiguous route");
        assert!(error.to_string().contains("collides with an outbound name"));
    }

    #[test]
    fn include_reserves_both_inputs_before_any_provider_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let outer = dir.path().join("config.toml");
        let profile = dir.path().join("profile.yaml");
        let data = dir.path().join("data");
        std::fs::create_dir(&data).expect("data dir");
        let toml = "version = 1\ninclude = 'profile.yaml'\n";
        std::fs::write(&outer, toml).expect("TOML");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&profile, data.join("alias.yaml")).expect("cache alias");
        let cases = [
            "  feed: {type: http, path: ./../profile.yaml, url: 'https://example.invalid/feed'}"
                .to_owned(),
            format!(
                "rule-providers:\n  names: {{type: http, behavior: domain, path: '{}', url: 'https://example.invalid/names'}}",
                outer.display()
            ),
            "  feed: {type: http, path: missing/../../profile.yaml, url: 'https://example.invalid/feed'}".into(),
            #[cfg(unix)]
            "  feed: {type: http, path: alias.yaml, url: 'https://example.invalid/feed'}".into(),
        ];
        for declaration in cases {
            let yaml = format!(
                "mixed-port: 7890\nproxies: []\nproxy-providers:\n  ahead: {{type: file, path: absent.yaml}}\n{declaration}\n"
            );
            std::fs::write(&profile, &yaml).expect("YAML");
            let error = load_from_path_with_base(&outer, &data).expect_err("cache collision");
            assert!(
                error.to_string().contains("[provider-cache-path]"),
                "{error}"
            );
            assert_eq!(std::fs::read_to_string(&outer).expect("TOML"), toml);
            assert_eq!(std::fs::read_to_string(&profile).expect("YAML"), yaml);
        }
    }

    #[cfg(unix)]
    #[test]
    fn include_preflight_rejects_a_derived_http_cache_alias() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let dir = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let relative = default_http_cache_relative(HttpCacheKind::Rule, url);
        let target = dir.path().join(&relative);
        std::fs::create_dir_all(target.parent().expect("cache parent")).expect("cache dir");
        let profile = format!(
            "mixed-port: 7890\nrule-providers:\n  names: {{type: http, behavior: domain, url: '{url}'}}\nrules: ['MATCH,DIRECT']\n"
        );
        std::fs::write(&target, &profile).expect("profile");
        std::os::unix::fs::symlink(&target, dir.path().join("alias.yaml")).expect("alias");
        let outer = dir.path().join("config.toml");
        std::fs::write(&outer, "version = 1\ninclude = 'alias.yaml'\n").expect("TOML");

        let error = load_from_path_with_base(&outer, dir.path()).expect_err("derived alias");
        assert!(
            error.to_string().contains("[provider-cache-path]"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn standalone_yaml_input_alias_is_rejected_on_load() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let dir = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let target = dir
            .path()
            .join(default_http_cache_relative(HttpCacheKind::Rule, url));
        std::fs::create_dir_all(target.parent().expect("cache parent")).expect("cache dir");
        let profile = format!(
            "mixed-port: 7890\nrule-providers:\n  names: {{type: http, behavior: domain, url: '{url}'}}\nrules: ['MATCH,DIRECT']\n"
        );
        std::fs::write(&target, &profile).expect("profile");
        std::os::unix::fs::symlink(&target, dir.path().join("config.yaml")).expect("alias");

        let error = load_from_path_with_base(&dir.path().join("config.yaml"), dir.path())
            .expect_err("standalone alias");
        assert!(
            error.to_string().contains("[provider-cache-path]"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn standalone_input_alias_is_rechecked_after_a_move() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let dir = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let cache = dir
            .path()
            .join(default_http_cache_relative(HttpCacheKind::Rule, url));
        std::fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache dir");
        std::fs::write(&cache, "payload:\n  - '+.ads.example'\n").expect("cache");
        let profile = format!(
            "mixed-port: 7890\nrule-providers:\n  names: {{type: http, behavior: domain, url: '{url}'}}\nrules:\n  - RULE-SET,names,DIRECT\n  - MATCH,DIRECT\n"
        );
        let config_path = dir.path().join("config.yaml");
        std::fs::write(&config_path, &profile).expect("config");
        let loaded = load_from_path_with_base(&config_path, dir.path()).expect("initial load");

        std::fs::rename(&config_path, dir.path().join("moved.yaml")).expect("move config");
        std::os::unix::fs::symlink(&cache, &config_path).expect("moved alias");
        let error = loaded
            .config
            .prepare_provider_update(
                &loaded.config.rules,
                crate::provider_update::ProviderSource::Rule,
                "names",
                Some(b"payload:\n  - '+.ads.example'\n".to_vec()),
            )
            .err()
            .expect("refresh alias");
        assert_eq!(error.code(), "provider-cache-path");
    }

    #[cfg(unix)]
    fn standalone_provider_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, Vec<u8>) {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let dir = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let cache = dir
            .path()
            .join(default_http_cache_relative(HttpCacheKind::Rule, url));
        std::fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache dir");
        let body = b"payload:\n  - '+.ads.example'\n".to_vec();
        std::fs::write(&cache, &body).expect("cache");
        let profile = format!(
            "mixed-port: 7890\nrule-providers:\n  names: {{type: http, behavior: domain, url: '{url}'}}\nrules:\n  - RULE-SET,names,DIRECT\n  - MATCH,DIRECT\n"
        );
        let config_path = dir.path().join("config.yaml");
        std::fs::write(&config_path, profile).expect("config");
        (dir, config_path, cache, body)
    }

    #[cfg(unix)]
    #[test]
    fn staged_changed_update_rejects_aliases_after_config_is_taken() {
        let (dir, config_path, cache, body) = standalone_provider_fixture();
        let loaded = load_from_path_with_base(&config_path, dir.path()).expect("load");
        let update = loaded
            .config
            .prepare_provider_update(
                &loaded.config.rules,
                crate::provider_update::ProviderSource::Rule,
                "names",
                Some(b"payload:\n  - '+.ads.example'\n  - extra.example\n".to_vec()),
            )
            .expect("stage");
        let mut update = update;
        assert!(update.config.take().is_some());
        std::fs::rename(&config_path, dir.path().join("moved.yaml")).expect("move");
        std::os::unix::fs::symlink(&cache, &config_path).expect("alias");
        let error = update
            .publish(|| panic!("install must not run for an aliased profile"))
            .expect_err("aliased publish");
        assert_eq!(error.code(), "provider-cache-path");
        assert_eq!(std::fs::read(&cache).expect("cache"), body);
    }

    #[cfg(unix)]
    #[test]
    fn staged_unchanged_update_rejects_aliases_after_config_is_taken() {
        let (dir, config_path, cache, body) = standalone_provider_fixture();
        let loaded = load_from_path_with_base(&config_path, dir.path()).expect("load");
        let mut update = loaded
            .config
            .prepare_provider_update(
                &loaded.config.rules,
                crate::provider_update::ProviderSource::Rule,
                "names",
                Some(body.clone()),
            )
            .expect("stage");
        assert!(update.config.is_none());
        update.config.take();
        std::fs::rename(&config_path, dir.path().join("moved.yaml")).expect("move");
        std::os::unix::fs::symlink(&cache, &config_path).expect("alias");
        let error = update
            .publish(|| panic!("install must not run for an aliased profile"))
            .expect_err("aliased publish");
        assert_eq!(error.code(), "provider-cache-path");
        assert_eq!(std::fs::read(&cache).expect("cache"), body);
    }

    #[cfg(unix)]
    #[test]
    fn staged_update_rejects_an_aliased_included_yaml() {
        use crate::fetch::{HttpCacheKind, default_http_cache_relative};

        let dir = tempfile::tempdir().expect("temp dir");
        let url = "https://example.invalid/rules.yaml";
        let cache = dir
            .path()
            .join(default_http_cache_relative(HttpCacheKind::Rule, url));
        std::fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache dir");
        let body = b"payload:\n  - '+.ads.example'\n".to_vec();
        std::fs::write(&cache, &body).expect("cache");
        let profile_path = dir.path().join("profile.yaml");
        std::fs::write(
            &profile_path,
            format!(
                "mixed-port: 7890\nrule-providers:\n  names: {{type: http, behavior: domain, url: '{url}'}}\nrules:\n  - RULE-SET,names,DIRECT\n  - MATCH,DIRECT\n"
            ),
        )
        .expect("profile");
        let toml_path = dir.path().join("config.toml");
        std::fs::write(&toml_path, "version = 1\ninclude = 'profile.yaml'\n").expect("toml");
        let loaded = load_from_path_with_base(&toml_path, dir.path()).expect("load");
        let mut update = loaded
            .config
            .prepare_provider_update(
                &loaded.config.rules,
                crate::provider_update::ProviderSource::Rule,
                "names",
                Some(b"payload:\n  - '+.ads.example'\n  - extra.example\n".to_vec()),
            )
            .expect("stage");
        update.config.take();
        std::fs::rename(&profile_path, dir.path().join("moved.yaml")).expect("move include");
        std::os::unix::fs::symlink(&cache, &profile_path).expect("include alias");
        let error = update
            .publish(|| panic!("install must not run for an aliased include"))
            .expect_err("aliased include");
        assert_eq!(error.code(), "provider-cache-path");
        assert_eq!(std::fs::read(&cache).expect("cache"), body);
    }

    #[cfg(unix)]
    #[test]
    fn publish_candidate_rechecks_alias_after_verify_callback() {
        let (dir, config_path, cache, body) = standalone_provider_fixture();
        let loaded = load_from_path_with_base(&config_path, dir.path()).expect("load");
        let source = loaded
            .config
            .provider_source
            .clone()
            .expect("tracked source");
        let changed = b"payload:\n  - '+.ads.example'\n  - changed.example\n".to_vec();
        let error = source
            .publish_candidate(&cache, changed, |_| {
                std::fs::rename(&config_path, dir.path().join("moved.yaml")).expect("move");
                std::os::unix::fs::symlink(&cache, &config_path).expect("alias");
                Ok(())
            })
            .expect_err("aliased candidate");
        assert_eq!(error.code(), "provider-cache-path");
        assert_eq!(std::fs::read(&cache).expect("cache"), body);
    }

    #[cfg(unix)]
    #[test]
    fn seed_publication_rechecks_alias_after_load() {
        let (dir, config_path, cache, body) = standalone_provider_fixture();
        let loaded = load_from_path_with_base(&config_path, dir.path()).expect("load");
        std::fs::rename(&config_path, dir.path().join("moved.yaml")).expect("move");
        std::os::unix::fs::symlink(&cache, &config_path).expect("alias");
        let prepared = PreparedConfig {
            loaded,
            selections: BTreeMap::new(),
            selection_load_failed: false,
            ignored_group_defaults: BTreeSet::new(),
            seeds: BTreeMap::from([(cache.clone(), b"payload:\n  - changed.example\n".to_vec())]),
            observed: ObservedProviders::new(None),
            #[cfg(target_os = "linux")]
            geo: None,
        };
        let publication = ProviderCachePublication::for_loaded(None).expect("publication");
        let error = publication.publish(prepared).expect_err("aliased seed");
        assert!(
            error.to_string().contains("[provider-cache-path]"),
            "{error}"
        );
        assert_eq!(std::fs::read(&cache).expect("cache"), body);
    }

    #[cfg(unix)]
    #[test]
    fn include_rechecks_cache_aliases_on_refresh() {
        let dir = tempfile::tempdir().expect("temp dir");
        let outer = dir.path().join("config.toml");
        let profile = dir.path().join("profile.yaml");
        let cache = dir.path().join("feed.yaml");
        std::fs::write(&outer, "version = 1\ninclude = 'profile.yaml'\n").expect("TOML");
        std::fs::write(&profile, "mixed-port: 7890\nproxy-providers:\n  feed: {type: http, path: feed.yaml, url: 'https://example.invalid/feed'}\n").expect("YAML");
        let body = b"proxies: []\n";
        std::fs::write(&cache, body).expect("cache");
        let config = load_from_path(&outer).expect("distinct cache").config;
        std::fs::rename(&cache, dir.path().join("previous")).expect("move cache");
        std::os::unix::fs::symlink(&profile, &cache).expect("retarget cache");
        let error = config
            .prepare_provider_update(
                &config.rules,
                ProviderSource::Proxy,
                "feed",
                Some(body.to_vec()),
            )
            .err()
            .expect("cache alias");
        assert_eq!(error.code(), "provider-cache-path");
    }

    #[test]
    fn infers_format_from_extension() {
        assert_eq!(
            ConfigFormat::from_path(Path::new("config.toml")),
            Some(ConfigFormat::Toml)
        );
        assert_eq!(
            ConfigFormat::from_path(Path::new("config.YAML")),
            Some(ConfigFormat::MihomoYaml)
        );
        assert_eq!(ConfigFormat::from_path(Path::new("config.json")), None);
    }

    fn write_geo_data(base: &Path) {
        use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList};

        let geoip = GeoIpList {
            entry: vec![GeoIp {
                country_code: "TEST".to_string(),
                cidr: vec![Cidr {
                    ip: vec![192, 0, 2, 0],
                    prefix: 24,
                }],
                reverse_match: false,
            }],
        };
        let geosite = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "TEST".to_string(),
                domain: vec![Domain {
                    r#type: 2,
                    value: "example.com".to_string(),
                    attribute: Vec::new(),
                }],
            }],
        };
        std::fs::write(base.join("GeoIP.dat"), geosite_rs::encode_geoip(geoip))
            .expect("write geoip");
        std::fs::write(
            base.join("GeoSite.dat"),
            geosite_rs::encode_geosite(geosite),
        )
        .expect("write geosite");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_geo_commit_rolls_back_provider_seeds() {
        use std::fs;

        let data = tempfile::tempdir().unwrap();
        let base = data.path();
        let fixtures = tempfile::tempdir().unwrap();
        write_geo_data(fixtures.path());
        let path = base.join("config.yaml");
        fs::write(&path, r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geox-url: {geosite: 'https://data.invalid/site'}
rule-providers:
  a: {type: http, proxy: DIRECT, path: a.txt, url: 'http://127.0.0.1:1/a', behavior: domain, format: text}
rules: ['RULE-SET,a,REJECT', 'GEOSITE,TEST,DIRECT', 'MATCH,REJECT']
"#).unwrap();
        let prepare = || {
            prepare_daemon_config_with_routes(
                &path,
                base,
                &|_, _, _, _| Ok(b"blocked.example\n".to_vec()),
                &|_, _| Ok(fs::read(fixtures.path().join("GeoSite.dat")).unwrap()),
            )
            .unwrap()
        };
        let prepared = prepare();
        // The active bundle is unchanged, so only the final geo rename fails.
        fs::remove_file(base.join(".xudao-geo/.staged")).unwrap();
        let error = prepared.publish().unwrap_err();
        assert!(error.to_string().contains("[geo-cache-io]"), "{error}");
        assert!(!base.join("a.txt").exists());
        prepare().publish().unwrap();
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"blocked.example\n");
    }

    #[test]
    fn discovers_geo_data_in_the_base_directory() {
        let data = tempfile::tempdir().expect("data dir");
        let configs = tempfile::tempdir().expect("config dir");
        write_geo_data(data.path());

        let config_path = configs.path().join("config.yaml");
        std::fs::write(
            &config_path,
            r#"
mixed-port: 7890
rules:
  - GEOIP,TEST,DIRECT
  - GEOSITE,TEST,DIRECT
  - MATCH,DIRECT
"#,
        )
        .expect("write config");

        let loaded = load_from_path_with_base(&config_path, data.path()).expect("load config");
        assert_eq!(loaded.config.rules.len(), 3);
        assert!(matches!(
            &loaded.config.rules[0],
            xudao_rules::Rule::GeoIpSet { code, .. } if code == "TEST"
        ));
        assert!(matches!(
            &loaded.config.rules[1],
            xudao_rules::Rule::GeoSiteSet { code, .. } if code == "TEST"
        ));
        assert!(matches!(
            &loaded.config.rules[2],
            xudao_rules::Rule::Match { .. }
        ));
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geoip.dat was not found"))
        );
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("geosite.dat was not found"))
        );
    }

    #[test]
    fn inline_only_empty_rule_sets_still_validate_bindings() {
        let base = "mixed-port: 7890\nrule-providers:\n  set: {type: inline, behavior: classical, payload: []}\nrules: ";
        let error = parse_mihomo(&format!("{base}['RULE-SET,set,MISSING', 'MATCH,DIRECT']\n"))
            .expect_err("unknown target");
        assert!(
            error
                .to_string()
                .contains("targets unknown outbound or group `MISSING`"),
            "{error}"
        );
        parse_mihomo(&format!("{base}['RULE-SET,set,DIRECT', 'MATCH,DIRECT']\n"))
            .expect("DIRECT target with an empty rule set");

        // A tracked inline proxy provider must not change the outcome.
        let error = parse_mihomo(&format!(
            "{base}['RULE-SET,set,MISSING', 'MATCH,DIRECT']\nproxy-providers:\n  feed: {{type: inline, payload: []}}\n"
        ))
        .expect_err("unknown target with a tracked provider");
        assert!(
            error
                .to_string()
                .contains("targets unknown outbound or group `MISSING`"),
            "{error}"
        );

        // A file rule provider keeps the pre-existing tracked path behavior.
        let directory = tempfile::tempdir().expect("temp dir");
        let file = directory.path().join("rules.yaml");
        std::fs::write(&file, "payload:\n  - DOMAIN,example.com\n").expect("rules");
        let error = parse_mihomo(&format!(
            "mixed-port: 7890\nrule-providers:\n  file: {{type: file, behavior: classical, path: '{}'}}\nrules: ['RULE-SET,file,MISSING', 'MATCH,DIRECT']\n",
            file.display()
        ))
        .expect_err("file target");
        assert!(
            error
                .to_string()
                .contains("targets unknown outbound or group `MISSING`"),
            "{error}"
        );
    }

    #[test]
    fn implicit_global_is_a_literal_rule_only_target() {
        for text in [
            "mixed-port: 7890\nrules: ['DST-PORT,53,GLOBAL', 'MATCH,DIRECT']\n",
            "mixed-port: 7890\nrules: ['MATCH,GLOBAL']\n",
            "mixed-port: 7890\nproxy-groups:\n  - {name: GLOBAL, type: select, proxies: [DIRECT]}\nrules: ['DST-PORT,53,GLOBAL', 'MATCH,DIRECT']\n",
            "mixed-port: 7890\nrule-providers:\n  set: {type: inline, behavior: classical, payload: []}\nrules: ['RULE-SET,set,GLOBAL', 'MATCH,DIRECT']\n",
            "mixed-port: 7890\nrule-providers:\n  set: {type: inline, behavior: domain, payload: ['+.example.com']}\nrules: ['RULE-SET,set,GLOBAL', 'MATCH,DIRECT']\n",
        ] {
            parse_mihomo(text).expect("implicit GLOBAL rule target");
        }
        for text in [
            "mixed-port: 7890\nrules: ['DST-PORT,53,global', 'MATCH,DIRECT']\n",
            "mixed-port: 7890\nrules: ['DST-PORT,53,gLoBaL', 'MATCH,DIRECT']\n",
            "mixed-port: 7890\nproxy-groups:\n  - {name: g, type: select, proxies: [GLOBAL]}\nrules: ['DST-PORT,53,GLOBAL', 'MATCH,DIRECT']\n",
        ] {
            parse_mihomo(text).expect_err("not an implicit rule target");
        }
        let strict = "version = 1\n[inbounds.mixed]\nlisten = '127.0.0.1:7890'\n[routing]\nunknown_domain = 'GLOBAL'\n[[rules]]\ntype = 'dst-port'\nvalue = 53\ntarget = 'GLOBAL'\n[[rules]]\ntype = 'match'\ntarget = 'DIRECT'\n";
        let error = parse_native(strict).expect_err("strict fallback stays rejected");
        assert!(error.to_string().contains("[routing-target]"), "{error}");
    }

    #[test]
    fn warns_only_when_process_rules_are_disabled_by_mode() {
        fn config(mode: &str, rule: &str) -> String {
            format!(
                r#"
version = 1
[general]
find-process-mode = "{mode}"
[inbounds.mixed]
listen = "127.0.0.1:7890"
{rule}
[[rules]]
type = "match"
target = "DIRECT"
"#
            )
        }

        let uid_rule = r#"[[rules]]
type = "uid"
value = 1000
target = "REJECT"
"#;

        let loaded = parse_native(&config("off", uid_rule)).expect("config");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("disabled by find-process-mode"))
        );

        for mode in ["strict", "always"] {
            let loaded = parse_native(&config(mode, uid_rule)).expect("config");
            assert!(
                !loaded
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("disabled by find-process-mode"))
            );
        }

        let logical_rule = r#"[[rules]]
type = "and"
target = "REJECT"
rules = [
  { type = "process-name", value = "curl" },
  { type = "domain-suffix", value = "example.com" },
]
"#;
        let loaded = parse_native(&config("off", logical_rule)).expect("config");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("disabled by find-process-mode"))
        );

        let loaded = parse_native(&config("off", "")).expect("config");
        assert!(
            !loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("disabled by find-process-mode"))
        );
    }
}
