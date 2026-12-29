use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use http::HeaderMap;
use sha2::{Digest, Sha256};
use xudao_common::subscription::{ProviderDownload, SubscriptionInfo};

use crate::embedded::{PrivateFiles, bounded_bytes};
use crate::load::ConfigLoadOptions;
use crate::provider_update::{DeferredProvider, ProviderInputs, ProviderSource};
use url::Url;

use crate::fetch::{
    MAX_PROVIDER_BYTES, routed_request, stage_cache, validate_headers, validate_http_url,
};
use crate::model::{DIRECT, ProxyProviderKind};
use crate::provider_routes::{bootstrap_expanded_groups, bootstrap_outbound, validate_selector};
use crate::{Config, ConfigError, ProviderRefreshError};

// A single load can hold more than one missing provider before validating it.
const MAX_STAGED_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const PENDING_ROUTE: &str = "provider-route-pending";

pub(crate) static CACHE_PUBLICATION: Mutex<()> = Mutex::new(());

/// Resolve a cache or input path, including paths whose final component is
/// created only during publication.
pub(crate) fn cache_target(path: &Path) -> std::io::Result<PathBuf> {
    // Publication creates missing directories. Resolve symlinks before each
    // `..` and account for a directory that will only exist at that point.
    match path.canonicalize() {
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && path
                    .components()
                    .any(|part| part == std::path::Component::ParentDir) => {}
        result => return result,
    }
    let mut target = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        if part == std::path::Component::ParentDir {
            match target.canonicalize() {
                Ok(real) => target = real,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            target.pop();
        } else {
            target.push(part);
        }
    }
    target.canonicalize()
}

/// Whether publishing `path` would overwrite one of the raw configuration
/// inputs. Inputs are re-resolved here so a symlink created or moved after the
/// initial load is still caught.
pub(crate) fn cache_conflicts_with_input(path: &Path, inputs: &[PathBuf]) -> std::io::Result<bool> {
    let cache = cache_target(path)?;
    for input in inputs {
        match cache_target(input) {
            Ok(target) if target == cache => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Metadata used to detect changes between provider polls and during publication.
#[derive(PartialEq, Eq)]
pub struct ProviderFileIdentity {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl ProviderFileIdentity {
    /// Read the identity through the same directory capability used to load this source.
    pub fn read(
        path: &Path,
        source: Option<&crate::ProviderConfigSource>,
    ) -> std::io::Result<Self> {
        Self::read_with(path, source.and_then(|s| s.private.as_ref()))
    }

    fn read_with(path: &Path, private: Option<&PrivateFiles>) -> std::io::Result<Self> {
        let metadata = match private {
            Some(files) => (files.0)(path)?.metadata(),
            None => fs::metadata(path),
        }?;
        Ok(Self::from_metadata(metadata))
    }

    fn from_metadata(metadata: fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            inode: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }
    }

    #[cfg(unix)]
    fn same_inode(&self, metadata: &fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        (self.inode.0, self.inode.1) == (metadata.dev(), metadata.ino())
    }

    fn at(path: &Path, private: Option<&PrivateFiles>) -> Result<Option<Self>, ConfigError> {
        match Self::read_with(path, private) {
            Ok(identity) => Ok(Some(identity)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

#[derive(Default)]
pub(crate) struct ObservedProviders {
    paths: BTreeMap<PathBuf, Option<ProviderFileIdentity>>,
    private: Option<PrivateFiles>,
}

impl ObservedProviders {
    pub(crate) fn new(private: Option<PrivateFiles>) -> Self {
        Self {
            paths: BTreeMap::new(),
            private,
        }
    }

    pub(crate) fn read(
        &mut self,
        kind: &str,
        name: &str,
        path: &Path,
    ) -> Result<Vec<u8>, ConfigError> {
        if let Some(private) = &self.private {
            let file = private.open(path)?;
            let metadata = file.metadata().map_err(|source| ConfigError::Read {
                path: path.into(),
                source,
            })?;
            let identity = ProviderFileIdentity::from_metadata(metadata);
            match self.paths.entry(path.into()) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Some(identity));
                }
                std::collections::btree_map::Entry::Occupied(slot)
                    if slot.get().as_ref() != Some(&identity) =>
                {
                    return Err(ConfigError::Invalid(
                        "provider changed during validation [provider-cache-conflict]".into(),
                    ));
                }
                _ => {}
            }
            return bounded_bytes(file, path, MAX_PROVIDER_BYTES);
        }
        self.observe(path)?;
        crate::fetch::read_bounded(kind, name, path)
    }

    pub(crate) fn observe(&mut self, path: &Path) -> Result<(), ConfigError> {
        if !self.paths.contains_key(path) {
            self.paths.insert(
                path.to_path_buf(),
                ProviderFileIdentity::at(path, self.private.as_ref())?,
            );
        }
        Ok(())
    }

    pub(crate) fn is_missing(&mut self, path: &Path) -> Result<bool, ConfigError> {
        self.observe(path)?;
        Ok(self.paths.get(path).is_some_and(Option::is_none))
    }

    pub(crate) fn verify(&self) -> Result<(), ConfigError> {
        for (path, identity) in &self.paths {
            if ProviderFileIdentity::at(path, self.private.as_ref())? != *identity {
                return Err(ConfigError::Invalid(format!(
                    "provider file {} changed during validation [provider-cache-conflict]",
                    path.display(),
                )));
            }
        }
        Ok(())
    }
}

pub type DirectSeedFetcher<'a> =
    dyn Fn(Url, HeaderMap, bool) -> Result<Vec<u8>, ProviderRefreshError> + 'a;

/// Fetch a literal-IP DIRECT seed and keep the final response metadata.
pub type DirectSeedResponseFetcher<'a> =
    dyn Fn(Url, HeaderMap, bool) -> Result<ProviderDownload, ProviderRefreshError> + 'a;

/// Fetch a seed through a resolved outbound in the current startup routing table.
pub type ProviderSeedFetcher<'a> =
    dyn Fn(&Config, &str, Url, HeaderMap) -> Result<Vec<u8>, ProviderRefreshError> + 'a;

/// Fetch a routed seed and keep the final response metadata.
pub type ProviderSeedResponseFetcher<'a> =
    dyn Fn(&Config, &str, Url, HeaderMap) -> Result<ProviderDownload, ProviderRefreshError> + 'a;

/// Load saved select members keyed by ASCII-lowercase group name before routed bootstrap.
/// Errors must be safe to include in configuration warnings.
pub type SelectionLoader<'a> = dyn Fn() -> Result<BTreeMap<String, String>, &'static str> + 'a;

#[derive(Clone, Copy)]
pub(crate) enum SeedFetcher<'a> {
    LiteralDirect(&'a DirectSeedResponseFetcher<'a>),
    Routed(
        &'a ProviderSeedResponseFetcher<'a>,
        Option<&'a SelectionLoader<'a>>,
    ),
    #[cfg(target_os = "linux")]
    CacheOnly(&'a SelectionLoader<'a>),
}

pub(crate) struct ProviderFiles<'a> {
    staged: BTreeMap<PathBuf, Vec<u8>>,
    allow_download: bool,
    options: ConfigLoadOptions,
    embedded: bool,
    bootstrap: Option<SeedFetcher<'a>>,
    bootstrap_config: Option<Config>,
    pub(crate) selections: Option<BTreeMap<String, String>>,
    /// Accepted metadata, including an absent header, for HTTP proxy providers
    /// in this load.
    pub(crate) subscriptions: BTreeMap<String, Option<SubscriptionInfo>>,
    pub(crate) ignored_group_defaults: BTreeSet<String>,
    pub(crate) isolated_udp_disabled: BTreeSet<String>,
    selection_error: Option<&'static str>,
    selections_loaded: bool,
    capture: bool,
    strict_dns: bool,
    staged_bytes: Cell<u64>,
    observed: RefCell<ObservedProviders>,
    pub(crate) inputs: RefCell<ProviderInputs>,
    input_paths: Option<Vec<PathBuf>>,
}

impl<'a> ProviderFiles<'a> {
    #[cfg(test)]
    pub(crate) fn load(bootstrap: Option<&'a DirectSeedResponseFetcher<'a>>) -> Self {
        Self::with_options(
            bootstrap.map(SeedFetcher::LiteralDirect),
            ConfigLoadOptions::default(),
            None,
        )
    }

    pub(crate) fn with_options(
        bootstrap: Option<SeedFetcher<'a>>,
        options: ConfigLoadOptions,
        private: Option<PrivateFiles>,
    ) -> Self {
        Self {
            staged: BTreeMap::new(),
            allow_download: options.allow_network,
            options,
            embedded: private.is_some(),
            bootstrap,
            bootstrap_config: None,
            selections: Some(BTreeMap::new()),
            subscriptions: BTreeMap::new(),
            ignored_group_defaults: BTreeSet::new(),
            isolated_udp_disabled: BTreeSet::new(),
            selection_error: None,
            selections_loaded: false,
            capture: false,
            strict_dns: false,
            staged_bytes: Cell::new(0),
            inputs: RefCell::default(),
            observed: RefCell::new(ObservedProviders::new(private)),
            input_paths: None,
        }
    }

    pub(crate) fn set_input_paths(&mut self, paths: Option<Vec<PathBuf>>) {
        self.input_paths = paths;
    }

    pub(crate) fn with_candidate(
        mut self,
        path: &Path,
        bytes: Vec<u8>,
    ) -> Result<Self, ConfigError> {
        self.allow_download = false;
        self.observed.get_mut().observe(path)?;
        self.staged.insert(path.into(), bytes);
        Ok(self)
    }

    pub(crate) fn embedded(&self) -> bool {
        self.embedded
    }

    fn cache_only(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self.bootstrap, Some(SeedFetcher::CacheOnly(_)))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(crate) fn record_outbound_udp(&mut self, name: &str, udp: Option<bool>) {
        match udp {
            Some(false) => {
                self.isolated_udp_disabled.insert(name.to_owned());
            }
            Some(true) | None => {
                self.isolated_udp_disabled.remove(name);
            }
        }
    }

    pub(crate) fn check_definition(&self, kind: &str, has_url: bool) -> Result<(), ConfigError> {
        if !self.options.allow_network && (kind.eq_ignore_ascii_case("http") || has_url) {
            return Err(ConfigError::Unsupported(
                "remote providers are disabled for this configuration".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn set_download_policy(&mut self, capture: bool, strict_dns: bool) {
        self.capture = capture;
        self.strict_dns = strict_dns;
    }

    pub(crate) fn load_selections(&mut self, enabled: bool, warnings: &mut Vec<String>) {
        let loader = match self.bootstrap {
            Some(SeedFetcher::Routed(_, loader)) => loader,
            #[cfg(target_os = "linux")]
            Some(SeedFetcher::CacheOnly(load)) => Some(load),
            _ => None,
        };
        if enabled && let Some(load) = loader {
            if !self.selections_loaded {
                self.selections_loaded = true;
                self.selections = load()
                    .inspect_err(|error| self.selection_error = Some(*error))
                    .ok();
            }
            if let Some(error) = self.selection_error {
                warnings.push(error.into());
            }
        }
    }

    pub(crate) fn restart_parse(&mut self) {
        self.ignored_group_defaults.clear();
        let inputs = self.inputs.get_mut();
        let deferred = std::mem::take(&mut inputs.deferred);
        *inputs = ProviderInputs::default();
        inputs.deferred = deferred;
    }

    pub(crate) fn needs_routed_bootstrap_config(&self) -> bool {
        // Keep the original declarations across routed seed rounds.
        self.bootstrap_config.is_none()
            && self.allow_download
            && matches!(self.bootstrap, Some(SeedFetcher::Routed(..)))
    }

    pub(crate) fn set_bootstrap_config(&mut self, mut config: Config, base: Option<&Path>) {
        config.ensure_builtins();
        if config.geosite_path.is_none() {
            config.geosite_path = crate::geo::discover_geosite_path(base);
        }
        self.bootstrap_config = Some(config);
    }

    pub(crate) fn into_staging(self) -> (BTreeMap<PathBuf, Vec<u8>>, ObservedProviders) {
        (self.staged, self.observed.into_inner())
    }

    pub(crate) fn open_http(
        &mut self,
        kind: &str,
        name: &str,
        selector: Option<&str>,
        url: &str,
        path: &Path,
        headers: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), ConfigError> {
        self.check_definition("http", true)?;
        validate_http_url(url, kind, name)?;
        validate_headers(headers, kind, name)?;
        if let Some(inputs) = &self.input_paths {
            match cache_conflicts_with_input(path, inputs) {
                Ok(true) => {
                    return Err(ConfigError::Invalid(
                        "HTTP provider cache would overwrite a configuration file \
                         [provider-cache-path]"
                            .into(),
                    ));
                }
                Ok(false) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(ConfigError::Invalid(
                        "cannot resolve HTTP provider cache path [provider-cache-path]".into(),
                    ));
                }
            }
        }
        let routed = if let Some(selector) = selector {
            validate_selector(kind, name, ProxyProviderKind::Http, Some(selector))?;
            Some((selector, routed_request(kind, name, url, headers)?))
        } else {
            None
        };
        if self.staged.contains_key(path) || !self.observed.get_mut().is_missing(path)? {
            return Ok(());
        }

        if self.cache_only() {
            return Err(ConfigError::Invalid(format!(
                "offline check requires a cache for {kind} {name:?} at {} [provider-cache-missing]",
                path.display()
            )));
        }
        let source = if kind == ProviderSource::Proxy.label() {
            ProviderSource::Proxy
        } else {
            ProviderSource::Rule
        };
        if self.is_deferred(source, name, path) {
            return Ok(());
        }

        // The legacy client can resolve even a literal seed's redirect via system DNS.
        // Keep the data route DIRECT, but use the engine's same-origin transport.
        let request = match routed {
            None if self.strict_dns => Some((DIRECT, routed_request(kind, name, url, headers)?)),
            other => other,
        };
        let result = if let Some((route, (url, headers))) = request {
            let cache_required = || {
                if selector.is_none() {
                    return ConfigError::Invalid(format!(
                        "{kind} `{name}` needs engine DNS or a seed cache in strict mode [dns-strict-provider]"
                    ));
                }
                let reason = if self.selections.is_none() {
                    " (saved choices unavailable [profile-selected-invalid])"
                } else {
                    ""
                };
                ConfigError::Invalid(format!(
                    "{kind} `{name}` uses download selector `{route}` and needs a seed cache at {}{reason} [provider-route-cache-required]",
                    path.display()
                ))
            };
            match self.bootstrap.filter(|_| self.allow_download) {
                Some(SeedFetcher::Routed(fetcher, _)) => {
                    let config = self.bootstrap_config.as_ref().ok_or_else(cache_required)?;
                    let Some(outbound) = bootstrap_outbound(config, route)? else {
                        if self.selections.is_none() {
                            return Err(cache_required());
                        }
                        self.defer(source, name, path, PENDING_ROUTE);
                        return Ok(());
                    };
                    fetcher(config, outbound, url, headers)
                }
                Some(SeedFetcher::LiteralDirect(fetcher))
                    if route.eq_ignore_ascii_case(DIRECT)
                        && matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) =>
                {
                    fetcher(url, headers, self.capture)
                }
                _ => return Err(cache_required()),
            }
        } else {
            if !self.allow_download {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` has no cached file at {} [provider-cache-missing]",
                    path.display()
                )));
            }
            crate::refresh::download_direct_provider_response(kind, name, url, headers)
        };
        self.accept_download(source, name, path, result)?;
        Ok(())
    }

    /// Revisit pending requests once the usual parser has expanded locally available nodes.
    /// A request that reaches its transport is never retried in the same load.
    pub(crate) fn resume_routed_seeds(
        &mut self,
        groups: &[crate::mihomo::MihomoGroup],
        config: &Config,
    ) -> Result<bool, ConfigError> {
        let (Some(SeedFetcher::Routed(fetcher, _)), Some(startup), Some(selections)) =
            (self.bootstrap, &self.bootstrap_config, &self.selections)
        else {
            return Ok(false);
        };
        let inputs = self.inputs.get_mut();
        let pending: Vec<_> = inputs
            .deferred
            .iter()
            .filter(|(_, entry)| entry.code == PENDING_ROUTE)
            .map(|(key, _)| key.clone())
            .collect();
        if pending.is_empty() {
            return Ok(false);
        }
        // Check deferred cache ownership before staging any bodies. Rule
        // targets can still resolve once those bodies expand into members.
        let mut ownership = ProviderInputs::default();
        ownership.deferred.clone_from(&inputs.deferred);
        ownership.identify_shared_paths(config, self.embedded);
        ownership.validate(config)?;
        let startup = Config {
            outbounds: config.outbounds.clone(),
            groups: bootstrap_expanded_groups(groups, config, inputs, selections),
            ..startup.clone()
        };
        let mut staged = false;
        for (source, name) in pending {
            let (selector, url, path, headers) = match source {
                ProviderSource::Proxy => {
                    let Some(spec) = config.proxy_providers.get(&name) else {
                        continue;
                    };
                    (&spec.proxy, &spec.url, &spec.path, &spec.headers)
                }
                ProviderSource::Rule => {
                    let Some(spec) = config.rule_provider_caches.get(&name) else {
                        continue;
                    };
                    (&spec.proxy, &spec.url, &spec.path, &spec.headers)
                }
            };
            let (Some(selector), Some(url)) = (selector, url) else {
                continue;
            };
            let Some(outbound) = bootstrap_outbound(&startup, selector)? else {
                continue;
            };
            let (url, headers) = routed_request(source.label(), &name, url, headers)?;
            staged |= self.accept_download(
                source,
                &name,
                path,
                fetcher(&startup, outbound, url, headers),
            )?;
        }
        Ok(staged)
    }

    fn defer(&mut self, source: ProviderSource, name: &str, path: &Path, code: &'static str) {
        self.inputs.get_mut().deferred.insert(
            (source, name.to_owned()),
            DeferredProvider {
                path: path.to_owned(),
                code,
            },
        );
    }

    fn accept_download(
        &mut self,
        source: ProviderSource,
        name: &str,
        path: &Path,
        result: Result<ProviderDownload, ProviderRefreshError>,
    ) -> Result<bool, ConfigError> {
        let kind = source.label();
        let ProviderDownload {
            body,
            subscription_info,
        } = match result {
            Ok(download) => download,
            Err(error) if error.is_temporary() => {
                self.defer(source, name, path, error.code());
                return Ok(false);
            }
            Err(error) => {
                return Err(ConfigError::Invalid(format!(
                    "{kind} {name:?} initial download failed [{}]",
                    error.code()
                )));
            }
        };
        self.account_bytes(kind, name, body.len())?;
        self.staged.insert(path.to_path_buf(), body);
        // Only an accepted HTTP proxy provider response may contribute metadata,
        // keyed by canonical name so rule providers cannot collide with it.
        if source == ProviderSource::Proxy {
            self.subscriptions
                .insert(name.to_owned(), subscription_info);
        }
        self.inputs
            .get_mut()
            .deferred
            .remove(&(source, name.to_owned()));
        Ok(true)
    }

    pub(crate) fn is_deferred(&self, source: ProviderSource, name: &str, path: &Path) -> bool {
        self.inputs
            .borrow()
            .deferred
            .get(&(source, name.to_owned()))
            .is_some_and(|entry| entry.path == path)
    }

    fn account_bytes(&self, kind: &str, name: &str, bytes: usize) -> Result<(), ConfigError> {
        let next_size = self.staged_bytes.get().saturating_add(bytes as u64);
        if bytes as u64 > MAX_PROVIDER_BYTES || next_size > MAX_STAGED_BYTES {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` exceeds the provider bootstrap staging limit [provider-cache-size]"
            )));
        }
        self.staged_bytes.set(next_size);
        Ok(())
    }

    pub(crate) fn read_text(
        &self,
        kind: &str,
        name: &str,
        path: &Path,
    ) -> Result<String, ConfigError> {
        let text = if let Some(bytes) = self.staged.get(path) {
            std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` candidate at {} is not valid UTF-8",
                    path.display()
                ))
            })?
        } else if kind == ProviderSource::Proxy.label()
            && self.is_deferred(ProviderSource::Proxy, name, path)
        {
            // Let the frontend build the usual proxy-provider metadata without recording a body.
            return Ok("proxies: []".into());
        } else {
            let bytes = self.observed.borrow_mut().read(kind, name, path)?;
            if self.embedded {
                self.account_bytes(kind, name, bytes.len())?;
            }
            String::from_utf8(bytes).map_err(|error| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` file {} is not valid UTF-8: {error}",
                    path.display()
                ))
            })?
        };
        self.inputs
            .borrow_mut()
            .digests
            .insert(path.to_owned(), Sha256::digest(text.as_bytes()).into());
        Ok(text)
    }

    /// Read a provider body as bytes, for formats such as MRS that are not
    /// UTF-8 text. Rule providers are validated before this is called, so the
    /// deferred proxy-provider placeholder does not apply here.
    pub(crate) fn read_bytes(
        &self,
        kind: &str,
        name: &str,
        path: &Path,
    ) -> Result<Vec<u8>, ConfigError> {
        let bytes = if let Some(bytes) = self.staged.get(path) {
            bytes.clone()
        } else {
            let bytes = self.observed.borrow_mut().read(kind, name, path)?;
            if self.embedded {
                self.account_bytes(kind, name, bytes.len())?;
            }
            bytes
        };
        self.inputs
            .borrow_mut()
            .digests
            .insert(path.to_owned(), Sha256::digest(&bytes).into());
        Ok(bytes)
    }
}

struct StagedSeed<'a> {
    path: &'a Path,
    bytes: &'a [u8],
    temp: PathBuf,
    staged: ProviderFileIdentity,
    linked: Option<ProviderFileIdentity>,
}

impl StagedSeed<'_> {
    fn link(&mut self) -> std::io::Result<()> {
        if ProviderFileIdentity::from_metadata(fs::symlink_metadata(&self.temp)?) != self.staged {
            return Err(std::io::Error::other("staged provider file changed"));
        }
        match fs::hard_link(&self.temp, self.path) {
            Ok(()) => {
                // Linking advances ctime. Keep the staging name as an inode pin until commit.
                let metadata = fs::symlink_metadata(&self.temp)?;
                #[cfg(unix)]
                if !self.staged.same_inode(&metadata) {
                    return Err(std::io::Error::other("staged provider file changed"));
                }
                let linked = ProviderFileIdentity::from_metadata(metadata);
                if linked.len != self.staged.len || linked.modified != self.staged.modified {
                    return Err(std::io::Error::other(
                        "provider file changed during publication",
                    ));
                }
                self.linked = Some(linked);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // An identical cache created by another writer is never ours to roll back.
                if crate::fetch::read_bounded("provider", "seed", self.path)
                    .is_ok_and(|current| current == self.bytes)
                {
                    Ok(())
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for StagedSeed<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let Ok(temp) = fs::symlink_metadata(&self.temp) else {
                return;
            };
            if !self.staged.same_inode(&temp) {
                return;
            }
            // CACHE_PUBLICATION excludes other in-process publishers. Leave external
            // replacements, symlinks and in-place edits alone on any mismatch.
            if let Some(owner) = &self.linked
                && ProviderFileIdentity::from_metadata(temp) == *owner
                && fs::symlink_metadata(self.path)
                    .is_ok_and(|current| ProviderFileIdentity::from_metadata(current) == *owner)
            {
                let _ = fs::remove_file(self.path);
            }
        }
        let _ = fs::remove_file(&self.temp);
    }
}

// Hold CACHE_PUBLICATION across all links and the last fallible publication step.
pub(crate) fn publish_seeds(
    seeds: &BTreeMap<PathBuf, Vec<u8>>,
    commit: impl FnOnce() -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    for (path, bytes) in seeds {
        if path.try_exists().map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })? && !crate::fetch::read_bounded("provider", "seed", path)
            .is_ok_and(|current| current == *bytes)
        {
            return Err(ConfigError::Invalid(format!(
                "provider cache {} appeared during bootstrap [provider-cache-conflict]",
                path.display()
            )));
        }
    }
    let failure = |path: &Path, source: std::io::Error| {
        ConfigError::Invalid(format!(
            "failed to publish provider seed at {}: {source} [provider-cache-write]",
            path.display()
        ))
    };
    let mut staged = Vec::with_capacity(seeds.len());
    for (path, bytes) in seeds {
        let (temp, metadata) = stage_cache(path, bytes).map_err(|error| failure(path, error))?;
        staged.push(StagedSeed {
            path,
            bytes,
            temp,
            staged: ProviderFileIdentity::from_metadata(metadata),
            linked: None,
        });
    }
    for seed in &mut staged {
        seed.link().map_err(|error| failure(seed.path, error))?;
    }
    commit()?;
    for seed in &mut staged {
        seed.linked = None;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn late_seed_link_failure_removes_earlier_links_and_temps() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a");
        let last = dir.path().join("b");
        // A dangling link passes the existence check but prevents no-clobber publication.
        symlink("missing", &last).unwrap();
        let seeds = BTreeMap::from([(first.clone(), vec![1]), (last.clone(), vec![2])]);
        let error = publish_seeds(&seeds, || panic!("commit after failed link")).unwrap_err();
        assert!(error.to_string().contains("[provider-cache-write]"));
        assert!(!first.exists());
        assert_eq!(fs::read_link(last).unwrap(), Path::new("missing"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn seed_rollback_preserves_existing_replaced_and_edited_caches() {
        let dir = tempfile::tempdir().unwrap();
        let [existing, replaced, edited, owned] = ["a", "b", "c", "d"].map(|p| dir.path().join(p));
        let seeds = [&existing, &replaced, &edited, &owned]
            .into_iter()
            .map(|p| (p.clone(), vec![1]))
            .collect();
        let replacement = dir.path().join("replacement");
        fs::write(&existing, [1]).unwrap();
        fs::write(&replacement, [1]).unwrap();
        let inode = |path: &Path| fs::metadata(path).unwrap().ino();
        let originals = [inode(&existing), inode(&replacement)];
        let result = publish_seeds(&seeds, || {
            assert_eq!(fs::metadata(&owned).unwrap().mode() & 0o777, 0o600);
            fs::rename(&replacement, &replaced).unwrap();
            fs::write(&edited, [2, 3]).unwrap();
            Err(ConfigError::Invalid("synthetic commit failure".into()))
        });
        assert!(result.is_err());
        assert_eq!([inode(&existing), inode(&replaced)], originals);
        assert_eq!(fs::read(edited).unwrap(), [2, 3]);
        assert!(!owned.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }
}
