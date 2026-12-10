use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use http::HeaderMap;
use sha2::{Digest, Sha256};

use crate::embedded::{PrivateFiles, bounded_bytes};
use crate::load::ConfigLoadOptions;
use crate::provider_update::{DeferredProvider, ProviderInputs, ProviderSource};
use url::Url;

use crate::fetch::{
    MAX_PROVIDER_BYTES, routed_request, seed_atomic, validate_headers, validate_http_url,
};
use crate::model::{DIRECT, ProxyProviderKind};
use crate::provider_routes::{bootstrap_outbound, validate_selector};
use crate::{Config, ConfigError, ProviderRefreshError};

// A single load can hold more than one missing provider before validating it.
const MAX_STAGED_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) static CACHE_PUBLICATION: Mutex<()> = Mutex::new(());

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

/// Fetch a seed through a resolved outbound in the static startup routing table.
pub type ProviderSeedFetcher<'a> =
    dyn Fn(&Config, &str, Url, HeaderMap) -> Result<Vec<u8>, ProviderRefreshError> + 'a;

/// Load saved select members keyed by ASCII-lowercase group name before routed bootstrap.
/// Errors must be safe to include in configuration warnings.
pub type SelectionLoader<'a> = dyn Fn() -> Result<BTreeMap<String, String>, &'static str> + 'a;

#[derive(Clone, Copy)]
pub(crate) enum SeedFetcher<'a> {
    LiteralDirect(&'a DirectSeedFetcher<'a>),
    Routed(&'a ProviderSeedFetcher<'a>, Option<&'a SelectionLoader<'a>>),
}

pub(crate) struct ProviderFiles<'a> {
    staged: BTreeMap<PathBuf, Vec<u8>>,
    allow_download: bool,
    options: ConfigLoadOptions,
    embedded: bool,
    bootstrap: Option<SeedFetcher<'a>>,
    bootstrap_config: Option<Config>,
    pub(crate) selections: Option<BTreeMap<String, String>>,
    selection_error: Option<&'static str>,
    selections_loaded: bool,
    capture: bool,
    staged_bytes: Cell<u64>,
    observed: RefCell<ObservedProviders>,
    pub(crate) inputs: RefCell<ProviderInputs>,
}

impl<'a> ProviderFiles<'a> {
    #[cfg(test)]
    pub(crate) fn load(bootstrap: Option<&'a DirectSeedFetcher<'a>>) -> Self {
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
            selection_error: None,
            selections_loaded: false,
            capture: false,
            staged_bytes: Cell::new(0),
            inputs: RefCell::default(),
            observed: RefCell::new(ObservedProviders::new(private)),
        }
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

    pub(crate) fn check_definition(&self, kind: &str, has_url: bool) -> Result<(), ConfigError> {
        if !self.options.allow_network && (kind.eq_ignore_ascii_case("http") || has_url) {
            return Err(ConfigError::Unsupported(
                "remote providers are disabled for this configuration".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn set_capture(&mut self, capture: bool) {
        self.capture = capture;
    }

    pub(crate) fn load_selections(&mut self, enabled: bool, warnings: &mut Vec<String>) {
        if enabled && let Some(SeedFetcher::Routed(_, Some(load))) = self.bootstrap {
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
        let inputs = self.inputs.get_mut();
        let deferred = std::mem::take(&mut inputs.deferred);
        *inputs = ProviderInputs::default();
        inputs.deferred = deferred;
    }

    pub(crate) fn uses_routed_bootstrap(&self) -> bool {
        self.allow_download && matches!(self.bootstrap, Some(SeedFetcher::Routed(..)))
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
        let routed = if let Some(selector) = selector {
            validate_selector(kind, name, ProxyProviderKind::Http, Some(selector))?;
            Some(routed_request(kind, name, url, headers)?)
        } else {
            None
        };
        if self.staged.contains_key(path) || !self.observed.get_mut().is_missing(path)? {
            return Ok(());
        }
        let source = if kind == ProviderSource::Proxy.label() {
            ProviderSource::Proxy
        } else {
            ProviderSource::Rule
        };
        if self.is_deferred(source, name, path) {
            return Ok(());
        }

        let result = if let Some(((url, headers), selector)) = routed.zip(selector) {
            let cache_required = || {
                let reason = if self.selections.is_none() {
                    " (saved choices unavailable [profile-selected-invalid])"
                } else {
                    ""
                };
                ConfigError::Invalid(format!(
                    "{kind} `{name}` uses download selector `{selector}` and needs a seed cache at {}{reason} [provider-route-cache-required]",
                    path.display()
                ))
            };
            match self.bootstrap.filter(|_| self.allow_download) {
                Some(SeedFetcher::Routed(fetcher, _)) => {
                    let config = self.bootstrap_config.as_ref().ok_or_else(cache_required)?;
                    let outbound =
                        bootstrap_outbound(config, selector)?.ok_or_else(cache_required)?;
                    fetcher(config, outbound, url, headers)
                }
                Some(SeedFetcher::LiteralDirect(fetcher))
                    if selector.eq_ignore_ascii_case(DIRECT)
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
            crate::refresh::download_direct_provider(kind, name, url, headers)
        };
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(error) if error.is_temporary() => {
                self.inputs.get_mut().deferred.insert(
                    (source, name.to_owned()),
                    DeferredProvider {
                        path: path.to_owned(),
                        code: error.code(),
                    },
                );
                return Ok(());
            }
            Err(error) => {
                return Err(ConfigError::Invalid(format!(
                    "{kind} {name:?} initial download failed [{}]",
                    error.code()
                )));
            }
        };
        self.account_bytes(kind, name, bytes.len())?;
        self.staged.insert(path.to_path_buf(), bytes);
        Ok(())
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
}

// Called with the publication lock held. Check every destination before writing any.
pub(crate) fn publish_seeds(seeds: BTreeMap<PathBuf, Vec<u8>>) -> Result<(), ConfigError> {
    for (path, bytes) in &seeds {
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
    for (path, bytes) in seeds {
        seed_atomic(&path, &bytes).map_err(|source| {
            ConfigError::Invalid(format!(
                "failed to publish provider seed at {}: {source} [provider-cache-write]",
                path.display()
            ))
        })?;
    }
    Ok(())
}
