use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use http::HeaderMap;
use sha2::{Digest, Sha256};

use crate::provider_update::ProviderInputs;
use url::Url;

use crate::fetch::{
    MAX_PROVIDER_BYTES, fetch, read_text, redact_url, routed_request, seed_atomic,
    validate_headers, validate_http_url,
};
use crate::model::{DIRECT, ProxyProviderKind};
use crate::provider_routes::validate_selector;
use crate::{ConfigError, ProviderRefreshError};

// A single load can hold more than one missing provider before validating it.
const MAX_STAGED_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) static CACHE_PUBLICATION: Mutex<()> = Mutex::new(());

#[derive(PartialEq, Eq)]
struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl FileIdentity {
    fn at(path: &Path) -> Result<Option<Self>, ConfigError> {
        match fs::metadata(path) {
            Ok(metadata) => {
                #[cfg(unix)]
                use std::os::unix::fs::MetadataExt;
                Ok(Some(Self {
                    len: metadata.len(),
                    modified: metadata.modified().ok(),
                    #[cfg(unix)]
                    inode: (
                        metadata.dev(),
                        metadata.ino(),
                        metadata.ctime(),
                        metadata.ctime_nsec(),
                    ),
                }))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

#[derive(Default)]
pub(crate) struct ObservedProviders(BTreeMap<PathBuf, Option<FileIdentity>>);

impl ObservedProviders {
    pub(crate) fn observe(&mut self, path: &Path) -> Result<(), ConfigError> {
        if !self.0.contains_key(path) {
            self.0.insert(path.to_path_buf(), FileIdentity::at(path)?);
        }
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<(), ConfigError> {
        for (path, identity) in &self.0 {
            if FileIdentity::at(path)? != *identity {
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

pub(crate) struct ProviderFiles<'a> {
    staged: BTreeMap<PathBuf, Vec<u8>>,
    allow_download: bool,
    bootstrap: Option<&'a DirectSeedFetcher<'a>>,
    capture: bool,
    staged_bytes: u64,
    observed: RefCell<ObservedProviders>,
    pub(crate) inputs: RefCell<ProviderInputs>,
}

impl<'a> ProviderFiles<'a> {
    pub(crate) fn load(bootstrap: Option<&'a DirectSeedFetcher<'a>>) -> Self {
        Self {
            staged: BTreeMap::new(),
            allow_download: true,
            bootstrap,
            capture: false,
            staged_bytes: 0,
            inputs: RefCell::default(),
            observed: RefCell::default(),
        }
    }

    pub(crate) fn candidate(path: &Path, bytes: Vec<u8>) -> Result<Self, ConfigError> {
        let mut observed = ObservedProviders::default();
        observed.observe(path)?;
        Ok(Self {
            staged: BTreeMap::from([(path.to_path_buf(), bytes)]),
            allow_download: false,
            bootstrap: None,
            capture: false,
            staged_bytes: 0,
            inputs: RefCell::default(),
            observed: RefCell::new(observed),
        })
    }

    pub(crate) fn set_capture(&mut self, capture: bool) {
        self.capture = capture;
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
        validate_http_url(url, kind, name)?;
        validate_headers(headers, kind, name)?;
        let routed = if let Some(selector) = selector {
            validate_selector(kind, name, ProxyProviderKind::Http, Some(selector))?;
            Some(routed_request(kind, name, url, headers)?)
        } else {
            None
        };
        if self.staged.contains_key(path)
            || path.try_exists().map_err(|source| ConfigError::Read {
                path: path.to_path_buf(),
                source,
            })?
        {
            return Ok(());
        }

        let bytes = if let Some(((url, headers), selector)) = routed.zip(selector) {
            let fetcher = self.bootstrap.filter(|_| {
                self.allow_download
                    && selector.eq_ignore_ascii_case(DIRECT)
                    && matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)))
            });
            let Some(fetcher) = fetcher else {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` uses download selector `{selector}` and needs a seed cache at {} [provider-route-cache-required]",
                    path.display()
                )));
            };
            fetcher(url, headers, self.capture).map_err(|error| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` could not bootstrap through DIRECT: {error} [{}]",
                    error.code()
                ))
            })?
        } else {
            if !self.allow_download {
                return Err(ConfigError::Invalid(format!(
                    "{kind} `{name}` has no cached file at {} [provider-cache-missing]",
                    path.display()
                )));
            }
            fetch(url, headers).map_err(|error| {
                ConfigError::Invalid(format!(
                    "{kind} `{name}` failed to fetch {}: {error} [{}]",
                    redact_url(url),
                    error.code()
                ))
            })?
        };
        let next_size = self.staged_bytes.saturating_add(bytes.len() as u64);
        if bytes.len() as u64 > MAX_PROVIDER_BYTES || next_size > MAX_STAGED_BYTES {
            return Err(ConfigError::Invalid(format!(
                "{kind} `{name}` exceeds the provider bootstrap staging limit [provider-cache-size]"
            )));
        }
        self.staged_bytes = next_size;
        self.staged.insert(path.to_path_buf(), bytes);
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
        } else {
            self.observed.borrow_mut().observe(path)?;
            read_text(kind, name, path)?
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
