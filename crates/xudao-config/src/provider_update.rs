use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use xudao_rules::Rule;

use crate::provider_files::{CACHE_PUBLICATION, ObservedProviders};
use crate::providers::{ProviderBehavior, ProviderFormat, parse_provider};
use crate::refresh::store_provider_cache;
use crate::{Config, ConfigError, ProviderCacheStatus, ProviderRefreshError, ProxyProviderKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderSource {
    Proxy,
    Rule,
}

impl ProviderSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Proxy => "proxy provider",
            Self::Rule => "rule provider",
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderInputs {
    pub(crate) digests: BTreeMap<PathBuf, [u8; 32]>,
    uses: Vec<RuleSetUse>,
    shared_paths: BTreeSet<PathBuf>,
}

#[derive(Clone, PartialEq, Eq)]
struct RuleSetUse {
    name: String,
    target: String,
    range: Range<usize>,
}

impl ProviderInputs {
    pub(crate) fn identify_shared_paths(&mut self, config: &Config, private: bool) {
        let paths = config
            .proxy_providers
            .values()
            .map(|p| &p.path)
            .chain(config.rule_provider_caches.values().map(|p| &p.path));
        let mut seen = BTreeMap::new();
        for path in paths {
            // Private paths are absolute, component-checked and symlink-free.
            let canonical = if private {
                path.clone()
            } else {
                path.canonicalize()
                    .or_else(|_| {
                        let parent = path.parent().unwrap_or(Path::new("."));
                        parent
                            .canonicalize()
                            .map(|p| p.join(path.file_name().unwrap_or_default()))
                    })
                    .unwrap_or_else(|_| path.clone())
            };
            if let Some(other) = seen.insert(canonical, path) {
                self.shared_paths.insert(other.clone());
                self.shared_paths.insert(path.clone());
            }
        }
    }

    pub(crate) fn record_use(&mut self, name: &str, target: &str, start: usize, len: usize) {
        self.uses.push(RuleSetUse {
            name: name.to_owned(),
            target: target.to_owned(),
            range: start..start + len,
        });
    }
}

/// A named update validated against one active configuration. The runtime builds
/// the engine and checks the generation before committing the cache and state.
pub struct PreparedProviderUpdate {
    pub config: Option<Config>,
    /// Compatibility and validation warnings from a changed candidate.
    pub warnings: Vec<String>,
    path: PathBuf,
    download: Option<Vec<u8>>,
    observed: ObservedProviders,
}

impl PreparedProviderUpdate {
    /// Verify the local input, commit the cache and install the already built
    /// state under the same publication lock as a prepared reload.
    pub fn publish(
        self,
        install: impl FnOnce(),
    ) -> Result<ProviderCacheStatus, ProviderRefreshError> {
        let _publication = CACHE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.observed.verify().map_err(|_| conflict())?;
        let cache = match self.download {
            Some(bytes) => store_provider_cache("provider", "", &self.path, &bytes)?,
            None => ProviderCacheStatus::Unchanged,
        };
        install();
        Ok(cache)
    }
}

fn invalid() -> ProviderRefreshError {
    ProviderRefreshError::new(
        "provider-candidate-invalid",
        "provider content or its dependent configuration is invalid",
    )
}

fn conflict() -> ProviderRefreshError {
    ProviderRefreshError::new(
        "provider-cache-conflict",
        "provider file changed during validation",
    )
}

impl Config {
    /// Stage the bytes of one provider. `rules` is the active rule list, which
    /// the runtime moves out of `Config` when building its routing snapshot.
    pub fn prepare_provider_update(
        &self,
        rules: &[Rule],
        source: ProviderSource,
        name: &str,
        download: Option<Vec<u8>>,
    ) -> Result<PreparedProviderUpdate, ProviderRefreshError> {
        let (kind, path) = match source {
            ProviderSource::Proxy => self.proxy_providers.get(name).map(|p| (p.kind, &p.path)),
            ProviderSource::Rule => self
                .rule_provider_caches
                .get(name)
                .map(|p| (p.kind, &p.path)),
        }
        .ok_or_else(|| ProviderRefreshError::new("provider-not-found", "unknown provider"))?;
        let original = self.provider_source.as_deref().ok_or_else(|| {
            ProviderRefreshError::new(
                "provider-validation-source-required",
                "provider refresh needs a loaded configuration source",
            )
        })?;
        if download.is_some() != (kind == ProxyProviderKind::Http) {
            return Err(invalid());
        }
        // A single-path commit cannot independently update two registrations
        // backed by the same cache. Full reload can validate all uses together.
        if original.inputs.shared_paths.contains(path) {
            return Err(ProviderRefreshError::new(
                "provider-path-shared",
                "providers sharing a path require a configuration reload",
            ));
        }
        let mut observed = ObservedProviders::new(original.private.clone());
        observed.observe(path).map_err(|_| conflict())?;
        let bytes = match download {
            Some(bytes) => bytes,
            None => observed.read(source.label(), name, path).map_err(|_| {
                ProviderRefreshError::new(
                    "provider-file-read",
                    "could not read provider file within the size limit",
                )
            })?,
        };
        if bytes.len() as u64 > crate::MAX_PROVIDER_BYTES {
            return Err(ProviderRefreshError::new(
                "fetch-too-large",
                "provider response exceeds the cache size limit",
            ));
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let mut warnings = Vec::new();
        let config = if original.inputs.digests.get(path) == Some(&digest) {
            None
        } else {
            let mut config = self.clone();
            let mut next = original.clone();
            match source {
                ProviderSource::Proxy => {
                    let mut files = original
                        .files(None)
                        .with_candidate(path, bytes.clone())
                        .map_err(|_| conflict())?;
                    crate::mihomo::replace_proxy_provider(
                        &next.text,
                        next.base.as_deref(),
                        &mut files,
                        name,
                        &mut config,
                        &mut warnings,
                    )
                    .map_err(|_| invalid())?;
                    config.rules = rules.to_vec();
                }
                ProviderSource::Rule => next
                    .replace_rule_provider(&mut config, rules, name, path, &bytes, &mut warnings)
                    .map_err(|_| invalid())?,
            }
            // The running snapshot already owns its listener topology. An embedder
            // can normalize a desktop source before starting the engine as well.
            let embedded = next.private.is_some() || self.inbounds.is_empty();
            crate::load::validate(&config, &mut warnings, next.format, embedded)
                .map_err(|_| invalid())?;
            next.inputs.digests.insert(path.clone(), digest);
            config.provider_source = Some(Arc::new(next));
            Some(config)
        };
        Ok(PreparedProviderUpdate {
            config,
            warnings,
            path: path.clone(),
            download: (kind == ProxyProviderKind::Http).then_some(bytes),
            observed,
        })
    }
}

impl crate::ProviderConfigSource {
    fn replace_rule_provider(
        &mut self,
        config: &mut Config,
        active: &[Rule],
        name: &str,
        path: &Path,
        bytes: &[u8],
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        let invalid = || ConfigError::Invalid("inconsistent rule provider metadata".into());
        let metadata = config.rule_providers.get_mut(name).ok_or_else(invalid)?;
        let provider = parse_provider(
            name,
            path,
            ProviderFormat::parse(&metadata.format).ok_or_else(invalid)?,
            ProviderBehavior::parse(&metadata.behavior).ok_or_else(invalid)?,
            std::str::from_utf8(bytes).map_err(|_| invalid())?,
        )?;
        let mut rules = Vec::with_capacity(active.len());
        let mut cursor = 0;
        let mut used = false;
        for binding in &mut self.inputs.uses {
            rules.extend_from_slice(
                active
                    .get(cursor..binding.range.start)
                    .ok_or_else(invalid)?,
            );
            let start = rules.len();
            if binding.name == name {
                used = true;
                rules.extend(provider.expand(name, &binding.target)?);
            } else {
                rules.extend_from_slice(active.get(binding.range.clone()).ok_or_else(invalid)?);
            }
            cursor = binding.range.end;
            binding.range = start..rules.len();
        }
        rules.extend_from_slice(active.get(cursor..).ok_or_else(invalid)?);
        if !used {
            provider.validate_unused(name)?;
        }
        metadata.rule_count = if used { provider.len() } else { 0 };
        config.rules = rules;
        self.expand_geo(config, warnings)
    }
}
