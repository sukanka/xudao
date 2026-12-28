use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use sha2::{Digest, Sha256};
use xudao_common::subscription::{ProviderDownload, SubscriptionInfo};
use xudao_rules::Rule;

use crate::provider_files::{CACHE_PUBLICATION, ObservedProviders, cache_conflicts_with_input};
use crate::providers::{ProviderBehavior, ProviderFormat, parse_provider};
use crate::refresh::store_provider_cache;
use crate::subscription_cache::SubscriptionCache;
use crate::{Config, ConfigError, ProviderCacheStatus, ProviderRefreshError, ProxyProviderKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

/// Accepted metadata for one HTTP proxy provider. Cloning shares the slot, so a
/// same-body refresh can publish new headers into the current snapshot without
/// rebuilding it.
struct SubscriptionSlot {
    path: PathBuf,
    cache: SubscriptionCache,
    info: Mutex<Option<SubscriptionInfo>>,
}

impl SubscriptionSlot {
    fn new(path: &Path, cache: SubscriptionCache, info: Option<SubscriptionInfo>) -> Arc<Self> {
        Arc::new(Self {
            path: path.to_owned(),
            cache,
            info: Mutex::new(info),
        })
    }

    fn get(&self) -> Option<SubscriptionInfo> {
        *self.info.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn store(&self, info: Option<SubscriptionInfo>) {
        *self.info.lock().unwrap_or_else(PoisonError::into_inner) = info;
    }
}

impl PartialEq for SubscriptionSlot {
    fn eq(&self, other: &Self) -> bool {
        // Acquire one lock at a time; a slot may already be locked by the caller.
        std::ptr::eq(self, other) || self.get() == other.get()
    }
}

impl Eq for SubscriptionSlot {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AutoMemberUsage {
    pub(crate) members: usize,
    pub(crate) bytes: usize,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderInputs {
    pub(crate) digests: BTreeMap<PathBuf, [u8; 32]>,
    pub(crate) deferred: BTreeMap<(ProviderSource, String), DeferredProvider>,
    pub(crate) groups_without_static_members: BTreeSet<String>,
    pub(crate) guarded_selections: BTreeMap<String, GuardedSelection>,
    /// Sorted canonical names of usable top-level proxies, excluding provider-
    /// contributed nodes and the `DIRECT`/`REJECT` builtins. Kept only when a
    /// group uses automatic inclusion, so provider updates can replay it.
    pub(crate) top_level_proxies: Vec<String>,
    /// ASCII-lowercase names explicitly declared by the TOML overlay. Provider
    /// updates must not re-expand or replace these native groups from YAML.
    pub(crate) native_group_names: BTreeSet<String>,
    /// Accepted automatic-expansion usage keyed by ASCII-lowercase group name.
    /// Provider updates carry the entries of groups they do not rebuild.
    pub(crate) auto_usage: BTreeMap<String, AutoMemberUsage>,
    /// Accepted HTTP proxy provider metadata keyed by canonical provider name.
    subscriptions: BTreeMap<String, Arc<SubscriptionSlot>>,
    uses: Vec<RuleSetUse>,
    shared_paths: BTreeSet<PathBuf>,
    sub_rule_rules: usize,
    sub_rule_bytes: usize,
    dns_uses: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeferredProvider {
    pub(crate) path: PathBuf,
    pub(crate) code: &'static str,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GuardedSelection {
    pub(crate) member: String,
    pub(crate) saved: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct RuleSetUse {
    name: String,
    target: String,
    range: Range<usize>,
    no_resolve: bool,
    guard: Option<Rule>,
    guard_bytes: usize,
    entry_bytes: usize,
    budget_units: usize,
    compiled_guard: Option<Rule>,
}

impl ProviderInputs {
    pub(crate) fn is_deferred(&self, source: ProviderSource, name: &str) -> bool {
        self.deferred.contains_key(&(source, name.to_owned()))
    }

    pub(crate) fn validate(&self, config: &Config) -> Result<(), ConfigError> {
        let implicit_global = crate::load::implicit_global_available(config);
        for binding in &self.uses {
            if binding.range.is_empty()
                && !crate::load::is_rule_route_target(config, &binding.target, implicit_global)
            {
                return Err(ConfigError::Invalid(format!(
                    "RULE-SET `{}` targets unknown outbound or group `{}`",
                    binding.name, binding.target
                )));
            }
        }
        if self
            .deferred
            .values()
            .any(|entry| self.shared_paths.contains(&entry.path))
        {
            return Err(ConfigError::Invalid(
                "a deferred provider shares its cache path [provider-path-shared]".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn identify_shared_paths(&mut self, config: &Config, private: bool) {
        let paths = config
            .proxy_providers
            .values()
            // Inline payloads have no origin and never join a shared-path check.
            .filter(|p| p.kind != ProxyProviderKind::Inline)
            .map(|p| &p.path)
            .chain(
                config
                    .rule_provider_caches
                    .values()
                    .filter(|p| p.kind != ProxyProviderKind::Inline)
                    .map(|p| &p.path),
            );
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
        self.record_guarded_use(name, target, start, len, false, None);
    }

    pub(crate) fn record_dns_use(&mut self, name: &str) {
        self.dns_uses.insert(name.to_string());
    }

    pub(crate) fn record_guarded_use(
        &mut self,
        name: &str,
        target: &str,
        start: usize,
        len: usize,
        no_resolve: bool,
        guard: Option<Rule>,
    ) -> usize {
        let index = self.uses.len();
        self.uses.push(RuleSetUse {
            name: name.to_owned(),
            target: target.to_owned(),
            range: start..start + len,
            no_resolve,
            guard,
            guard_bytes: 0,
            entry_bytes: 0,
            budget_units: 1,
            compiled_guard: None,
        });
        index
    }

    pub(crate) fn record_guarded_budget(
        &mut self,
        index: usize,
        guard_bytes: usize,
        entry_bytes: usize,
        budget_units: usize,
    ) {
        if let Some(use_entry) = self.uses.get_mut(index) {
            use_entry.guard_bytes = guard_bytes;
            use_entry.entry_bytes = entry_bytes;
            use_entry.budget_units = budget_units;
        }
    }

    pub(crate) fn account_sub_rules(&mut self, rules: usize, bytes: usize) {
        self.sub_rule_rules = self.sub_rule_rules.saturating_add(rules);
        self.sub_rule_bytes = self.sub_rule_bytes.saturating_add(bytes);
    }

    /// Only the first registration downloads a missing path. Other filters can
    /// use that same staged body and header only for the same HTTP source.
    pub(crate) fn init_subscriptions(
        &mut self,
        config: &Config,
        seeds: &BTreeMap<String, Option<SubscriptionInfo>>,
    ) {
        let by_path: BTreeMap<_, _> = seeds
            .iter()
            .filter_map(|(name, &info)| {
                let origin = config.proxy_providers.get(name)?;
                Some((&origin.path, (origin, info)))
            })
            .collect();
        for (name, provider) in &config.proxy_providers {
            if provider.kind != ProxyProviderKind::Http
                || self.is_deferred(ProviderSource::Proxy, name)
            {
                continue;
            }
            let Some(digest) = self.digests.get(&provider.path) else {
                continue;
            };
            let cache = SubscriptionCache::new(provider, digest);
            let info = if let Some((origin, info)) = by_path.get(&provider.path) {
                // A different source must neither inherit nor clear the seed's attribute.
                if origin.url != provider.url || origin.headers != provider.headers {
                    continue;
                }
                *info
            } else {
                cache.read(&provider.path).unwrap_or_default()
            };
            self.subscriptions.insert(
                name.clone(),
                SubscriptionSlot::new(&provider.path, cache, info),
            );
        }
    }

    pub(crate) fn reload_subscriptions(&self) {
        for slot in self.subscriptions.values() {
            if let Ok(info) = slot.cache.read(&slot.path) {
                slot.store(info);
            }
        }
    }

    fn subscription_info(&self, name: &str) -> Option<SubscriptionInfo> {
        self.subscriptions.get(name)?.get()
    }
}

/// A named update validated against one active configuration. The runtime builds
/// the engine and checks the generation before committing the cache and state.
pub struct PreparedProviderUpdate {
    pub config: Option<Config>,
    /// Compatibility and validation warnings from a changed candidate.
    pub warnings: Vec<String>,
    path: PathBuf,
    download: Option<ProviderDownload>,
    subscription: Option<SubscriptionCommit>,
    observed: ObservedProviders,
    input_paths: Option<Arc<[PathBuf]>>,
}

/// Staged metadata committed only after the cache write succeeds. A changed
/// body already carries its info in the fresh candidate slot, so only an
/// accepted unchanged body needs to mutate the active slot here.
struct SubscriptionCommit {
    cache: SubscriptionCache,
    active_slot: Option<Arc<SubscriptionSlot>>,
}

impl PreparedProviderUpdate {
    /// HTTP response bytes for revalidating the candidate after a geo update.
    pub fn downloaded_bytes(&self) -> Option<&[u8]> {
        self.download
            .as_ref()
            .map(|download| download.body.as_slice())
    }

    /// The full download, including metadata, for rebuilding a stale candidate.
    pub fn downloaded_provider(&self) -> Option<&ProviderDownload> {
        self.download.as_ref()
    }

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
        if let Some(inputs) = &self.input_paths {
            match cache_conflicts_with_input(&self.path, inputs) {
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
        let cache = match &self.download {
            Some(download) => store_provider_cache("provider", "", &self.path, &download.body)?,
            None => ProviderCacheStatus::Unchanged,
        };
        // A rejected or unwritten body must leave the previous metadata intact.
        if let Some(commit) = self.subscription {
            let info = self
                .download
                .as_ref()
                .and_then(|download| download.subscription_info);
            commit.cache.write(&self.path, info);
            if let Some(slot) = commit.active_slot {
                slot.store(info);
            }
        }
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
        self.prepare_provider_download(rules, source, name, download.map(ProviderDownload::from))
    }

    /// Stage one provider download, including any subscription metadata from its
    /// final response. Metadata for an accepted body is committed only after the
    /// cache write succeeds, and a failed update never changes the previous one.
    pub fn prepare_provider_download(
        &self,
        rules: &[Rule],
        source: ProviderSource,
        name: &str,
        download: Option<ProviderDownload>,
    ) -> Result<PreparedProviderUpdate, ProviderRefreshError> {
        let (kind, path) = match source {
            ProviderSource::Proxy => self.proxy_providers.get(name).map(|p| (p.kind, &p.path)),
            ProviderSource::Rule => self
                .rule_provider_caches
                .get(name)
                .map(|p| (p.kind, &p.path)),
        }
        .ok_or_else(|| ProviderRefreshError::new("provider-not-found", "unknown provider"))?;
        if kind == ProxyProviderKind::Inline {
            return Err(ProviderRefreshError::new(
                "provider-not-refreshable",
                "inline providers have no refresh source",
            ));
        }
        let original = self.provider_source.as_deref().ok_or_else(|| {
            ProviderRefreshError::new(
                "provider-validation-source-required",
                "provider refresh needs a loaded configuration source",
            )
        })?;
        if download.is_some() != (kind == ProxyProviderKind::Http) {
            return Err(invalid());
        }
        if kind == ProxyProviderKind::Http {
            original.check_cache_path(path)?;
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
        let (bytes, subscription_info) = match download {
            Some(ProviderDownload {
                body,
                subscription_info,
            }) => (body, subscription_info),
            None => (
                observed.read(source.label(), name, path).map_err(|_| {
                    ProviderRefreshError::new(
                        "provider-file-read",
                        "could not read provider file within the size limit",
                    )
                })?,
                None,
            ),
        };
        if bytes.len() as u64 > crate::MAX_PROVIDER_BYTES {
            return Err(ProviderRefreshError::new(
                "fetch-too-large",
                "provider response exceeds the cache size limit",
            ));
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let provider = match source {
            ProviderSource::Proxy => self.proxy_providers.get(name),
            ProviderSource::Rule => None,
        };
        // Metadata is exclusively an HTTP proxy provider concern, and private
        // embedded caches must never be reached through a host path.
        let eligible = source == ProviderSource::Proxy
            && kind == ProxyProviderKind::Http
            && original.private.is_none();
        let unchanged = original.inputs.digests.get(path) == Some(&digest);
        // Only an accepted unchanged body mutates the active slot; a changed body
        // carries metadata in its fresh candidate slot.
        let active_slot = if eligible && unchanged {
            original.inputs.subscriptions.get(name).cloned()
        } else {
            None
        };
        let subscription = match (eligible, provider) {
            (true, Some(provider)) => Some(SubscriptionCommit {
                cache: SubscriptionCache::new(provider, &digest),
                active_slot,
            }),
            _ => None,
        };
        let mut warnings = Vec::new();
        let config = if unchanged {
            None
        } else {
            let mut config = self.clone();
            let mut next = original.clone();
            next.inputs.deferred.remove(&(source, name.to_owned()));
            if let Some(commit) = &subscription {
                next.inputs.subscriptions.insert(
                    name.to_owned(),
                    SubscriptionSlot::new(path, commit.cache.clone(), subscription_info),
                );
            }
            match source {
                ProviderSource::Proxy => {
                    let mut files = original
                        .files(None)
                        .with_candidate(path, bytes.clone())
                        .map_err(|_| conflict())?;
                    let (groups, auto_usage) = crate::mihomo::replace_proxy_provider(
                        &next,
                        &mut files,
                        name,
                        &mut config,
                        &mut warnings,
                    )
                    .map_err(|_| invalid())?;
                    next.inputs.auto_usage = auto_usage;
                    crate::provider_routes::guard_deferred_selections(
                        &groups,
                        &mut config,
                        &mut next.inputs,
                        None,
                    );
                    config.rules = rules.to_vec();
                }
                ProviderSource::Rule => next
                    .replace_rule_provider(&mut config, rules, name, path, &bytes, &mut warnings)
                    .map_err(|_| invalid())?,
            }
            // The running snapshot already owns its listener topology. An embedder
            // can normalize a desktop source before starting the engine as well.
            let embedded = next.private.is_some() || self.inbounds.is_empty();
            // A rule target named GLOBAL must not switch between an explicit
            // leaf and the synthesized selector during a provider update.
            let global_target = config.rules.iter().any(|rule| rule.target() == "GLOBAL")
                || next
                    .inputs
                    .uses
                    .iter()
                    .any(|binding| binding.target == "GLOBAL");
            if global_target
                && crate::load::explicit_global(self) != crate::load::explicit_global(&config)
            {
                return Err(invalid());
            }
            next.inputs.validate(&config).map_err(|_| invalid())?;
            next.inputs.digests.insert(path.clone(), digest);
            config.provider_source = Some(Arc::new(next));
            #[cfg(target_os = "linux")]
            if source == ProviderSource::Rule
                && kind == ProxyProviderKind::Http
                && config.adds_pending_geo_codes(rules)
            {
                return Err(ProviderRefreshError::new(
                    "provider-geo-pending",
                    "new provider codes cannot be validated until the geo database is available",
                ));
            }
            crate::load::validate(&config, &mut warnings, original.format, embedded)
                .map_err(|_| invalid())?;
            Some(config)
        };
        Ok(PreparedProviderUpdate {
            config,
            warnings,
            path: path.clone(),
            download: (kind == ProxyProviderKind::Http).then_some(ProviderDownload {
                body: bytes,
                subscription_info,
            }),
            subscription,
            observed,
            input_paths: original.cache_exclusions(),
        })
    }

    /// Store metadata for caches whose bodies were accepted during bootstrap.
    /// Only accepted subscriptions bound to actual seed files are written, and
    /// `None` clears a stale attribute.
    pub(crate) fn persist_seed_subscriptions(&self, seeds: &BTreeMap<PathBuf, Vec<u8>>) {
        if seeds.is_empty() {
            return;
        }
        let Some(source) = self.provider_source.as_deref() else {
            return;
        };
        if source.private.is_some() {
            return;
        }
        for slot in source.inputs.subscriptions.values() {
            if seeds.contains_key(&slot.path) {
                slot.cache.write(&slot.path, slot.get());
            }
        }
    }

    /// Accepted metadata for a canonical HTTP proxy provider name.
    pub fn subscription_info(&self, name: &str) -> Option<SubscriptionInfo> {
        self.provider_source
            .as_ref()?
            .inputs
            .subscription_info(name)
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
            bytes,
        )?;
        let dns_used = self.inputs.dns_uses.contains(name);
        let dns_matcher = if dns_used {
            Some(provider.domain_matcher(name, warnings)?)
        } else {
            None
        };
        let new_len = provider.emitted_len();
        let new_units = new_len.max(1);
        let mut rules_total = self.inputs.sub_rule_rules;
        let mut bytes_total = self.inputs.sub_rule_bytes;
        for binding in &self.inputs.uses {
            if binding.name == name && binding.guard.is_some() {
                let per_entry = binding.guard_bytes.saturating_add(binding.entry_bytes);
                rules_total = rules_total
                    .saturating_sub(binding.budget_units)
                    .saturating_add(new_units);
                bytes_total = bytes_total
                    .saturating_sub(binding.budget_units.saturating_mul(per_entry))
                    .saturating_add(new_units.saturating_mul(per_entry));
            }
        }
        if rules_total > crate::mihomo::MAX_SUB_RULE_RULES
            || bytes_total as u64 > crate::MAX_CONFIG_BYTES
        {
            return Err(ConfigError::Invalid(
                "guarded RULE-SET update exceeds the sub-rule rule or byte limit".into(),
            ));
        }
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
                let mut expanded =
                    provider.expand_with(name, &binding.target, binding.no_resolve)?;
                if binding.guard.is_some() {
                    let active_guard = (!binding.range.is_empty())
                        .then(|| active.get(binding.range.start))
                        .flatten()
                        .and_then(|rule| match rule {
                            Rule::And { rules, .. } => rules.first().cloned(),
                            _ => None,
                        });
                    let guard = active_guard
                        .or_else(|| binding.compiled_guard.clone())
                        .or_else(|| binding.guard.clone());
                    if let Some(guard) = guard {
                        binding.compiled_guard = Some(guard.clone());
                        expanded = expanded
                            .into_iter()
                            .map(|rule| Rule::And {
                                rules: vec![guard.clone(), rule],
                                target: binding.target.clone(),
                            })
                            .collect();
                    }
                }
                binding.budget_units = new_units;
                rules.extend(expanded);
            } else {
                rules.extend_from_slice(active.get(binding.range.clone()).ok_or_else(invalid)?);
            }
            cursor = binding.range.end;
            binding.range = start..rules.len();
        }
        rules.extend_from_slice(active.get(cursor..).ok_or_else(invalid)?);
        let routing_used = used;
        let used = routing_used || dns_used;
        if !used {
            provider.validate_unused(name)?;
        }
        if routing_used {
            self.inputs.sub_rule_rules = rules_total;
            self.inputs.sub_rule_bytes = bytes_total;
        }
        metadata.rule_count = if used { provider.len() } else { 0 };
        config.rules = rules;
        if let Some(matcher) = dns_matcher {
            config.dns_rule_sets.insert(name.to_string(), matcher);
        }
        if crate::geo::has_unexpanded_asn(&config.rules) {
            return Err(ConfigError::Unsupported(
                "a provider update introduced IP-ASN rules; reload with a local ASN database"
                    .to_string(),
            ));
        }
        self.expand_geo(config, warnings)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{GeoDatabase, prepare_daemon_config};
    use geosite_rs::{GeoSite, GeoSiteList, encode_geosite};
    use std::fs;

    #[test]
    fn http_rule_updates_preserve_the_cache_for_pending_geo_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile.yaml");
        let cache = dir.path().join("rules.txt");
        let cached = "GEOSITE,GOOD\nGEOIP,US\n";
        fs::write(&cache, cached).unwrap();
        fs::write(
            &profile,
            r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geox-url: {geosite: https://data.invalid/site, geoip: https://data.invalid/ip}
rule-providers:
  feed: {type: http, path: rules.txt, url: 'https://rules.invalid/secret', behavior: classical, format: text}
rules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']
"#,
        )
        .unwrap();
        let mut active = prepare_daemon_config(&profile, dir.path(), None, &|_, _| {
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        })
        .unwrap()
        .publish()
        .unwrap()
        .config;
        let rules = std::mem::take(&mut active.rules);
        let prepare = |config: &Config, rules: &[Rule], body: &str| {
            config.prepare_provider_update(rules, ProviderSource::Rule, "feed", Some(body.into()))
        };
        for body in ["GEOSITE,ABSENT\n", "NOT,((GEOIP,ABSENT))\n"] {
            let error = prepare(&active, &rules, body)
                .and_then(|update| update.publish(|| {}))
                .expect_err("a new code must be checked before replacing the cache");
            assert_eq!(error.code(), "provider-geo-pending");
            assert!(!error.to_string().contains("ABSENT"));
            assert!(!error.to_string().contains("secret"));
            assert_eq!(fs::read_to_string(&cache).unwrap(), cached);
        }
        for body in [
            "GEOIP,us,no-resolve\nGEOSITE,good\n",
            "DOMAIN,new.example\n",
            "GEOIP,PRIVATE\nGEOIP,LAN\n",
        ] {
            prepare(&active, &rules, body).expect("no new unresolved codes");
        }

        let sites = encode_geosite(GeoSiteList {
            entry: ["GOOD", "NEW"]
                .map(|code| GeoSite {
                    country_code: code.into(),
                    ..GeoSite::default()
                })
                .into(),
        });
        let retry = active
            .prepare_pending_geo(&rules, GeoDatabase::Site, &|_, _| Ok(sites.clone()))
            .unwrap()
            .unwrap();
        let recovered = retry.config.clone();
        retry.publish(|| {}).unwrap();
        assert!(matches!(recovered.rules[0], Rule::GeoSiteSet { .. }));
        assert!(recovered.geo_pending(GeoDatabase::Ip));
        let update = |body| prepare(&recovered, &recovered.rules, body)?.publish(|| {});
        let error = update("GEOSITE,ABSENT\n").unwrap_err();
        assert_eq!(error.code(), "provider-candidate-invalid");
        update("GEOSITE,NEW\n").expect("the available database can validate new codes");
        assert_eq!(fs::read_to_string(&cache).unwrap(), "GEOSITE,NEW\n");
    }

    #[test]
    fn guarded_rule_set_update_preserves_order_guard_and_no_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let provider = dir.path().join("ips.yaml");
        fs::write(&provider, "payload:\n  - 10.0.0.0/8\n").unwrap();
        let profile = dir.path().join("profile.yaml");
        fs::write(
            &profile,
            "mixed-port: 7890\nrule-providers:\n  private: {type: file, behavior: ipcidr, path: ips.yaml}\nsub-rules:\n  web:\n    - RULE-SET,private,DIRECT,no-resolve\n    - DOMAIN,example.com,REJECT\nrules:\n  - SUB-RULE,(DST-PORT,443),web\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let mut config = crate::load_from_path(&profile).unwrap().config;
        let rules = std::mem::take(&mut config.rules);
        fs::write(&provider, "payload:\n  - 203.0.113.0/24\n").unwrap();
        let mut update = config
            .prepare_provider_update(&rules, ProviderSource::Rule, "private", None)
            .expect("stage guarded update");
        let updated = update.config.take().expect("changed candidate");
        update.publish(|| {}).expect("publish guarded update");
        assert_eq!(updated.rules.len(), 3);
        match &updated.rules[0] {
            Rule::And { rules, target } => {
                assert_eq!(target, "DIRECT");
                assert!(matches!(&rules[0], Rule::DstPort { value: 443, .. }));
                match &rules[1] {
                    Rule::RuleSet {
                        matcher: xudao_rules::RuleSetMatcher::Ip(matcher),
                        ..
                    } => {
                        assert!(matcher.contains("203.0.113.1".parse().unwrap()));
                        assert!(!matcher.contains("10.1.2.3".parse().unwrap()));
                    }
                    other => panic!("expected refreshed IP set, got {other:?}"),
                }
                assert!(rules[1].no_resolve());
            }
            other => panic!("expected preserved guard, got {other:?}"),
        }
        assert!(matches!(&updated.rules[1], Rule::And { target, .. } if target == "REJECT"));
        assert_eq!(
            fs::read_to_string(&provider).unwrap(),
            "payload:\n  - 203.0.113.0/24\n"
        );
    }

    #[test]
    fn deferred_guarded_classical_alternating_updates_keep_own_guard() {
        let dir = tempfile::tempdir().unwrap();
        let remote = dir.path().join("remote.yaml");
        fs::write(&remote, "payload: []\n").unwrap();
        let profile = dir.path().join("profile.yaml");
        fs::write(
            &profile,
            "mixed-port: 7890\nrule-providers:\n  remote: {type: file, behavior: classical, path: remote.yaml}\nsub-rules:\n  a:\n    - RULE-SET,remote,REJECT,no-resolve\n  b:\n    - DOMAIN,other.test,DIRECT\nrules:\n  - SUB-RULE,(DST-PORT,443),a\n  - SUB-RULE,(DST-PORT,80),b\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let mut config = crate::load_from_path(&profile).unwrap().config;
        for body in [
            "payload:\n  - DOMAIN,hit.test\n",
            "payload: []\n",
            "payload:\n  - DOMAIN,hit.test\n",
        ] {
            fs::write(&remote, body).unwrap();
            let rules = config.rules.clone();
            let mut update = config
                .prepare_provider_update(&rules, ProviderSource::Rule, "remote", None)
                .expect("stage deferred guarded update");
            let updated = update.config.take().unwrap_or_else(|| config.clone());
            update
                .publish(|| {})
                .expect("publish deferred guarded update");
            config = updated;
            let hit = config.rules.iter().find(|rule| matches!(rule, Rule::And { rules, .. } if matches!(&rules[1], Rule::Domain { value, .. } if value == "hit.test")));
            if body.contains("hit.test") {
                match hit.expect("guarded hit rule") {
                    Rule::And { rules, target } => {
                        assert_eq!(target, "REJECT");
                        assert!(matches!(&rules[0], Rule::DstPort { value: 443, .. }));
                    }
                    other => panic!("expected guarded rule, got {other:?}"),
                }
            }
            assert!(config.rules.iter().any(|rule| matches!(rule, Rule::And { rules, target } if target == "DIRECT" && matches!(&rules[0], Rule::DstPort { value: 80, .. }))));
        }
    }

    #[test]
    fn invalid_mrs_rule_update_keeps_the_old_snapshot() {
        const MRS_DOMAIN_EXACT: &str = "28b52ffd0400ed0100b4024d5253010002016000010001ad555555555418676d726f6f632e2e65656c6c70706d6d6161787865652e2b06003333d249b872a326011672c99c164ebc7719";
        const MRS_DOMAIN_FORMS: &str = "28b52ffd04009d020014044d525301000701000000420cd0000255c556aaaaaaa8aa1aad00266d6f632e6465786c6c69697066776d662e61752a7873652e2e2b2b61622e2e70616565642e2a06002b03cf1c4827b19a0458c825735ad8466107";
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile.yaml");
        let cache = dir.path().join("rules.mrs");
        let cached = hex::decode(MRS_DOMAIN_EXACT).unwrap();
        fs::write(&cache, &cached).unwrap();
        fs::write(
            &profile,
            r#"
mixed-port: 7890
rule-providers:
  feed: {type: http, path: rules.mrs, url: 'https://rules.invalid/secret', behavior: domain, format: mrs}
rules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']
"#,
        )
        .unwrap();
        let active = prepare_daemon_config(&profile, dir.path(), None, &|_, _| {
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        })
        .unwrap()
        .publish()
        .unwrap()
        .config;
        let prepare = |body: Vec<u8>| {
            active.prepare_provider_update(&active.rules, ProviderSource::Rule, "feed", Some(body))
        };
        let update_candidate =
            |body: Vec<u8>| prepare(body).and_then(|prepared| prepared.publish(|| {}));
        let error = prepare(b"not an MRS rule set".to_vec())
            .and_then(|update| update.publish(|| {}))
            .unwrap_err();
        assert_eq!(error.code(), "provider-candidate-invalid");
        assert_eq!(fs::read(&cache).unwrap(), cached);
        assert_eq!(active.rule_providers["feed"].rule_count, 2);

        let error = update_candidate(Vec::new()).unwrap_err();
        assert_eq!(error.code(), "provider-candidate-invalid");
        assert_eq!(fs::read(&cache).unwrap(), cached);
        let truncated = cached[..cached.len() - 5].to_vec();
        let error = update_candidate(truncated).unwrap_err();
        assert_eq!(error.code(), "provider-candidate-invalid");
        assert_eq!(fs::read(&cache).unwrap(), cached);

        let changed = hex::decode(MRS_DOMAIN_FORMS).unwrap();
        let prepared = prepare(changed.clone()).expect("valid MRS update");
        let rebuilt = prepared.config.as_ref().expect("rebuilt snapshot");
        assert_eq!(rebuilt.rule_providers["feed"].rule_count, 7);
        assert_eq!(rebuilt.rule_providers["feed"].format, "mrs");
        prepared.publish(|| {}).expect("publish MRS update");
        assert_eq!(fs::read(&cache).unwrap(), changed);
    }

    #[test]
    fn file_provider_updates_preserve_adaptive_quic() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile.yaml");
        let cache = dir.path().join("rules.txt");
        fs::write(&cache, "DOMAIN,old.example\n").unwrap();
        fs::write(
            &profile,
            r#"
mixed-port: 7890
adaptive-quic: true
rule-providers:
  feed: {type: file, path: rules.txt, behavior: classical, format: text}
rules: ['RULE-SET,feed,REJECT', 'MATCH,DIRECT']
"#,
        )
        .unwrap();
        let active = prepare_daemon_config(&profile, dir.path(), None, &|_, _| {
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        })
        .unwrap()
        .publish()
        .unwrap()
        .config;
        assert!(active.adaptive_quic);
        fs::write(&cache, "DOMAIN,new.example\n").unwrap();
        let update = active
            .prepare_provider_update(&active.rules, ProviderSource::Rule, "feed", None)
            .expect("file provider update");
        let rebuilt = update
            .config
            .expect("a changed provider body rebuilds the snapshot");
        assert!(rebuilt.adaptive_quic);
    }

    #[test]
    fn dns_only_rule_provider_updates_refresh_or_roll_back() {
        let dir = tempfile::tempdir().unwrap();
        let provider = dir.path().join("names.yaml");
        let profile = dir.path().join("profile.yaml");
        fs::write(&provider, "payload:\n  - '+.old.test'\n").unwrap();
        fs::write(
            &profile,
            r#"
mixed-port: 7890
rule-providers:
  names: {type: file, behavior: domain, path: names.yaml}
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [1.1.1.1]
  fake-ip-filter: ['rule-set:names']
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let config = crate::load_from_path(&profile)
            .expect("DNS-only provider")
            .config;
        assert!(config.dns_rule_sets["names"].matches("a.old.test"));

        fs::write(&provider, "payload:\n  - '+.new.test'\n").unwrap();
        let mut update = config
            .prepare_provider_update(&config.rules, ProviderSource::Rule, "names", None)
            .expect("DNS-only update");
        let next = update.config.take().expect("changed DNS provider");
        assert!(next.dns_rule_sets["names"].matches("a.new.test"));
        assert!(!next.dns_rule_sets["names"].matches("a.old.test"));
        assert_eq!(next.rules, config.rules);

        for body in ["payload: [", "payload: []\n"] {
            fs::write(&provider, body).unwrap();
            let error = config
                .prepare_provider_update(&config.rules, ProviderSource::Rule, "names", None)
                .err()
                .expect("invalid DNS-only update");
            assert_eq!(error.code(), "provider-candidate-invalid", "{body}");
            assert!(config.dns_rule_sets["names"].matches("a.old.test"));
        }
    }
}
