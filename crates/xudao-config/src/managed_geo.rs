use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use url::{Position, Url};
use xudao_rules::Rule;

use crate::geo::{self, DnsGeoSites, GeoIpEntries, GeoSiteData, MAX_GEO_FILE_BYTES};
use crate::geo_cache::{GeoBundle, GeoCache, GeoEntry, GeoStage};
use crate::provider_files::CACHE_PUBLICATION;
use crate::{Config, ConfigError};

const MAX_URL_BYTES: usize = 8192;
const DEFAULT_INTERVAL_HOURS: u64 = 24;

/// Fetch one validated HTTP(S) origin. The daemon supplies its bounded
/// transport so the offline parsers have no automatic network path.
pub type GeoFetcher<'a> = dyn Fn(Url, bool) -> Result<Vec<u8>, ConfigError> + 'a;

#[derive(Clone, Copy)]
enum Database {
    Ip,
    Site,
}

impl Database {
    const ALL: [Self; 2] = [Self::Ip, Self::Site];

    fn index(self) -> usize {
        self as usize
    }

    fn key(self) -> &'static str {
        match self {
            Self::Ip => "geoip",
            Self::Site => "geosite",
        }
    }

    fn required(self, config: &Config, rules: &[Rule]) -> bool {
        match self {
            Self::Ip => rules.iter().any(|rule| geo::rule_needs_geoip(rule, true)),
            Self::Site => {
                rules.iter().any(|rule| geo::rule_needs_geosite(rule, true))
                    || !config.dns.geosite_codes().is_empty()
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ManagedGeo {
    paths: [Option<PathBuf>; 2],
    cache: Option<GeoCache>,
    bundle: Option<Arc<GeoBundle>>,
    sources: [Option<[u8; 32]>; 2],
    allow_refresh: bool,
    pub(crate) dns: Option<Arc<DnsGeoSites>>,
}

impl ManagedGeo {
    pub(crate) fn prepare_initial(
        config: &Config,
        base: &Path,
        fetch: Option<&GeoFetcher<'_>>,
    ) -> Result<(Option<Self>, Option<GeoPublication>), ConfigError> {
        if config.geodata_mode != Some(true) || config.geodata_loader.as_deref() != Some("standard")
        {
            return Ok((None, None));
        }
        let sources = Database::ALL.map(|db| {
            config
                .geox_url
                .get(db.key())
                .map(|url| Sha256::digest(url.as_bytes()).into())
        });
        if sources.iter().all(Option::is_none) {
            return Ok((None, None));
        }
        let mut geo = Self {
            paths: [
                geo::discover_geoip_path(config.geoip_path.as_deref(), Some(base)),
                geo::resolve_geosite_path(config.geosite_path.as_deref(), Some(base)),
            ],
            cache: None,
            bundle: None,
            sources,
            allow_refresh: false,
            dns: None,
        };
        let required = Database::ALL.map(|db| geo.required(db, config, &config.rules));
        if !required.contains(&true) {
            return Ok((fetch.is_some().then_some(geo), None));
        }
        let opened = geo.open_cache(config, base);
        match (fetch, opened) {
            (Some(_), Err(error)) => return Err(error),
            // The read-only cache is optional for legacy library callers.
            (None, Err(_)) => return Ok((None, None)),
            (_, Ok(())) => {}
        }
        let missing = Database::ALL.map(|db| required[db.index()] && geo.entry(db).is_none());
        let Some(fetch) = fetch else {
            let used_cache = Database::ALL
                .into_iter()
                .any(|db| required[db.index()] && !missing[db.index()]);
            return Ok((used_cache.then_some(geo), None));
        };
        geo.allow_refresh = true;
        let (geo, publication) = geo.prepare(config, fetch, unix_time(), missing)?;
        Ok((Some(geo), Some(publication)))
    }

    fn open_cache(&mut self, config: &Config, base: &Path) -> Result<(), ConfigError> {
        let cache = GeoCache::new(base)?;
        for path in self
            .paths
            .iter()
            .flatten()
            .chain(
                config
                    .proxy_providers
                    .values()
                    .map(|provider| &provider.path),
            )
            .chain(
                config
                    .rule_provider_caches
                    .values()
                    .map(|provider| &provider.path),
            )
        {
            cache.check_input(path)?;
        }
        self.bundle = cache.read()?;
        self.cache = Some(cache);
        Ok(())
    }

    fn required(&self, db: Database, config: &Config, rules: &[Rule]) -> bool {
        self.sources[db.index()].is_some()
            && self.paths[db.index()].is_none()
            && db.required(config, rules)
    }

    fn entry(&self, db: Database) -> Option<GeoEntry> {
        let entry = self.bundle.as_ref()?.entry(db.index())?;
        (Some(entry.source) == self.sources[db.index()]).then_some(entry)
    }

    fn due(&self, config: &Config, rules: &[Rule], now: u64, interval: u64) -> [bool; 2] {
        Database::ALL.map(|db| {
            self.required(db, config, rules)
                && self
                    .entry(db)
                    .is_none_or(|entry| now < entry.fetched || now - entry.fetched >= interval)
        })
    }

    fn prepare(
        mut self,
        config: &Config,
        fetch: &GeoFetcher<'_>,
        now: u64,
        changed: [bool; 2],
    ) -> Result<(Self, GeoPublication), ConfigError> {
        let Some(cache) = &self.cache else {
            return Err(ConfigError::Invalid(
                "managed geo cache is unavailable [geo-cache-io]".into(),
            ));
        };
        let previous = self.bundle.clone();
        let mut stage = None;
        if changed.contains(&true) {
            // Validate both configured URLs before opening any network connection.
            let mut urls = [None, None];
            for db in Database::ALL.into_iter().filter(|db| changed[db.index()]) {
                let raw = config.geox_url.get(db.key()).ok_or_else(|| {
                    ConfigError::Invalid(format!("missing geox-url.{} [geo-url]", db.key()))
                })?;
                urls[db.index()] = Some(parse_url(raw).ok_or_else(|| {
                    ConfigError::Invalid(format!("invalid geox-url.{} [geo-url]", db.key()))
                })?);
            }
            let capture = config.tun.as_ref().is_some_and(|tun| tun.enable)
                || config.inbounds.iter().any(|inbound| inbound.transparent);
            let mut downloads = [None, None];
            for db in Database::ALL {
                if let (Some(url), Some(source)) =
                    (urls[db.index()].take(), self.sources[db.index()])
                {
                    let bytes = fetch(url, capture)?;
                    let length = bytes.len() as u64;
                    if length == 0 || length > MAX_GEO_FILE_BYTES {
                        return Err(ConfigError::Invalid(format!(
                            "{} download is empty or exceeds the database size limit [geo-download-size]",
                            db.key()
                        )));
                    }
                    downloads[db.index()] = Some((
                        GeoEntry {
                            length,
                            fetched: now,
                            source,
                        },
                        bytes,
                    ));
                }
            }
            let staged = cache.stage(previous.as_deref(), downloads)?;
            self.bundle = Some(staged.bundle()?);
            stage = Some(staged);
        }
        let publication = GeoPublication {
            cache: cache.clone(),
            previous,
            stage,
        };
        Ok((self, publication))
    }

    pub(crate) fn apply_paths(&self, config: &mut Config) {
        config
            .geoip_path
            .clone_from(&self.paths[Database::Ip.index()]);
        config
            .geosite_path
            .clone_from(&self.paths[Database::Site.index()]);
    }

    pub(crate) fn verify_active(&self) -> Result<(), ConfigError> {
        if let Some(cache) = &self.cache {
            cache.verify(self.bundle.as_deref())?;
        }
        Ok(())
    }

    fn observe_refresh(
        &mut self,
        config: &Config,
        rules: &[Rule],
    ) -> Result<[bool; 2], ConfigError> {
        let Some(cache) = &self.cache else {
            return Ok([false; 2]);
        };
        let observed = cache.read()?;
        if observed == self.bundle {
            return Ok([false; 2]);
        }
        let required = Database::ALL.map(|db| self.required(db, config, rules));
        for db in Database::ALL.into_iter().filter(|db| required[db.index()]) {
            if let Some(entry) = observed
                .as_ref()
                .and_then(|bundle| bundle.entry(db.index()))
                && Some(entry.source) != self.sources[db.index()]
            {
                return Err(ConfigError::Invalid(
                    "managed geo cache uses a different configured origin [geo-cache-conflict]"
                        .into(),
                ));
            }
        }
        // Another process may have published fresh data while our snapshot
        // was active. Validate it against our own rules before adopting it.
        self.bundle = observed;
        Ok(required)
    }

    fn read(&self, db: Database) -> Result<Option<Vec<u8>>, ConfigError> {
        match (&self.bundle, self.entry(db)) {
            (Some(bundle), Some(_)) => bundle.read(db.index()),
            _ => Ok(None),
        }
    }

    fn load_ip(&self, codes: &BTreeSet<String>) -> Result<Option<GeoIpEntries>, ConfigError> {
        if let Some(path) = &self.paths[Database::Ip.index()] {
            return geo::load_geoip(path, codes).map(Some);
        }
        self.read(Database::Ip)?
            .map(|bytes| geo::decode_geoip_data(&bytes, &"from the managed cache", codes))
            .transpose()
    }

    fn load_site(&self) -> Result<Option<GeoSiteData>, ConfigError> {
        if let Some(path) = &self.paths[Database::Site.index()] {
            return GeoSiteData::load(path).map(Some);
        }
        self.read(Database::Site)?
            .map(|bytes| GeoSiteData::decode(&bytes, &"from the managed cache"))
            .transpose()
    }

    pub(crate) fn expand(
        &self,
        rules: Vec<Rule>,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<Rule>, ConfigError> {
        geo::expand_with_geo_data(
            rules,
            |codes| self.load_ip(codes),
            || self.load_site(),
            warnings,
        )
    }

    pub(crate) fn prepare_dns(&mut self, config: &Config) -> Result<(), ConfigError> {
        if self.dns.is_none() {
            let available = self.paths[Database::Site.index()].is_some()
                || self.entry(Database::Site).is_some();
            self.dns = geo::compile_dns_geosites(&config.dns, &config.rules, available, || {
                self.load_site()
            })?
            .map(Arc::new);
        }
        Ok(())
    }
}

pub(crate) struct GeoPublication {
    cache: GeoCache,
    previous: Option<Arc<GeoBundle>>,
    stage: Option<GeoStage>,
}

impl GeoPublication {
    pub(crate) fn verify(&self) -> Result<(), ConfigError> {
        self.cache.verify(self.previous.as_deref())
    }

    pub(crate) fn publish(&mut self) -> Result<(), ConfigError> {
        self.verify()?;
        if let Some(stage) = self.stage.as_mut() {
            stage.publish(&self.cache)?;
        }
        Ok(())
    }
}

/// A replacement for the geo inputs of one running configuration.
pub struct PreparedGeoUpdate {
    pub config: Config,
    publication: GeoPublication,
}

impl PreparedGeoUpdate {
    pub fn publish(mut self, install: impl FnOnce()) -> Result<(), ConfigError> {
        let _publication = CACHE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.publication.publish()?;
        install();
        Ok(())
    }
}

impl Config {
    pub fn geo_refresh_enabled(&self) -> bool {
        self.geo_refresh_interval().is_some()
            && self
                .provider_source
                .as_ref()
                .and_then(|source| source.managed_geo.as_ref())
                .is_some_and(|geo| geo.allow_refresh)
    }

    fn geo_refresh_interval(&self) -> Option<u64> {
        let hours = self
            .geo_update_interval_hours
            .unwrap_or(DEFAULT_INTERVAL_HOURS);
        (self.geo_auto_update == Some(true) && hours > 0).then_some(hours.saturating_mul(3600))
    }

    pub fn prepare_geo_refresh(
        &self,
        rules: &[Rule],
        fetch: &GeoFetcher<'_>,
    ) -> Result<Option<PreparedGeoUpdate>, ConfigError> {
        self.prepare_geo_refresh_at(rules, fetch, unix_time())
    }

    fn prepare_geo_refresh_at(
        &self,
        rules: &[Rule],
        fetch: &GeoFetcher<'_>,
        now: u64,
    ) -> Result<Option<PreparedGeoUpdate>, ConfigError> {
        let Some(interval) = self.geo_refresh_interval() else {
            return Ok(None);
        };
        let Some(source) = self.provider_source.as_ref() else {
            return Ok(None);
        };
        let Some(mut geo) = source.managed_geo.clone() else {
            return Ok(None);
        };
        if !geo.allow_refresh || !geo.due(self, rules, now, interval).contains(&true) {
            return Ok(None);
        }
        let adopted = geo.observe_refresh(self, rules)?;
        let downloaded = geo.due(self, rules, now, interval);
        let [adopted_ip, adopted_site] = adopted;
        let [downloaded_ip, downloaded_site] = downloaded;
        let changed = [adopted_ip || downloaded_ip, adopted_site || downloaded_site];
        if !changed.contains(&true) {
            return Ok(None);
        }
        let (mut geo, publication) = geo.prepare(self, fetch, now, downloaded)?;
        let mut config = self.clone();
        let mut warnings = Vec::new();
        config.rules = geo.expand(
            rules
                .iter()
                .cloned()
                .map(|rule| unexpand(rule, changed))
                .collect(),
            &mut warnings,
        )?;
        if changed[Database::Site.index()] {
            geo.dns = None;
            geo.prepare_dns(&config)?;
        }
        let mut source = (**source).clone();
        source.managed_geo = Some(geo);
        config.provider_source = Some(Arc::new(source));
        Ok(Some(PreparedGeoUpdate {
            config,
            publication,
        }))
    }
}

fn unexpand(rule: Rule, changed: [bool; 2]) -> Rule {
    let children = |rules: Vec<Rule>| {
        rules
            .into_iter()
            .map(|rule| unexpand(rule, changed))
            .collect()
    };
    match rule {
        Rule::GeoIpSet {
            code,
            no_resolve,
            target,
            ..
        } if changed[Database::Ip.index()] => Rule::GeoIp {
            code,
            no_resolve,
            target,
        },
        Rule::GeoSiteSet { code, target, .. } if changed[Database::Site.index()] => {
            Rule::GeoSite { code, target }
        }
        Rule::And { rules, target } => Rule::And {
            rules: children(rules),
            target,
        },
        Rule::Or { rules, target } => Rule::Or {
            rules: children(rules),
            target,
        },
        Rule::Not { rules, target } => Rule::Not {
            rules: children(rules),
            target,
        },
        rule => rule,
    }
}

fn parse_url(raw: &str) -> Option<Url> {
    if raw.len() > MAX_URL_BYTES
        || raw
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'\\')
    {
        return None;
    }
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let mut url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || url.port_or_known_default().is_none_or(|port| port == 0)
        || !url[Position::BeforeUsername..Position::BeforeHost].is_empty()
        || url.as_str().len() > MAX_URL_BYTES
    {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList};
    use std::cell::{Cell, RefCell};
    use std::fs;

    use crate::{PreparedConfig, prepare_daemon_config};

    const SETTINGS: &str = r#"
mixed-port: 7890
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: 24
geox-url:
  geoip: https://data.invalid/ip?version=first
  geosite: https://data.invalid/site
  mmdb: http://test-user@data.invalid/ignored?secret=ignored
  asn: unsupported://ignored
"#;
    const DNS: &str = r#"
dns:
  nameserver-policy:
    'geosite:DNS':
      - system
"#;
    const BOTH: &str = r#"
rules:
  - GEOIP,TEST,DIRECT,no-resolve
  - GEOSITE,ROUTING,DIRECT
  - MATCH,DIRECT
"#;
    const PROVIDER: &str = r#"
rule-providers:
  geo:
    type: file
    behavior: classical
    format: text
    path: provider.txt
"#;
    const BUNDLE_FILE: &str = ".xudao-geo/databases.v1";

    fn ip(octet: u8) -> Vec<u8> {
        geosite_rs::encode_geoip(GeoIpList {
            entry: vec![GeoIp {
                country_code: "TEST".to_owned(),
                cidr: vec![Cidr {
                    ip: vec![192, 0, octet, 0],
                    prefix: 24,
                }],
                reverse_match: false,
            }],
        })
    }

    fn site(domain: &str, include_dns: bool) -> Vec<u8> {
        let entry = |code: &str| GeoSite {
            country_code: code.to_owned(),
            domain: vec![Domain {
                r#type: 2,
                value: domain.to_owned(),
                attribute: Vec::new(),
            }],
        };
        let mut entries = vec![entry("ROUTING")];
        if include_dns {
            entries.push(entry("DNS"));
        }
        geosite_rs::encode_geosite(GeoSiteList { entry: entries })
    }

    fn fetch(url: Url, _: bool) -> Result<Vec<u8>, ConfigError> {
        match url.path() {
            "/ip" => Ok(ip(2)),
            "/site" => Ok(site("first.invalid", true)),
            _ => panic!("unexpected geo database requested"),
        }
    }

    fn no_fetch(_: Url, _: bool) -> Result<Vec<u8>, ConfigError> {
        panic!("unexpected geo fetch")
    }

    fn prepare(
        base: &Path,
        text: &str,
        fetch: &GeoFetcher<'_>,
    ) -> Result<PreparedConfig, ConfigError> {
        let path = base.join("profile.yaml");
        fs::write(&path, text).expect("write profile");
        prepare_daemon_config(&path, base, None, fetch)
    }

    #[test]
    fn disk_generation_loads_classical_and_logical_rules_and_dns() {
        let configs = tempfile::tempdir().expect("config directory");
        let data = tempfile::tempdir().expect("data directory");
        let profile = configs.path().join("profile.yaml");
        fs::write(data.path().join("provider.txt"), "GEOIP,TEST,no-resolve\n")
            .expect("write classical provider");
        let children = (0..32)
            .map(|index| format!("(DOMAIN,d{index}.invalid)"))
            .chain(["(GEOIP,TEST,no-resolve)".to_owned()])
            .collect::<Vec<_>>()
            .join(",");
        fs::write(
            &profile,
            format!(
                "{SETTINGS}{DNS}{PROVIDER}
rules:
  - RULE-SET,geo,DIRECT
  - OR,({children}),DIRECT
  - MATCH,DIRECT
"
            ),
        )
        .expect("write profile");
        let fetched = RefCell::new(Vec::new());
        let prepared = prepare_daemon_config(&profile, data.path(), None, &|url, capture| {
            fetched.borrow_mut().push(url.path().to_owned());
            fetch(url, capture)
        })
        .expect("prepare both databases");
        assert_eq!(*fetched.borrow(), ["/ip", "/site"]);
        assert!(!data.path().join(BUNDLE_FILE).exists());
        assert!(!configs.path().join(".xudao-geo").exists());
        let loaded = prepared.publish().expect("publish bundle");
        let [
            Rule::GeoIpSet { .. },
            Rule::Or { rules, .. },
            Rule::Match { .. },
        ] = loaded.config.rules.as_slice()
        else {
            panic!("expected expanded geo rules");
        };
        assert_eq!(rules.len(), 33);
        assert!(matches!(rules.last(), Some(Rule::GeoIpSet { .. })));
        let matchers = loaded
            .config
            .dns_geosite_matchers(&loaded.config.rules)
            .expect("compile DNS GeoSite")
            .expect("DNS database");
        assert!(matchers["dns"].matches("first.invalid"));
        prepare_daemon_config(&profile, data.path(), None, &no_fetch)
            .expect("use persistent fresh bundle")
            .publish()
            .expect("accept cached generation");
    }

    #[test]
    fn saved_provider_route_keeps_dial_settings_and_stages_referenced_geo_data() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let path = base.join("profile.yaml");
        fs::write(
            &path,
            format!(
                "{SETTINGS}
profile: {{store-selected: true}}
tcp-concurrent: true
keep-alive-idle: 30
keep-alive-interval: 5
dns: {{cache-algorithm: arc}}
proxy-groups: [{{name: download, type: select, proxies: [REJECT, DIRECT]}}]
rule-providers:
  sites:
    type: http
    behavior: classical
    format: text
    path: sites.txt
    url: https://data.invalid/sites
    proxy: download
rules: ['RULE-SET,sites,DIRECT', 'MATCH,DIRECT']
"
            ),
        )
        .expect("write profile");
        let choices = std::collections::BTreeMap::from([("download".into(), "DIRECT".into())]);
        let prepared = crate::prepare_daemon_config_with_profile(
            &path,
            base,
            &|startup, outbound, _, _| {
                assert_eq!(outbound, "DIRECT");
                assert_eq!(startup.tcp_concurrent, Some(true));
                assert_eq!(startup.keep_alive_idle_secs, Some(30));
                assert_eq!(startup.keep_alive_interval_secs, Some(5));
                assert_eq!(startup.dns.cache_algorithm, crate::CacheAlgorithm::Arc);
                Ok(b"GEOSITE,ROUTING\n".to_vec())
            },
            Some(&|| Ok(choices.clone())),
            &fetch,
        )
        .expect("prepare routed provider and managed GeoSite");
        assert_eq!(prepared.selections, choices);
        assert!(matches!(
            prepared.loaded.config.rules[0],
            Rule::GeoSiteSet { .. }
        ));
        assert!(!base.join("sites.txt").exists());
        assert!(!base.join(BUNDLE_FILE).exists());
        prepared.publish().expect("accept provider and geo data");
        assert!(base.join("sites.txt").is_file());
        assert!(base.join(BUNDLE_FILE).is_file());
    }

    #[test]
    fn bootstrap_fetches_required_databases_without_scheduled_updates() {
        for settings in [
            SETTINGS.replace("geo-auto-update: true\n", ""),
            SETTINGS.replace("geo-auto-update: true", "geo-auto-update: false"),
            SETTINGS.replace("geo-update-interval: 24", "geo-update-interval: 0"),
        ] {
            let directory = tempfile::tempdir().expect("data directory");
            let base = directory.path().join("new/data");
            let path = directory.path().join("profile.yaml");
            fs::write(&path, format!("{settings}{DNS}{BOTH}")).expect("write profile");
            let fetched = RefCell::new(Vec::new());
            let loaded = prepare_daemon_config(&path, &base, None, &|url, capture| {
                fetched.borrow_mut().push(url.path().to_owned());
                fetch(url, capture)
            })
            .expect("bootstrap both databases")
            .publish()
            .expect("publish bootstrapped databases");
            assert_eq!(*fetched.borrow(), ["/ip", "/site"]);
            assert!(base.join(BUNDLE_FILE).is_file());
            assert!(!loaded.config.geo_refresh_enabled());
            assert!(
                loaded
                    .config
                    .prepare_geo_refresh_at(&loaded.config.rules, &no_fetch, u64::MAX)
                    .expect("honor disabled refresh policy")
                    .is_none()
            );
        }
    }

    #[test]
    fn overdue_cache_loads_without_origin_but_refresh_is_due() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let settings = SETTINGS.replace("geo-update-interval: 24\n", "");
        let text = format!("{settings}{DNS}{BOTH}");
        let active = prepare(base, &text, &fetch)
            .expect("first load")
            .publish()
            .expect("publish initial cache")
            .config;
        let geo = active
            .provider_source
            .as_ref()
            .expect("active source")
            .managed_geo
            .as_ref()
            .expect("managed geo");
        let cache = geo.cache.as_ref().expect("managed cache");
        let entries = Database::ALL.map(|db| {
            let mut entry = geo.entry(db).expect("published database");
            entry.fetched = 0;
            Some((
                entry,
                geo.read(db)
                    .expect("read database")
                    .expect("database bytes"),
            ))
        });
        cache
            .stage(geo.bundle.as_deref(), entries)
            .expect("stage expired timestamps")
            .publish(cache)
            .expect("publish expired cache");
        let previous = fs::read(base.join(BUNDLE_FILE)).expect("overdue bundle");

        let origin_calls = Cell::new(0);
        let unavailable = |_: Url, _| {
            origin_calls.set(origin_calls.get() + 1);
            Err(ConfigError::Invalid("fixture origin unavailable".into()))
        };
        let config = prepare(base, &text, &unavailable)
            .expect("reuse overdue database on full load")
            .publish()
            .expect("accept overdue cache")
            .config;
        assert_eq!(origin_calls.get(), 0);
        assert!(matches!(config.rules[0], Rule::GeoIpSet { .. }));
        assert!(matches!(config.rules[1], Rule::GeoSiteSet { .. }));
        assert!(config.geo_refresh_enabled());
        assert!(
            config
                .prepare_geo_refresh_at(&config.rules, &unavailable, 86_400)
                .is_err()
        );
        assert_eq!(origin_calls.get(), 1);
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("unchanged cache"),
            previous
        );
    }

    #[test]
    fn only_configured_dat_sources_are_managed() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let settings = SETTINGS.replace("  geosite: https://data.invalid/site\n", "");
        let loaded = prepare(base, &format!("{settings}{DNS}{BOTH}"), &|url, capture| {
            assert_eq!(url.path(), "/ip");
            fetch(url, capture)
        })
        .expect("acquire configured GeoIP source")
        .publish()
        .expect("publish GeoIP only");
        assert!(matches!(loaded.config.rules[0], Rule::GeoIpSet { .. }));
        assert!(matches!(loaded.config.rules[1], Rule::GeoSite { .. }));
        assert!(
            loaded
                .config
                .dns_geosite_matchers(&loaded.config.rules)
                .expect("missing DNS data without a configured source")
                .is_none()
        );
    }

    #[test]
    fn local_variants_and_private_ranges_suppress_downloads() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let local_ip = base.join("GeoIP.dat");
        let local_site = base.join("geosite.dat");
        fs::write(&local_ip, ip(2)).expect("operator IP database");
        fs::write(&local_site, site("local.invalid", true)).expect("operator site database");
        let loaded = prepare(base, &format!("{SETTINGS}{DNS}{BOTH}"), &no_fetch)
            .expect("use local databases")
            .publish()
            .expect("accept profile");
        assert_eq!(loaded.config.geoip_path, Some(local_ip.clone()));
        assert_eq!(loaded.config.geosite_path, Some(local_site.clone()));
        assert_eq!(fs::read(&local_ip).expect("read IP database"), ip(2));
        assert_eq!(
            fs::read(&local_site).expect("read site database"),
            site("local.invalid", true)
        );
        assert!(!base.join(".xudao-geo").exists());
        fs::remove_file(local_ip).expect("remove test input");
        fs::remove_file(local_site).expect("remove test input");
        prepare(
            base,
            &format!(
                "{SETTINGS}\nrules: ['GEOIP,PRIVATE,DIRECT', 'GEOIP,LAN,DIRECT', 'MATCH,DIRECT']\n"
            ),
            &no_fetch,
        )
        .expect("only built-in ranges")
        .publish()
        .expect("accept profile");
        assert!(!base.join(".xudao-geo").exists());
    }

    #[test]
    fn missing_explicit_geoip_input_is_authoritative() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let mut config =
            crate::parse_mihomo(&format!("{SETTINGS}\nrules: ['GEOIP,TEST,DIRECT']\n"))
                .expect("parse fixture")
                .config;
        config.geoip_path = Some(base.join("operator.dat"));
        let (geo, publication) = ManagedGeo::prepare_initial(&config, base, Some(&no_fetch))
            .expect("preserve the explicit input path");
        assert!(publication.is_none());
        let error = geo
            .expect("local geo input")
            .expand(config.rules, &mut Vec::new())
            .expect_err("reject the missing explicit input");
        assert!(error.to_string().contains("operator.dat"));
        assert!(!base.join(".xudao-geo").exists());
    }

    #[test]
    fn invalid_dns_or_routing_rejects_the_pair_and_dropped_candidates_are_unpublished() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let text = format!("{SETTINGS}{DNS}{BOTH}");
        prepare(base, &text, &fetch)
            .expect("initial profile")
            .publish()
            .expect("initial bundle");
        let previous = fs::read(base.join(BUNDLE_FILE)).expect("initial bundle bytes");
        let changed = text
            .replace("version=first", "version=second")
            .replace("/site", "/site2");

        let error = prepare(base, &changed, &|url, _| {
            Ok(if url.path() == "/ip" {
                ip(3)
            } else {
                site("bad.invalid", false)
            })
        })
        .err()
        .expect("candidate excludes DNS code");
        assert!(error.to_string().contains("dns geosite"));
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("kept bundle"),
            previous
        );
        assert!(!base.join(".xudao-geo/.staged").exists());

        let error = prepare(base, &changed, &|url, _| {
            if url.path() == "/ip" {
                let mut bytes = ip(3);
                bytes.extend([0x0a, 2, 0x0a]); // Truncated entry after TEST.
                Ok(bytes)
            } else {
                Ok(site("next.invalid", true))
            }
        })
        .err()
        .expect("candidate contains malformed GeoIP data");
        assert!(
            error
                .to_string()
                .contains("failed to parse geoip data from the managed cache")
        );
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("kept bundle"),
            previous
        );
        assert!(!base.join(".xudao-geo/.staged").exists());

        let bad_rule = changed.replace("GEOIP,TEST", "GEOIP,ABSENT");
        let replacement = |url: Url, _| {
            Ok(if url.path() == "/ip" {
                ip(3)
            } else {
                site("next.invalid", true)
            })
        };
        let error = prepare(base, &bad_rule, &replacement)
            .err()
            .expect("candidate excludes routing code");
        assert!(error.to_string().contains("unknown GEOIP code"));
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("kept bundle"),
            previous
        );

        let staged = prepare(base, &changed, &replacement).expect("stage valid replacement");
        let error = prepare(base, &changed, &replacement)
            .err()
            .expect("another writer owns the stage");
        assert!(error.to_string().contains("geo-cache-conflict"));
        drop(staged);
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("kept bundle"),
            previous
        );
        assert!(!base.join(".xudao-geo/.staged").exists());
    }

    #[test]
    fn refresh_waits_for_the_interval_and_uses_only_active_inputs() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let local = base.join("GeoIP.dat");
        let provider = base.join("provider.txt");
        fs::write(&local, ip(2)).expect("local GeoIP");
        fs::write(&provider, "GEOIP,TEST,no-resolve\n").expect("local provider");
        let rules = BOTH.replace("GEOIP,TEST,DIRECT,no-resolve", "RULE-SET,geo,DIRECT");
        let loaded = prepare(base, &format!("{SETTINGS}{DNS}{PROVIDER}{rules}"), &fetch)
            .expect("prepare profile")
            .publish()
            .expect("publish bundle");
        let active = loaded.config;
        let source = active.provider_source.as_ref().expect("active source");
        let geo = source.managed_geo.as_ref().expect("managed geo");
        let fetched = geo
            .entry(Database::Site)
            .expect("published GeoSite")
            .fetched;
        let previous = fs::read(base.join(BUNDLE_FILE)).expect("initial bundle");
        fs::write(base.join("profile.yaml"), "pending invalid edit").expect("pending YAML edit");
        fs::write(&local, b"pending invalid GeoIP edit").expect("pending local GeoIP edit");
        fs::write(&provider, "GEOIP,UNKNOWN,no-resolve\n").expect("pending provider edit");

        assert!(
            active
                .prepare_geo_refresh_at(&active.rules, &no_fetch, fetched + 86_399)
                .expect("pre-deadline check")
                .is_none()
        );
        let prepared = active
            .prepare_geo_refresh_at(
                &active.rules,
                &|url, _| {
                    assert_eq!(url.path(), "/site");
                    Ok(site("refreshed.invalid", true))
                },
                fetched + 86_400,
            )
            .expect("due refresh")
            .expect("replacement");
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("still old bundle"),
            previous
        );
        assert_eq!(prepared.config.rules[0], active.rules[0]);
        let matchers = prepared
            .config
            .dns_geosite_matchers(&prepared.config.rules)
            .expect("compile DNS GeoSite")
            .expect("DNS database");
        assert!(matchers["dns"].matches("refreshed.invalid"));
        let installed = Cell::new(false);
        prepared
            .publish(|| installed.set(true))
            .expect("commit prepared geo");
        assert!(installed.get());
        assert_ne!(
            fs::read(base.join(BUNDLE_FILE)).expect("new bundle"),
            previous
        );
        assert_eq!(
            fs::read(local).expect("operator input"),
            b"pending invalid GeoIP edit"
        );
    }

    #[test]
    fn a_due_refresh_validates_fresh_data_published_by_another_check() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let active = prepare(base, &format!("{SETTINGS}{DNS}"), &fetch)
            .expect("prepare DNS-only GeoSite")
            .publish()
            .expect("publish first bundle")
            .config;
        let geo = active
            .provider_source
            .as_ref()
            .unwrap()
            .managed_geo
            .as_ref()
            .unwrap();
        let cache = geo.cache.as_ref().expect("managed cache");
        assert!(geo.entry(Database::Ip).is_none());
        let mut entry = geo.entry(Database::Site).expect("GeoSite database");
        entry.fetched += 86_400;
        let bytes = site("other-check.invalid", true);
        entry.length = bytes.len() as u64;
        cache
            .stage(geo.bundle.as_deref(), [None, Some((entry, bytes))])
            .expect("stage a concurrent check")
            .publish(cache)
            .expect("publish concurrent check");

        let next = active
            .prepare_geo_refresh_at(&active.rules, &no_fetch, entry.fetched)
            .expect("validate same-source bundle")
            .expect("adopt changed bundle");
        let dns = next
            .config
            .dns_geosite_matchers(&next.config.rules)
            .expect("compile DNS GeoSite")
            .expect("DNS database");
        assert!(dns["dns"].matches("other-check.invalid"));
        next.publish(|| {}).expect("adopt concurrent check");
    }

    #[test]
    fn offline_loaders_only_read_matching_managed_data_from_file_profiles() {
        let directory = tempfile::tempdir().expect("data directory");
        let base = directory.path();
        let text = format!("{SETTINGS}{DNS}{BOTH}");
        let path = base.join("profile.yaml");
        fs::write(&path, &text).expect("write profile");
        let offline = crate::ConfigLoadOptions {
            allow_network: false,
        };
        let configs = [
            crate::parse_mihomo(&text)
                .expect("parse from string")
                .config,
            crate::prepare_from_path_with_options(&path, base, None, offline)
                .expect("prepare offline")
                .publish()
                .expect("load offline")
                .config,
            crate::load_private_config(&path, Arc::new(|path| fs::File::open(path)), |_, _| Ok(()))
                .expect("load private")
                .config,
        ];
        assert!(configs.iter().all(|config| !config.geo_refresh_enabled()));
        assert!(
            configs
                .iter()
                .all(|config| matches!(config.rules[0], Rule::GeoIp { .. }))
        );
        assert!(!base.join(".xudao-geo").exists());

        prepare_daemon_config(&path, base, None, &fetch)
            .expect("seed matched cache")
            .publish()
            .expect("accept seed");
        let bundle = fs::read(base.join(BUNDLE_FILE)).expect("read cache");
        let load_offline = || {
            crate::prepare_from_path_with_options(&path, base, None, offline)
                .expect("prepare read-only file profile")
                .publish()
                .expect("load read-only file profile")
                .config
        };
        let cached = load_offline();
        assert!(matches!(cached.rules[0], Rule::GeoIpSet { .. }));
        assert!(matches!(cached.rules[1], Rule::GeoSiteSet { .. }));
        assert!(!cached.geo_refresh_enabled());
        assert!(
            cached
                .prepare_geo_refresh_at(&cached.rules, &no_fetch, u64::MAX)
                .expect("leave read-only cache inert")
                .is_none()
        );
        let private =
            crate::load_private_config(&path, Arc::new(|path| fs::File::open(path)), |_, _| Ok(()))
                .expect("load private profile beside cache");
        assert!(matches!(private.config.rules[0], Rule::GeoIp { .. }));

        fs::write(&path, text.replace("version=first", "version=second"))
            .expect("change only GeoIP origin");
        let changed = load_offline();
        assert!(matches!(changed.rules[0], Rule::GeoIp { .. }));
        assert!(matches!(changed.rules[1], Rule::GeoSiteSet { .. }));
        assert_eq!(
            fs::read(base.join(BUNDLE_FILE)).expect("unchanged cache"),
            bundle
        );
    }

    #[test]
    fn invalid_origin_errors_omit_userinfo_and_request_target() {
        let directory = tempfile::tempdir().expect("data directory");
        let profile = format!("{SETTINGS}{DNS}").replace(
            "https://data.invalid/site",
            "https://test-user@data.invalid/secret-path?secret-query#secret-fragment",
        );
        let error = prepare(directory.path(), &profile, &no_fetch)
            .err()
            .expect("reject credentialed origin")
            .to_string();
        assert!(error.contains("[geo-url]"));
        for secret in [
            "test-user",
            "secret-path",
            "secret-query",
            "secret-fragment",
        ] {
            assert!(!error.contains(secret));
        }
        assert!(parse_url("https://data.invalid:0/a").is_none());
        assert!(
            parse_url(&format!(
                "https://data.invalid/{}",
                "a".repeat(MAX_URL_BYTES)
            ))
            .is_none()
        );
        assert!(
            parse_url("http://data.invalid/v1#fragment")
                .expect("valid URL")
                .fragment()
                .is_none()
        );
    }
}
