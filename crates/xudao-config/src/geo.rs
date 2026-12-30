use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use geosite_rs::domain::Type as DomainType;
use geosite_rs::{GeoIp, GeoIpList, GeoSiteList, decode_geosite};
use ipnet::IpNet;
use prost::Message;
use prost::encoding::{DecodeContext, decode_key};
use xudao_rules::{DomainMatcher, IpMatcher, Rule};

use crate::error::ConfigError;
use crate::{Config, DnsConfig};

mod asn;

pub(crate) use asn::{expand_asn_rules, has_unexpanded_asn};

pub const MAX_GEO_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_GEOSITE_DOMAINS: usize = 200_000;

pub(crate) fn expand_geo_rules(
    rules: Vec<Rule>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
    base: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    expand_with_geo_paths(
        rules,
        || discover_geoip_path(geoip_path, base),
        || resolve_geosite_path(geosite_path, base),
        warnings,
    )
}

/// A private snapshot supplies only the databases opened inside its trusted root.
pub(crate) fn expand_with_geo_paths(
    rules: Vec<Rule>,
    geoip_path: impl FnOnce() -> Option<PathBuf>,
    geosite_path: impl FnOnce() -> Option<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    expand_with_geo_data(
        rules,
        [false; 2],
        |codes| {
            geoip_path()
                .as_deref()
                .map(|path| load_geoip(path, codes))
                .transpose()
        },
        |codes| {
            geosite_path()
                .as_deref()
                .map(|path| GeoSiteData::load_selected(path, codes))
                .transpose()
        },
        warnings,
    )
}

pub(crate) fn expand_with_geo_data(
    rules: Vec<Rule>,
    [pending_ip, pending_site]: [bool; 2],
    load_ip: impl FnOnce(&BTreeSet<String>) -> Result<Option<GeoIpEntries>, ConfigError>,
    load_site: impl FnOnce(&BTreeSet<String>) -> Result<Option<GeoSiteData>, ConfigError>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Rule>, ConfigError> {
    let needs_geoip = !pending_ip && rules.iter().any(|rule| rule_needs_geoip(rule, false));
    let needs_geosite = !pending_site && rules.iter().any(|rule| rule_needs_geosite(rule, false));

    let geoip_codes = collect_geoip_codes(&rules);
    let geosite_codes = collect_geosite_codes(&rules);
    let mut geoip = if needs_geoip {
        match load_ip(&geoip_codes)? {
            Some(data) => Some(data),
            None => {
                let count = count_geoip(&rules);
                warnings.push(format!(
                    "geoip.dat was not found; {count} GEOIP rule(s) are kept unexpanded and will not match until geo data is available"
                ));
                None
            }
        }
    } else {
        None
    };
    let mut geoip_sets = BTreeMap::new();
    let private = private_ip_matcher();
    for code in geoip_codes {
        let matcher = if is_private_code(&code) {
            Arc::clone(&private)
        } else if let Some(entries) = &mut geoip {
            compile_geoip(entries, &code)?
        } else {
            continue;
        };
        geoip_sets.insert(code, matcher);
    }
    drop(geoip);

    let geosite = if needs_geosite {
        match load_site(&geosite_codes)? {
            Some(data) => Some(data),
            None => {
                let count = count_geosite(&rules);
                warnings.push(format!(
                    "geosite.dat was not found; {count} GEOSITE rule(s) are kept unexpanded and will not match until geo data is available"
                ));
                None
            }
        }
    } else {
        None
    };

    let mut geosite_sets = BTreeMap::new();
    if let Some(list) = geosite.as_ref() {
        for code in geosite_codes {
            let matcher = list.matcher_with_warnings(&code, warnings)?;
            geosite_sets.insert(code, matcher);
        }
    }

    let mut expanded = Vec::with_capacity(rules.len());
    for rule in rules {
        expand_top_level(rule, &geoip_sets, &geosite_sets, &mut expanded)?;
    }
    Ok(expanded)
}

/// A decoded `GeoSite.dat` that can compile multiple routing or DNS matchers.
pub struct GeoSiteData {
    list: GeoSiteList,
}

impl GeoSiteData {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::decode(&read_file(path)?, &path.display())
    }

    pub(crate) fn load_selected(
        path: &Path,
        codes: &BTreeSet<String>,
    ) -> Result<Self, ConfigError> {
        Self::decode_selected(&read_file(path)?, &path.display(), codes)
    }

    fn decode(data: &[u8], label: &impl std::fmt::Display) -> Result<Self, ConfigError> {
        let list = decode_geosite(data).map_err(|error| {
            ConfigError::Invalid(format!("failed to parse geosite data {label}: {error}"))
        })?;
        Ok(Self { list })
    }

    /// Decode the whole wire and retain only entries for the requested base
    /// codes. Unselected messages are still validated by Prost.
    pub(crate) fn decode_selected(
        mut data: &[u8],
        label: &impl std::fmt::Display,
        codes: &BTreeSet<String>,
    ) -> Result<Self, ConfigError> {
        let invalid =
            |error| ConfigError::Invalid(format!("failed to parse geosite data {label}: {error}"));
        let mut requested = BTreeSet::new();
        for code in codes {
            requested.insert(split_attribute(code).0.to_ascii_lowercase());
        }
        let mut selected = GeoSiteList::default();
        let mut list = GeoSiteList::default();
        // Merge one field at a time so Prost validates even unused entries and
        // skips unknown fields without retaining the entire database.
        while !data.is_empty() {
            let (tag, wire_type) = decode_key(&mut data).map_err(invalid)?;
            list.merge_field(tag, wire_type, &mut data, DecodeContext::default())
                .map_err(invalid)?;
            if let Some(entry) = list.entry.pop()
                && requested.remove(&entry.country_code.to_ascii_lowercase())
            {
                selected.entry.push(entry);
            }
        }
        Ok(Self { list: selected })
    }

    /// Compile `code` into the same compact matcher used by rules.
    ///
    /// The DNS layer uses this for `nameserver-policy` and `fake-ip-filter`.
    /// Invalid, unsupported, and over-budget regex entries return an error.
    pub fn matcher(&self, code: &str) -> Result<Arc<DomainMatcher>, ConfigError> {
        self.matcher_with_warnings(code, &mut Vec::new())
    }

    fn matcher_with_warnings(
        &self,
        code: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Arc<DomainMatcher>, ConfigError> {
        compile_geosite(&self.list, code, warnings)
    }

    /// Return DNS match patterns for `code`.
    ///
    /// `code` may carry an `@attribute` suffix, which filters entries exactly
    /// like `GEOSITE` rule expansion. Keyword entries become `*value*` globs,
    /// suffix entries become `+.value`, and exact entries stay literal. This
    /// string format omits regex entries. Use [`Self::matcher`] for all types.
    pub fn domains(&self, code: &str) -> Result<Vec<String>, ConfigError> {
        let (base_code, attribute) = split_attribute(code);
        let base_code = base_code.trim();
        if base_code.is_empty() {
            return Err(ConfigError::Invalid(
                "geosite code must not be empty".to_string(),
            ));
        }
        let entry = self
            .list
            .entry
            .iter()
            .find(|entry| entry.country_code.eq_ignore_ascii_case(base_code))
            .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOSITE code `{base_code}`")))?;

        let mut patterns = Vec::new();
        for domain in &entry.domain {
            if let Some(attribute) = attribute
                && !domain
                    .attribute
                    .iter()
                    .any(|candidate| candidate.key.eq_ignore_ascii_case(attribute))
            {
                continue;
            }
            let value = domain.value.trim();
            if value.is_empty() {
                continue;
            }
            if patterns.len() >= MAX_GEOSITE_DOMAINS {
                return Err(ConfigError::Invalid(format!(
                    "GEOSITE code `{base_code}` expands to more than {MAX_GEOSITE_DOMAINS} domains"
                )));
            }
            match domain.r#type {
                0 => patterns.push(format!("*{value}*")),
                1 => {}
                2 => patterns.push(format!("+.{value}")),
                3 => patterns.push(value.to_string()),
                _ => {}
            }
        }
        Ok(patterns)
    }
}

pub(crate) type GeoIpEntries = BTreeMap<String, GeoIp>;

pub(crate) fn load_geoip(
    path: &Path,
    codes: &BTreeSet<String>,
) -> Result<GeoIpEntries, ConfigError> {
    decode_geoip_data(&read_file(path)?, &path.display(), codes)
}

pub(crate) fn decode_geoip_data(
    mut data: &[u8],
    label: &impl std::fmt::Display,
    codes: &BTreeSet<String>,
) -> Result<GeoIpEntries, ConfigError> {
    let invalid =
        |error| ConfigError::Invalid(format!("failed to parse geoip data {label}: {error}"));
    let mut selected = BTreeMap::new();
    let mut list = GeoIpList::default();
    // Merge one field at a time so Prost validates even unused entries and
    // skips unknown fields without retaining the entire database.
    while !data.is_empty() {
        let (tag, wire_type) = decode_key(&mut data).map_err(invalid)?;
        list.merge_field(tag, wire_type, &mut data, DecodeContext::default())
            .map_err(invalid)?;
        if let Some(mut entry) = list.entry.pop() {
            entry.country_code.make_ascii_uppercase();
            if !is_private_code(&entry.country_code) && codes.contains(&entry.country_code) {
                selected.entry(entry.country_code.clone()).or_insert(entry);
            }
        }
    }
    Ok(selected)
}

pub(crate) type DnsGeoSites = HashMap<String, Arc<DomainMatcher>>;

impl Config {
    /// Compare after expansion so compiled matchers, including PRIVATE and LAN, are ignored.
    #[cfg(target_os = "linux")]
    pub(crate) fn adds_pending_geo_codes(&self, active: &[Rule]) -> bool {
        (self.geo_pending(crate::GeoDatabase::Ip)
            && !collect_geoip_codes(&self.rules).is_subset(&collect_geoip_codes(active)))
            || (self.geo_pending(crate::GeoDatabase::Site)
                && !collect_geosite_codes(&self.rules).is_subset(&collect_geosite_codes(active)))
    }

    /// Compile the DNS GeoSite codes, sharing routing matchers when available.
    /// A missing local database is represented by `None`.
    pub fn dns_geosite_matchers(
        &self,
        rules: &[Rule],
    ) -> Result<Option<HashMap<String, Arc<DomainMatcher>>>, ConfigError> {
        #[cfg(target_os = "linux")]
        if let Some(matchers) = self
            .provider_source
            .as_ref()
            .and_then(|source| source.managed_geo.as_ref())
            .and_then(|geo| geo.dns.as_deref())
        {
            return Ok(Some(matchers.clone()));
        }
        compile_dns_geosites(&self.dns, rules, self.geosite_path.is_some(), |codes| {
            self.geosite_path
                .as_deref()
                .map(|path| GeoSiteData::load_selected(path, codes))
                .transpose()
        })
    }

    /// Compile the `dns.fallback-filter` GeoIP country into one matcher.
    ///
    /// `None` means country matching is not requested, or no readable
    /// `GeoIP.dat` supplies that country; the caller warns and the resolver
    /// keeps the primary answer instead of guessing the country.
    pub fn dns_fallback_geoip_matcher(&self) -> Result<Option<Arc<IpMatcher>>, ConfigError> {
        #[cfg(target_os = "linux")]
        if let Some(geo) = self
            .provider_source
            .as_ref()
            .and_then(|source| source.managed_geo.as_ref())
        {
            return Ok(geo.fallback_geoip.clone());
        }
        // Use the path resolved by the loader, including private descriptors.
        compile_dns_geoip(&self.dns, |codes| {
            self.geoip_path
                .as_deref()
                .map(|path| load_geoip(path, codes))
                .transpose()
        })
    }
}

pub(crate) fn compile_dns_geoip(
    dns: &DnsConfig,
    load: impl FnOnce(&BTreeSet<String>) -> Result<Option<GeoIpEntries>, ConfigError>,
) -> Result<Option<Arc<IpMatcher>>, ConfigError> {
    let Some(country) = dns.fallback_country() else {
        return Ok(None);
    };
    let code = country.to_ascii_uppercase();
    let Some(mut entries) = load(&BTreeSet::from([code.clone()]))? else {
        return Ok(None);
    };
    if entries.is_empty() {
        return Ok(None);
    }
    compile_geoip(&mut entries, &code).map(Some)
}

impl DnsConfig {
    pub(crate) fn fallback_country(&self) -> Option<&str> {
        self.fallback_filter
            .as_ref()
            .filter(|filter| !self.fallback.is_empty() && filter.geoip)
            .map(|filter| filter.geoip_code.as_str())
    }

    pub fn geosite_codes(&self) -> BTreeSet<String> {
        self.fake_ip_filter
            .iter()
            .chain(self.nameserver_policy.keys())
            .filter_map(|pattern| pattern.trim().strip_prefix("geosite:"))
            .map(str::trim)
            .filter(|code| !code.is_empty())
            .map(str::to_ascii_lowercase)
            .chain(
                self.fallback_filter
                    .iter()
                    .filter(|_| !self.fallback.is_empty())
                    .flat_map(|filter| filter.geosite.iter().cloned()),
            )
            .collect()
    }
}

pub(crate) fn compile_dns_geosites(
    dns: &DnsConfig,
    rules: &[Rule],
    available: bool,
    load: impl FnOnce(&BTreeSet<String>) -> Result<Option<GeoSiteData>, ConfigError>,
) -> Result<Option<DnsGeoSites>, ConfigError> {
    let codes = dns.geosite_codes();
    let mut compiled = HashMap::with_capacity(codes.len());
    if codes.is_empty() {
        return Ok(Some(compiled));
    }
    if !available {
        return Ok(None);
    }
    let mut needed = BTreeSet::new();
    let resolved = codes
        .into_iter()
        .map(|code| {
            let matcher = routing_geosite_matcher(rules, &code).map(Arc::clone);
            if matcher.is_none() {
                needed.insert(code.clone());
            }
            (code, matcher)
        })
        .collect::<Vec<_>>();
    let mut load = Some(load);
    let mut data = None;
    for (code, matcher) in resolved {
        let matcher = if let Some(matcher) = matcher {
            matcher
        } else {
            if let Some(load) = load.take() {
                data = load(&needed).map_err(|error| {
                    ConfigError::Invalid(format!(
                        "failed to load geosite data for DNS settings: {error}"
                    ))
                })?;
            }
            let Some(data) = &data else {
                return Ok(None);
            };
            data.matcher(&code)
                .map_err(|error| ConfigError::Invalid(format!("dns geosite `{code}`: {error}")))?
        };
        compiled.insert(code, matcher);
    }
    Ok(Some(compiled))
}

fn routing_geosite_matcher<'a>(rules: &'a [Rule], code: &str) -> Option<&'a Arc<DomainMatcher>> {
    rules.iter().find_map(|rule| match rule {
        Rule::GeoSiteSet {
            code: rule_code,
            matcher,
            ..
        } if rule_code.eq_ignore_ascii_case(code) => Some(matcher),
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            routing_geosite_matcher(rules, code)
        }
        _ => None,
    })
}

/// Decode a `GeoSite.dat` and return the DNS match patterns for `code`.
///
/// Use [`GeoSiteData::matcher`] to include GeoSite regex entries.
pub fn geosite_domains(path: &Path, code: &str) -> Result<Vec<String>, ConfigError> {
    GeoSiteData::load(path)?.domains(code)
}

pub(crate) fn rule_needs_geoip(rule: &Rule, include_compiled: bool) -> bool {
    match rule {
        Rule::GeoIp { code, .. } | Rule::SrcGeoIp { code, .. } => !is_private_code(code),
        Rule::GeoIpSet { code, .. } | Rule::SrcGeoIpSet { code, .. } => {
            include_compiled && !is_private_code(code)
        }
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => rules
            .iter()
            .any(|rule| rule_needs_geoip(rule, include_compiled)),
        _ => false,
    }
}

pub(crate) fn rule_needs_geosite(rule: &Rule, include_compiled: bool) -> bool {
    match rule {
        Rule::GeoSite { .. } => true,
        Rule::GeoSiteSet { .. } => include_compiled,
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => rules
            .iter()
            .any(|rule| rule_needs_geosite(rule, include_compiled)),
        _ => false,
    }
}

fn count_geoip(rules: &[Rule]) -> usize {
    rules
        .iter()
        .map(|rule| match rule {
            Rule::GeoIp { code, .. } | Rule::SrcGeoIp { code, .. } if !is_private_code(code) => 1,
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                count_geoip(rules)
            }
            _ => 0,
        })
        .sum()
}

fn count_geosite(rules: &[Rule]) -> usize {
    rules
        .iter()
        .map(|rule| match rule {
            Rule::GeoSite { .. } => 1,
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                count_geosite(rules)
            }
            _ => 0,
        })
        .sum()
}

fn collect_geosite_codes(rules: &[Rule]) -> BTreeSet<String> {
    let mut codes = BTreeSet::new();
    for rule in rules {
        match rule {
            Rule::GeoSite { code, .. } => {
                codes.insert(code.clone());
            }
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                codes.extend(collect_geosite_codes(rules));
            }
            _ => {}
        }
    }
    codes
}

fn collect_geoip_codes(rules: &[Rule]) -> BTreeSet<String> {
    let mut codes = BTreeSet::new();
    for rule in rules {
        match rule {
            Rule::GeoIp { code, .. } | Rule::SrcGeoIp { code, .. } => {
                codes.insert(code.to_ascii_uppercase());
            }
            Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
                codes.extend(collect_geoip_codes(rules));
            }
            _ => {}
        }
    }
    codes
}

fn compile_geosite(
    list: &GeoSiteList,
    code: &str,
    warnings: &mut Vec<String>,
) -> Result<Arc<DomainMatcher>, ConfigError> {
    let (base_code, attribute) = split_attribute(code);
    let entry = list
        .entry
        .iter()
        .find(|entry| entry.country_code.eq_ignore_ascii_case(base_code))
        .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOSITE code `{base_code}`")))?;

    let domains = entry.domain.iter().filter(|domain| {
        attribute.is_none_or(|attribute| {
            domain
                .attribute
                .iter()
                .any(|candidate| candidate.key.eq_ignore_ascii_case(attribute))
        })
    });
    let mut matcher = DomainMatcher::new();
    for domain in domains.clone() {
        let value = domain.value.as_str();
        if value.trim().is_empty() {
            continue;
        }
        match DomainType::try_from(domain.r#type) {
            Ok(DomainType::Plain) => matcher.push_keyword(value),
            Ok(DomainType::Domain) => matcher.push_suffix(value),
            Ok(DomainType::Full) => matcher.push_exact(value),
            _ => {}
        }
    }
    let regexes = domains
        .filter(|domain| domain.r#type == DomainType::Regex as i32)
        .map(|domain| domain.value.as_str());
    let matcher = matcher.build_with_regexes(regexes).map_err(|error| {
        ConfigError::Invalid(format!("E_GEOSITE_REGEX: GEOSITE `{code}`: {error}"))
    })?;
    if attribute.is_some() && matcher.is_empty() {
        warnings.push(format!(
            "GEOSITE code `{code}` matches no domains; the rule will not match"
        ));
    }
    Ok(Arc::new(matcher))
}

fn compile_geoip(entries: &mut GeoIpEntries, code: &str) -> Result<Arc<IpMatcher>, ConfigError> {
    let entry = entries
        .remove(code)
        .ok_or_else(|| ConfigError::Invalid(format!("unknown GEOIP code `{code}`")))?;
    if entry.reverse_match {
        return Err(ConfigError::Unsupported(format!(
            "GEOIP `{code}` uses reverse_match, which is not supported"
        )));
    }

    let mut matcher = IpMatcher::new();
    for cidr in entry.cidr {
        let address = match cidr.ip.len() {
            4 => IpAddr::V4(Ipv4Addr::new(
                cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3],
            )),
            16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&cidr.ip);
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
            _ => continue,
        };
        let prefix = u8::try_from(cidr.prefix).map_err(|_| {
            ConfigError::Invalid(format!("GEOIP `{code}` has an invalid prefix length"))
        })?;
        let network = IpNet::new(address, prefix).map_err(|error| {
            ConfigError::Invalid(format!("GEOIP `{code}` contains an invalid CIDR: {error}"))
        })?;
        matcher.push(network);
    }
    Ok(Arc::new(matcher))
}

fn private_ip_matcher() -> Arc<IpMatcher> {
    const PRIVATE: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    let mut matcher = IpMatcher::new();
    for value in PRIVATE {
        let Ok(value) = value.parse::<IpNet>() else {
            continue;
        };
        matcher.push(value);
    }
    Arc::new(matcher)
}

fn expand_top_level(
    rule: Rule,
    geoip: &BTreeMap<String, Arc<IpMatcher>>,
    geosite: &BTreeMap<String, Arc<DomainMatcher>>,
    expanded: &mut Vec<Rule>,
) -> Result<(), ConfigError> {
    match rule {
        Rule::GeoIp {
            code,
            target,
            no_resolve,
        } => {
            if let Some(matcher) = geoip.get(&code.to_ascii_uppercase()) {
                expanded.push(Rule::GeoIpSet {
                    code,
                    matcher: Arc::clone(matcher),
                    no_resolve,
                    target,
                });
            } else {
                expanded.push(Rule::GeoIp {
                    code,
                    target,
                    no_resolve,
                });
            }
            Ok(())
        }
        Rule::SrcGeoIp { .. } => {
            expanded.push(expand_condition(rule, geoip, geosite)?);
            Ok(())
        }
        Rule::GeoSite { code, target } => {
            if let Some(matcher) = geosite.get(&code) {
                expanded.push(Rule::GeoSiteSet {
                    code,
                    matcher: Arc::clone(matcher),
                    target,
                });
            } else {
                expanded.push(Rule::GeoSite { code, target });
            }
            Ok(())
        }
        Rule::And { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite)?;
            expanded.push(Rule::And { rules, target });
            Ok(())
        }
        Rule::Or { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite)?;
            expanded.push(Rule::Or { rules, target });
            Ok(())
        }
        Rule::Not { rules, target } => {
            let rules = expand_conditions(rules, geoip, geosite)?;
            expanded.push(Rule::Not { rules, target });
            Ok(())
        }
        other => {
            expanded.push(other);
            Ok(())
        }
    }
}

fn expand_conditions(
    rules: Vec<Rule>,
    geoip: &BTreeMap<String, Arc<IpMatcher>>,
    geosite: &BTreeMap<String, Arc<DomainMatcher>>,
) -> Result<Vec<Rule>, ConfigError> {
    rules
        .into_iter()
        .map(|rule| expand_condition(rule, geoip, geosite))
        .collect()
}

fn expand_condition(
    rule: Rule,
    geoip: &BTreeMap<String, Arc<IpMatcher>>,
    geosite: &BTreeMap<String, Arc<DomainMatcher>>,
) -> Result<Rule, ConfigError> {
    match rule {
        Rule::GeoIp {
            code, no_resolve, ..
        } => {
            if let Some(matcher) = geoip.get(&code.to_ascii_uppercase()) {
                return Ok(Rule::GeoIpSet {
                    code,
                    matcher: Arc::clone(matcher),
                    no_resolve,
                    target: String::new(),
                });
            }
            Ok(Rule::GeoIp {
                code,
                no_resolve,
                target: String::new(),
            })
        }
        Rule::SrcGeoIp { code, target } => Ok(
            if let Some(matcher) = geoip.get(&code.to_ascii_uppercase()) {
                Rule::SrcGeoIpSet {
                    code,
                    matcher: Arc::clone(matcher),
                    target,
                }
            } else {
                Rule::SrcGeoIp { code, target }
            },
        ),
        Rule::GeoSite { code, .. } => {
            if let Some(matcher) = geosite.get(&code) {
                return Ok(Rule::GeoSiteSet {
                    code,
                    matcher: Arc::clone(matcher),
                    target: String::new(),
                });
            }
            Ok(Rule::GeoSite {
                code,
                target: String::new(),
            })
        }
        Rule::And { rules, target } => Ok(Rule::And {
            rules: expand_conditions(rules, geoip, geosite)?,
            target,
        }),
        Rule::Or { rules, target } => Ok(Rule::Or {
            rules: expand_conditions(rules, geoip, geosite)?,
            target,
        }),
        Rule::Not { rules, target } => Ok(Rule::Not {
            rules: expand_conditions(rules, geoip, geosite)?,
            target,
        }),
        other => Ok(other),
    }
}

fn is_private_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("LAN") || code.eq_ignore_ascii_case("PRIVATE")
}

fn split_attribute(code: &str) -> (&str, Option<&str>) {
    match code.split_once('@') {
        Some((base, attribute)) if !attribute.is_empty() => (base, Some(attribute)),
        _ => (code, None),
    }
}

pub(crate) fn discover_geosite_path(base: Option<&Path>) -> Option<PathBuf> {
    resolve_geosite_path(None, base)
}

pub(crate) fn resolve_geosite_path(
    explicit: Option<&Path>,
    base: Option<&Path>,
) -> Option<PathBuf> {
    resolve_geo_path(
        explicit,
        "XUDAO_GEOSITE_PATH",
        base,
        &["GeoSite.dat", "geosite.dat"],
    )
}

pub(crate) fn discover_geoip_path(explicit: Option<&Path>, base: Option<&Path>) -> Option<PathBuf> {
    resolve_geo_path(
        explicit,
        "XUDAO_GEOIP_PATH",
        base,
        &["GeoIP.dat", "geoip.dat"],
    )
}

fn resolve_geo_path(
    explicit: Option<&Path>,
    env: &str,
    base: Option<&Path>,
    names: &[&str],
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Some(path) = std::env::var_os(env) {
        return Some(PathBuf::from(path));
    }
    if let Some(base) = base {
        for name in names {
            let candidate = base.join(name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    for name in names {
        let candidate = PathBuf::from(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn read_file(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let read_error = |error| {
        ConfigError::Invalid(format!(
            "failed to read geo data {}: {error}",
            path.display()
        ))
    };
    let file = std::fs::File::open(path).map_err(read_error)?;
    crate::embedded::bounded_bytes(file, path, MAX_GEO_FILE_BYTES).map_err(|error| match error {
        ConfigError::Read { source, .. } => read_error(source),
        ConfigError::TooLarge { size, .. } => ConfigError::Invalid(format!(
            "geo data {} is too large ({size} bytes)",
            path.display()
        )),
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use geosite_rs::domain::Attribute;
    use geosite_rs::{Cidr, Domain, GeoIp, GeoSite};

    fn regex_domain(value: &str, attribute: Option<&str>) -> Domain {
        Domain {
            r#type: DomainType::Regex as i32,
            value: value.to_string(),
            attribute: attribute
                .into_iter()
                .map(|key| Attribute {
                    key: key.to_string(),
                    typed_value: None,
                })
                .collect(),
        }
    }

    fn domain(r#type: DomainType, value: &str, attribute: Option<&str>) -> Domain {
        Domain {
            r#type: r#type as i32,
            value: value.to_string(),
            attribute: attribute
                .into_iter()
                .map(|key| Attribute {
                    key: key.to_string(),
                    typed_value: None,
                })
                .collect(),
        }
    }

    fn write_geo_files(directory: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        let geoip_path = directory.path().join("geoip.dat");
        let geosite_path = directory.path().join("geosite.dat");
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
                domain: vec![
                    Domain {
                        r#type: 0,
                        value: "keyword".to_string(),
                        attribute: Vec::new(),
                    },
                    Domain {
                        r#type: 2,
                        value: "example.com".to_string(),
                        attribute: vec![Attribute {
                            key: "cn".to_string(),
                            typed_value: None,
                        }],
                    },
                    Domain {
                        r#type: 2,
                        value: "global.example".to_string(),
                        attribute: Vec::new(),
                    },
                    Domain {
                        r#type: 3,
                        value: "full.example.com".to_string(),
                        attribute: Vec::new(),
                    },
                    regex_domain(r"^images(-\d)?\.gog-statics\.com$", Some("cn")),
                    regex_domain(r"cdn[0-9]+\.downloads\.test$", None),
                ],
            }],
        };
        std::fs::write(&geoip_path, geosite_rs::encode_geoip(geoip)).expect("write geoip");
        std::fs::write(&geosite_path, geosite_rs::encode_geosite(geosite)).expect("write geosite");
        (geoip_path, geosite_path)
    }

    #[test]
    fn geoip_keeps_only_the_first_requested_entry_per_code() {
        let entry = |code: &str, reverse_match| GeoIp {
            country_code: code.into(),
            reverse_match,
            ..GeoIp::default()
        };
        let mut data = vec![0x10, 1]; // Unknown varint before the entries.
        data.extend(geosite_rs::encode_geoip(GeoIpList {
            entry: vec![
                entry("unused", true),
                entry("TeSt", false),
                entry("TEST", true),
                entry("private", true),
            ],
        }));
        data.extend([0x1a, 1, 0xff]); // Unknown length-delimited field.
        let codes = BTreeSet::from(["TEST".to_owned(), "PRIVATE".to_owned()]);
        let selected = decode_geoip_data(&data, &"fixture", &codes).expect("valid GeoIP data");
        assert_eq!(selected.len(), 1);
        assert!(!selected["TEST"].reverse_match);
    }

    #[test]
    fn geoip_validates_the_entire_wire_after_finding_all_codes() {
        let data = geosite_rs::encode_geoip(GeoIpList {
            entry: vec![GeoIp {
                country_code: "A".into(),
                ..GeoIp::default()
            }],
        });
        let codes = BTreeSet::from(["A".to_owned()]);
        for tail in [
            &[0x80][..],                              // Truncated key.
            &[0x12, 2, 0],                            // Truncated unknown field.
            &[0x08, 1],                               // Wrong wire type for an entry.
            &[0x0a, 4, 0x0a, 1, b'A'],                // Truncated duplicate.
            &[0x0a, 3, 0x0a, 1, 0xff],                // Invalid UTF-8.
            &[0x0a, 6, 0x0a, 1, b'B', 0x12, 1, 0x80], // Invalid CIDR in an unused entry.
        ] {
            let malformed = [data.as_slice(), tail].concat();
            assert!(geosite_rs::decode_geoip(&malformed).is_err());
            let error = decode_geoip_data(&malformed, &"fixture", &codes)
                .expect_err("reject malformed GeoIP data");
            assert!(
                error
                    .to_string()
                    .contains("failed to parse geoip data fixture")
            );
        }
    }

    #[test]
    fn missing_geoip_counts_nested_uses_but_still_compiles_private_ranges() {
        let rules = [
            "GEOIP,TEST,DIRECT",
            "OR,((GEOIP,TEST,no-resolve),(GEOIP,LAN)),REJECT",
        ]
        .into_iter()
        .map(|rule| Rule::parse_mihomo(rule).expect("parse rule"))
        .collect();
        let mut warnings = Vec::new();
        let rules = expand_with_geo_paths(rules, || None, || None, &mut warnings)
            .expect("missing database is a warning");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("geoip.dat was not found; 2 GEOIP rule(s)"));
        assert!(matches!(&rules[0], Rule::GeoIp { .. }));
        let Rule::Or { rules, .. } = &rules[1] else {
            panic!("expected OR rule");
        };
        assert!(matches!(
            &rules[0],
            Rule::GeoIp {
                no_resolve: true,
                ..
            }
        ));
        assert!(matches!(&rules[1], Rule::GeoIpSet { code, .. } if code == "LAN"));
    }

    #[test]
    fn expands_geoip_and_geosite_rules() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (geoip_path, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![
                Rule::GeoIp {
                    code: "TEST".to_string(),
                    no_resolve: true,
                    target: "DIRECT".to_string(),
                },
                Rule::GeoSite {
                    code: "TEST".to_string(),
                    target: "REJECT".to_string(),
                },
            ],
            Some(&geoip_path),
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 2);
        match &rules[0] {
            Rule::GeoIpSet {
                code,
                matcher,
                no_resolve: true,
                target,
            } => {
                assert_eq!(code, "TEST");
                assert_eq!(target, "DIRECT");
                assert!(matcher.contains("192.0.2.1".parse().expect("ip")));
                assert!(!matcher.contains("198.51.100.1".parse().expect("ip")));
            }
            other => panic!("expected compiled GeoIP set, got {other:?}"),
        }
        match &rules[1] {
            Rule::GeoSiteSet {
                code,
                matcher,
                target,
            } => {
                assert_eq!(code, "TEST");
                assert_eq!(target, "REJECT");
                assert!(matcher.matches("cdn.keyword.test"));
                assert!(matcher.matches("www.example.com"));
                assert!(matcher.matches("global.example"));
                assert!(matcher.matches("full.example.com"));
                assert!(matcher.matches("IMAGES-7.GOG-STATICS.COM."));
                assert!(matcher.matches("edge.cdn12.downloads.test"));
                assert!(!matcher.matches("sub.images-7.gog-statics.com"));
                assert!(!matcher.matches("other.test"));
            }
            other => panic!("expected compiled GEOSITE set, got {other:?}"),
        }
    }

    #[test]
    fn filters_geosite_by_attribute() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::GeoSite {
                code: "TEST@CN".to_string(),
                target: "DIRECT".to_string(),
            }],
            None,
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::GeoSiteSet {
                code,
                matcher,
                target,
            } => {
                assert_eq!(code, "TEST@CN");
                assert_eq!(target, "DIRECT");
                assert!(matcher.matches("www.example.com"));
                assert!(matcher.matches("images-7.gog-statics.com"));
                assert!(!matcher.matches("cdn12.downloads.test"));
                assert!(!matcher.matches("global.example"));
                assert!(!matcher.matches("full.other.example"));
            }
            other => panic!("expected compiled GEOSITE set, got {other:?}"),
        }
    }

    #[test]
    fn geosite_regex_preserves_routing_order() {
        use xudao_rules::{Engine, Flow, Network};

        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);
        let rules = [
            "DOMAIN,images.gog-statics.com,First",
            "GEOSITE,TEST@CN,Geo",
            "DOMAIN,images-7.gog-statics.com,Later",
            "MATCH,Fallback",
        ]
        .into_iter()
        .map(|rule| Rule::parse_mihomo(rule).expect("parse rule"))
        .collect();
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(rules, None, Some(&geosite_path), None, &mut warnings)
            .expect("compile geosite rules");
        assert!(warnings.is_empty());
        let engine = Engine::new(rules);
        for (host, target) in [
            ("images.gog-statics.com", "First"),
            ("IMAGES-7.GOG-STATICS.COM", "Geo"),
            ("images-a.gog-statics.com", "Fallback"),
        ] {
            let flow = Flow {
                ingress: Default::default(),
                domain: Some(host),
                dst_ip: None,
                dst_port: 443,
                src_ip: None,
                src_port: 0,
                inbound: None,
                inbound_port: 0,
                network: Network::Tcp,
                process_name: None,
                process_path: None,
                uid: None,
            };
            assert_eq!(engine.route(&flow), Some(target));
        }
    }

    #[test]
    fn rejects_selected_invalid_or_over_budget_geosite_regexes() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("GeoSite.dat");
        for (domains, reason) in [
            (
                vec![regex_domain("[", None)],
                "invalid or unsupported syntax",
            ),
            (
                vec![regex_domain("(?=test)", None)],
                "invalid or unsupported syntax",
            ),
            (
                vec![regex_domain(&"a".repeat(2049), None)],
                "exceeds 2048 bytes",
            ),
            (
                vec![regex_domain("test", None); 513],
                "more than 512 regex entries",
            ),
            (
                vec![regex_domain(&"a".repeat(2048), None); 33],
                "combined regex pattern text exceeds",
            ),
            (
                vec![regex_domain(r"\w{1000}", None)],
                "compiled regex set exceeds",
            ),
        ] {
            let geosite = GeoSiteList {
                entry: vec![GeoSite {
                    country_code: "TEST".to_string(),
                    domain: [domains, vec![regex_domain(r"^valid\.test$", Some("ok"))]].concat(),
                }],
            };
            std::fs::write(&path, geosite_rs::encode_geosite(geosite)).expect("write geosite");
            let data = GeoSiteData::load(&path).expect("decode geosite");
            let error = data
                .matcher("TEST")
                .expect_err("invalid geo data")
                .to_string();
            assert!(error.contains("E_GEOSITE_REGEX: GEOSITE `TEST`"), "{error}");
            assert!(error.contains(reason), "{error}");

            let filtered = data.matcher("test@OK").expect("compile filtered geosite");
            assert_eq!(filtered.len(), 1);
            assert!(filtered.matches("valid.test"));
        }
    }

    #[test]
    fn expands_nested_logical_geo_conditions() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::And {
                rules: vec![
                    Rule::GeoSite {
                        code: "TEST".to_string(),
                        target: String::new(),
                    },
                    Rule::ProcessName {
                        value: "git".to_string(),
                        target: String::new(),
                    },
                ],
                target: "Git".to_string(),
            }],
            None,
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::And { rules, target } => {
                assert_eq!(target, "Git");
                assert!(matches!(&rules[0], Rule::GeoSiteSet { .. }));
                assert!(matches!(
                    &rules[1],
                    Rule::ProcessName { value, .. } if value == "git"
                ));
            }
            other => panic!("expected AND, got {other:?}"),
        }
    }

    #[test]
    fn reuses_compiled_sets_for_repeated_geo_codes() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (geoip_path, geosite_path) = write_geo_files(&directory);
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![
                Rule::GeoIp {
                    code: "TEST".to_string(),
                    no_resolve: true,
                    target: "DIRECT".to_string(),
                },
                Rule::GeoIp {
                    code: "test".to_string(),
                    no_resolve: true,
                    target: "REJECT".to_string(),
                },
                Rule::GeoSite {
                    code: "TEST".to_string(),
                    target: "DIRECT".to_string(),
                },
                Rule::GeoSite {
                    code: "TEST".to_string(),
                    target: "REJECT".to_string(),
                },
            ],
            Some(&geoip_path),
            Some(&geosite_path),
            None,
            &mut warnings,
        )
        .expect("expand rules");

        let first_ip = match &rules[0] {
            Rule::GeoIpSet { matcher, .. } => matcher,
            other => panic!("expected compiled GeoIP set, got {other:?}"),
        };
        let second_ip = match &rules[1] {
            Rule::GeoIpSet { code, matcher, .. } if code == "test" => matcher,
            other => panic!("expected compiled GeoIP set, got {other:?}"),
        };
        assert!(Arc::ptr_eq(first_ip, second_ip));

        let first_domain = match &rules[2] {
            Rule::GeoSiteSet { matcher, .. } => matcher,
            other => panic!("expected compiled GEOSITE set, got {other:?}"),
        };
        let second_domain = match &rules[3] {
            Rule::GeoSiteSet { matcher, .. } => matcher,
            other => panic!("expected compiled GEOSITE set, got {other:?}"),
        };
        assert!(Arc::ptr_eq(first_domain, second_domain));
    }

    #[test]
    fn public_geosite_helper_returns_match_patterns() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (_, geosite_path) = write_geo_files(&directory);

        let patterns = geosite_domains(&geosite_path, "TEST").expect("expand geosite");
        assert_eq!(
            patterns,
            vec![
                "*keyword*".to_string(),
                "+.example.com".to_string(),
                "+.global.example".to_string(),
                "full.example.com".to_string(),
            ]
        );

        let data = GeoSiteData::load(&geosite_path).expect("load geosite");
        let filtered = data.domains("test@CN").expect("expand attribute");
        assert_eq!(filtered, vec!["+.example.com".to_string()]);
        assert!(data.domains("MISSING").is_err());
    }

    #[test]
    fn geosite_selection_keeps_requested_base_codes_and_first_entry() {
        let data = geosite_rs::encode_geosite(GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "OTHER".to_string(),
                    domain: vec![domain(DomainType::Domain, "other.example", None)],
                },
                GeoSite {
                    country_code: "TeSt".to_string(),
                    domain: vec![domain(DomainType::Domain, "first.example", Some("CN"))],
                },
                GeoSite {
                    country_code: "test".to_string(),
                    domain: vec![domain(DomainType::Domain, "second.example", None)],
                },
            ],
        });
        let codes = BTreeSet::from(["TEST@cn".to_string(), "other".to_string()]);
        let selected =
            GeoSiteData::decode_selected(&data, &"fixture", &codes).expect("selected geosite");

        let matcher = selected.matcher("test").expect("selected TEST");
        assert!(matcher.matches("first.example"));
        assert!(!matcher.matches("second.example"));
        assert!(
            selected
                .matcher("OTHER")
                .expect("selected OTHER")
                .matches("other.example")
        );
        assert_eq!(
            selected.domains("TEST@CN").expect("filtered domains"),
            vec!["+.first.example".to_string()]
        );
        assert!(selected.matcher("MISSING").is_err());
    }

    #[test]
    fn geosite_selection_preserves_country_code_whitespace() {
        let data = geosite_rs::encode_geosite(GeoSiteList {
            entry: vec![GeoSite {
                country_code: "CUSTOM ".to_string(),
                domain: vec![domain(DomainType::Domain, "custom.example", None)],
            }],
        });
        let full = GeoSiteData::decode(&data, &"fixture").expect("full geosite");
        assert!(
            full.matcher("CUSTOM ")
                .expect("padded code matches in full loader")
                .matches("custom.example")
        );
        assert!(full.matcher("CUSTOM").is_err());

        let padded = BTreeSet::from(["CUSTOM ".to_string()]);
        let selected =
            GeoSiteData::decode_selected(&data, &"fixture", &padded).expect("selected geosite");
        assert!(
            selected
                .matcher("CUSTOM ")
                .expect("selected padded code")
                .matches("custom.example")
        );

        let unpadded = BTreeSet::from(["CUSTOM".to_string()]);
        let selected =
            GeoSiteData::decode_selected(&data, &"fixture", &unpadded).expect("selected geosite");
        assert!(selected.matcher("CUSTOM").is_err());
    }

    #[test]
    fn geosite_selection_validates_unselected_entries_and_tails() {
        let valid = geosite_rs::encode_geosite(GeoSiteList {
            entry: vec![GeoSite {
                country_code: "KEEP".to_string(),
                domain: vec![domain(DomainType::Domain, "keep.example", None)],
            }],
        });
        let codes = BTreeSet::from(["KEEP".to_string()]);
        let unknown = [valid.as_slice(), &[0x10, 1]].concat();
        let selected = GeoSiteData::decode_selected(&unknown, &"fixture", &codes)
            .expect("unknown fields are skipped");
        assert!(
            selected
                .matcher("KEEP")
                .expect("selected")
                .matches("keep.example")
        );

        let nested = [
            0x0a, 0x0d, 0x0a, 6, b'U', b'N', b'U', b'S', b'E', b'D', 0x12, 3, 0x12, 1, 0xff,
        ];
        for tail in [
            &[0x80][..],               // Truncated key.
            &[0x12, 2, 0],             // Truncated unknown field.
            &[0x08, 1],                // Wrong wire type for an entry.
            &[0x0a, 4, 0x0a, 1, b'A'], // Truncated duplicate.
            &[0x0a, 3, 0x0a, 1, 0xff], // Invalid UTF-8 in an unused entry.
            &[0x0a, 2, 0x08, 1],       // Wrong wire type in an unused entry.
            &nested[..],               // Invalid nested field in an unused entry.
        ] {
            let malformed = [valid.as_slice(), tail].concat();
            assert!(geosite_rs::decode_geosite(&malformed).is_err());
            let error = GeoSiteData::decode_selected(&malformed, &"fixture", &codes)
                .err()
                .expect("reject malformed GeoSite data");
            assert!(
                error
                    .to_string()
                    .contains("failed to parse geosite data fixture")
            );
        }
    }

    #[test]
    fn dns_geosites_select_only_codes_without_routing_matchers() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("geosite.dat");
        let data = geosite_rs::encode_geosite(GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "TEST".to_string(),
                    domain: vec![domain(DomainType::Domain, "routing.example", None)],
                },
                GeoSite {
                    country_code: "DNS".to_string(),
                    domain: vec![domain(DomainType::Domain, "dns.example", None)],
                },
                GeoSite {
                    country_code: "UNUSED".to_string(),
                    domain: vec![domain(DomainType::Domain, "unused.example", None)],
                },
            ],
        });
        std::fs::write(&path, data).expect("write geosite");

        let dns = DnsConfig {
            fake_ip_filter: vec!["geosite:TEST".to_string(), "geosite:DNS".to_string()],
            ..DnsConfig::default()
        };
        let routing = Arc::new(DomainMatcher::new().build());
        let rules = [Rule::GeoSiteSet {
            code: "TEST".to_string(),
            matcher: Arc::clone(&routing),
            target: String::new(),
        }];
        let requested = std::cell::Cell::new(None);
        let compiled = compile_dns_geosites(&dns, &rules, true, |codes| {
            requested.set(Some(codes.clone()));
            Ok(Some(GeoSiteData::load_selected(&path, codes)?))
        })
        .expect("compile DNS geosites")
        .expect("database available");

        assert_eq!(requested.take(), Some(BTreeSet::from(["dns".to_string()])));
        assert!(Arc::ptr_eq(&compiled["test"], &routing));
        assert!(compiled["dns"].matches("dns.example"));
        assert!(!compiled["dns"].matches("unused.example"));
    }

    #[test]
    fn expands_private_geoip_without_database() {
        let mut warnings = Vec::new();
        let rules = expand_geo_rules(
            vec![Rule::GeoIp {
                code: "PRIVATE".to_string(),
                no_resolve: true,
                target: "DIRECT".to_string(),
            }],
            None,
            None,
            None,
            &mut warnings,
        )
        .expect("expand rules");
        assert_eq!(rules.len(), 1);
        match &rules[0] {
            Rule::GeoIpSet {
                code,
                matcher,
                no_resolve: true,
                target,
            } => {
                assert_eq!(code, "PRIVATE");
                assert_eq!(target, "DIRECT");
                assert!(matcher.contains("10.1.2.3".parse().expect("ip")));
                assert!(matcher.contains("192.168.1.1".parse().expect("ip")));
                assert!(matcher.contains("::1".parse().expect("ip")));
                assert!(!matcher.contains("198.51.100.1".parse().expect("ip")));
            }
            other => panic!("expected compiled private GeoIP set, got {other:?}"),
        }
    }
}
