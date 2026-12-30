use std::borrow::Cow;

#[cfg(target_os = "linux")]
use xudao_config::GeoDatabase;

use super::{Config, CoreError, EngineState, Rule, RuleEngine};

/// Original top-level positions, including entries inside classical provider ranges.
pub(super) type SuspendedRules = Box<[(usize, Rule)]>;

pub(super) fn take_rules(config: &mut Config) -> Result<(RuleEngine, SuspendedRules), CoreError> {
    #[cfg(target_os = "linux")]
    let (ip_pending, site_pending) = (
        config.geo_pending(GeoDatabase::Ip),
        config.geo_pending(GeoDatabase::Site),
    );
    #[cfg(not(target_os = "linux"))]
    let (ip_pending, site_pending) = (false, false);

    let mut suspended = Vec::new();
    let mut active = std::mem::take(&mut config.rules)
        .into_iter()
        .enumerate()
        .filter_map(
            |(index, rule)| match should_suspend(&rule, ip_pending, site_pending) {
                Ok(true) => {
                    suspended.push((index, rule));
                    None
                }
                Ok(false) => Some(Ok(rule)),
                Err(error) => Some(Err(error)),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    if !suspended.is_empty() {
        // In-place collection can retain space for an entire suspended provider.
        active.shrink_to_fit();
    }
    Ok((RuleEngine::new(active), suspended.into_boxed_slice()))
}

fn should_suspend(rule: &Rule, ip_pending: bool, site_pending: bool) -> Result<bool, CoreError> {
    match rule {
        Rule::GeoIp { .. } | Rule::SrcGeoIp { .. } if ip_pending => Ok(true),
        Rule::GeoSite { .. } if site_pending => Ok(true),
        Rule::IpAsn { .. } | Rule::SrcIpAsn { .. } => Err(CoreError::InvalidConfig(
            "IP-ASN rules were not expanded because a local ASN database is unavailable; \
             reload with ASN.mmdb or asn.mmdb"
                .to_string(),
        )),
        Rule::GeoIp { .. } | Rule::SrcGeoIp { .. } | Rule::GeoSite { .. } => {
            Err(CoreError::InvalidConfig(
                "GEOIP/GEOSITE rules were not expanded because geo data is unavailable; \
             set general.geoip_path/general.geosite_path or XUDAO_GEOIP_PATH/XUDAO_GEOSITE_PATH"
                    .to_string(),
            ))
        }
        Rule::And { rules, .. } | Rule::Or { rules, .. } | Rule::Not { rules, .. } => {
            // A deferred child suspends the entire expression, but every sibling
            // still needs validation against its own database.
            let mut suspend = false;
            for child in rules {
                suspend |= should_suspend(child, ip_pending, site_pending)?;
            }
            Ok(suspend)
        }
        _ => Ok(false),
    }
}

impl EngineState {
    /// Restore provider offsets and all geo dependencies for control-plane updates.
    pub(crate) fn rules_for_update(&self) -> Cow<'_, [Rule]> {
        let active = self.rules();
        if self.suspended_rules.is_empty() {
            return Cow::Borrowed(active);
        }
        let mut full = Vec::with_capacity(active.len() + self.suspended_rules.len());
        let mut active = active.iter();
        for (index, rule) in &self.suspended_rules {
            full.extend(active.by_ref().take(index - full.len()).cloned());
            full.push(rule.clone());
        }
        full.extend(active.cloned());
        Cow::Owned(full)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::path::Path;

    use xudao_config::{ConfigError, DIRECT, ProviderSource, REJECT, prepare_daemon_config};
    use xudao_proxy::{ConnectionMeta, Target};
    use xudao_rules::Network;

    use super::*;
    use crate::engine::{Engine, rule_flow};

    fn deferred(base: &Path, profile: &str) -> Config {
        let path = base.join("profile.yaml");
        fs::write(
            &path,
            format!("mixed-port: 7890\ngeodata-mode: true\ngeodata-loader: standard\n{profile}"),
        )
        .unwrap();
        prepare_daemon_config(&path, base, None, &|_, _| {
            Err(ConfigError::DeferredGeoDownload("fetch-transport"))
        })
        .unwrap()
        .publish()
        .unwrap()
        .config
    }

    fn route<'a>(state: &'a EngineState, authority: &str) -> Option<&'a str> {
        let meta = ConnectionMeta {
            inbound: "mixed".into(),
            inbound_port: 7890,
            source: "127.0.0.1:1234".parse().unwrap(),
            client_remote: None,
            process: None,
        };
        let target = Target::parse_authority(authority).unwrap();
        state
            .rules
            .route(&rule_flow(&target, None, &meta, Network::Tcp))
    }

    #[test]
    fn pending_logical_rules_are_absent_from_both_matchers() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = deferred(
            directory.path(),
            r#"
geox-url: {geoip: 'https://data.invalid/ip', geosite: 'https://data.invalid/site'}
rules:
  - NOT,((GEOSITE,TEST)),DIRECT
  - OR,((DOMAIN,example.test),(GEOIP,TEST)),DIRECT
  - AND,((NETWORK,tcp),(NOT,((GEOIP,TEST)))),DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT
  - GEOIP,PRIVATE,DIRECT
  - GEOIP,LAN,DIRECT
  - MATCH,REJECT
"#,
        );
        config.ebpf.enable = true;
        config.ebpf.local_tcp = true;
        let original = config.rules.clone();
        let state = Engine::new(config).unwrap().current();
        assert_eq!(state.rules(), &original[3..]);
        assert_eq!(state.rules_for_update().as_ref(), original);
        assert_eq!(route(&state, "example.test:443"), Some(REJECT));
        assert_eq!(route(&state, "10.1.2.3:443"), Some(DIRECT));
        assert_eq!(route(&state, "192.0.2.1:443"), Some(DIRECT));
        let plan = state.effective_plan().unwrap();
        assert_eq!(plan.v4_rules()[0].prefix.bytes(), [192, 0, 2, 0]);
    }

    #[test]
    fn pending_geosite_cannot_hide_unmanaged_geoip_in_the_same_rule() {
        let directory = tempfile::tempdir().unwrap();
        let config = deferred(
            directory.path(),
            r#"
geox-url: {geosite: 'https://data.invalid/site'}
rules:
  - OR,((GEOSITE,TEST),(NOT,((GEOIP,TEST)))),DIRECT
  - MATCH,REJECT
"#,
        );
        assert!(config.geo_pending(GeoDatabase::Site));
        assert!(!config.geo_pending(GeoDatabase::Ip));
        assert!(matches!(
            Engine::new(config),
            Err(CoreError::InvalidConfig(message)) if message.contains("GEOIP/GEOSITE")
        ));
    }

    #[test]
    fn proxy_update_must_preserve_targets_of_suspended_rules() {
        let directory = tempfile::tempdir().unwrap();
        let provider = directory.path().join("proxies.yaml");
        fs::write(&provider, "proxies: [{name: node, type: direct}]\n").unwrap();
        let config = deferred(
            directory.path(),
            r#"
geox-url: {geosite: 'https://data.invalid/site'}
proxy-providers:
  local: {type: file, path: proxies.yaml}
rules: ['GEOSITE,TEST,node']
"#,
        );
        let state = Engine::new(config).unwrap().current();
        assert_eq!(route(&state, "example.test:443"), None);
        fs::write(&provider, "proxies: [{name: replacement, type: direct}]\n").unwrap();
        assert!(matches!(
            state.stage_provider(ProviderSource::Proxy, "local", None),
            Err(error) if error.code() == "provider-candidate-invalid"
        ));
    }

    #[test]
    fn recovery_restores_the_updated_provider_range_in_rule_order() {
        let directory = tempfile::tempdir().unwrap();
        let provider = directory.path().join("rules.txt");
        fs::write(&provider, "GEOSITE,OLD\n").unwrap();
        let config = deferred(
            directory.path(),
            r#"
geox-url: {geosite: 'https://data.invalid/site'}
rule-providers:
  local: {type: file, path: rules.txt, behavior: classical, format: text}
rules: ['GEOSITE,GEOSITE-TEST,REJECT', 'RULE-SET,local,DIRECT', 'MATCH,REJECT']
"#,
        );
        let initial = Engine::new(config).unwrap().current();
        fs::write(&provider, "DOMAIN,live.test\nGEOSITE,GEOSITE-TEST@CN\n").unwrap();
        let (prepared, candidate) = initial
            .stage_provider(ProviderSource::Rule, "local", None)
            .unwrap();
        prepared.publish(|| {}).unwrap();
        let updated = candidate.unwrap();
        assert_eq!(route(&initial, "live.test:443"), Some(REJECT));
        assert_eq!(route(&updated, "live.test:443"), Some(DIRECT));
        let data = include_bytes!("../../../../tests/compat/mihomo/geosite-regex/GeoSite.dat");
        let recovered = updated
            .config
            .prepare_pending_geo(&updated.rules_for_update(), GeoDatabase::Site, &|_, _| {
                Ok(data.to_vec())
            })
            .unwrap()
            .unwrap();
        let state = Engine::new(recovered.config).unwrap().current();
        assert!(matches!(state.rules_for_update(), Cow::Borrowed(_)));
        assert!(matches!(state.rules(), [
            Rule::GeoSiteSet { target: first, .. },
            Rule::Domain { value, .. },
            Rule::GeoSiteSet { target: second, .. },
            Rule::Match { .. },
        ] if first == REJECT && value == "live.test" && second == DIRECT));
    }
}
