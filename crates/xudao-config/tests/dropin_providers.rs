use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::tempdir;
use xudao_config::{
    ConfigLoadOptions, Outbound, ProviderSource, load_from_path_with_base,
    prepare_from_path_with_options, prepare_from_path_with_profile,
};
use xudao_rules::{Rule, RuleSetMatcher};

fn write_dropin(dir: &Path, native: &str, yaml: &str) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(dir.join("mihomo.yaml"), yaml).unwrap();
    let header = "version = 1\ninclude = 'mihomo.yaml'\ninbounds.mixed.listen = '127.0.0.1:7890'";
    fs::write(&path, format!("{header}\n{native}")).unwrap();
    path
}

fn assert_ads_rule(rule: &Rule, target: &str, domain: &str) {
    assert_eq!(rule.target(), target);
    assert!(matches!(
        rule,
        Rule::RuleSet { name, matcher: RuleSetMatcher::Domain(set), .. }
            if name == "ads" && set.matches(domain)
    ));
}

#[test]
fn native_rules_follow_included_provider_updates_in_the_data_directory() {
    let configs = tempdir().unwrap();
    let data = tempdir().unwrap();
    let domains = data.path().join("domains.yaml");
    fs::write(&domains, "payload: [ads.example]\n").unwrap();
    let native = "rules = [{ type = 'rule-set', provider = 'ads', target = 'REJECT' }]";
    let yaml = r"
rule-providers:
  ads: {type: file, behavior: domain, path: domains.yaml}
rules: ['RULE-SET,unused,DIRECT']
";
    let path = write_dropin(configs.path(), native, yaml);
    let config = load_from_path_with_base(&path, data.path()).unwrap().config;
    assert_eq!(config.rule_provider_caches["ads"].path, domains);
    assert_eq!(config.rules.len(), 1);
    assert_ads_rule(&config.rules[0], "REJECT", "ads.example");

    fs::write(&domains, "payload: [new.example, other.example]\n").unwrap();
    let next = config
        .prepare_provider_update(&config.rules, ProviderSource::Rule, "ads", None)
        .unwrap()
        .config
        .expect("changed rules");
    assert_eq!(next.rule_providers["ads"].rule_count, 2);
    assert_ads_rule(&next.rules[0], "REJECT", "new.example");
}

#[test]
fn included_rules_use_native_providers_before_remote_lookup() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("ads.yaml"), "payload: [local.example]\n").unwrap();
    let native = "rule-providers.ads = { type = 'file', behavior = 'domain', path = 'ads.yaml' }";
    let remote = r"
rule-providers:
  ads: {type: http, behavior: domain, path: missing.yaml, url: 'http://127.0.0.1:1/ads'}
";
    let offline = ConfigLoadOptions {
        allow_network: false,
    };
    for providers in ["", remote] {
        let yaml = format!("{providers}\nrules: ['RULE-SET,ads,DIRECT']");
        let path = write_dropin(dir.path(), native, &yaml);
        let prepared = prepare_from_path_with_options(&path, dir.path(), None, offline).unwrap();
        assert_ads_rule(&prepared.loaded.config.rules[0], "DIRECT", "local.example");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn routing_revalidates_the_accepted_target_on_provider_refresh() {
    let dir = tempdir().unwrap();
    let nodes = dir.path().join("nodes.yaml");
    fs::write(&nodes, "proxies: [{name: old, type: direct}]").unwrap();
    let yaml = r"
proxy-providers:
  feed: {type: http, path: nodes.yaml, url: 'http://127.0.0.1:1/nodes'}
rules: ['MATCH,DIRECT']
";
    let native = "[routing]\nunknown_domain = 'old'";
    let path = write_dropin(dir.path(), native, yaml);
    let load = || load_from_path_with_base(&path, dir.path()).unwrap().config;
    let config = load();
    write_dropin(dir.path(), &native.replace("old", "new"), yaml);
    let both = b"proxies: [{name: old, type: direct}, {name: new, type: direct}]";
    let mut update = config
        .prepare_provider_update(
            &config.rules,
            ProviderSource::Proxy,
            "feed",
            Some(both.to_vec()),
        )
        .unwrap();
    let updated = update.config.take().unwrap();
    assert_eq!(updated.routing.unknown_domain.as_deref(), Some("old"));
    update.publish(|| {}).unwrap();

    let new = b"proxies: [{name: new, type: direct}]";
    let error = updated
        .prepare_provider_update(
            &updated.rules,
            ProviderSource::Proxy,
            "feed",
            Some(new.to_vec()),
        )
        .err()
        .expect("refresh would drop the active target");
    assert_eq!(error.code(), "provider-candidate-invalid");
    let source = updated.provider_source.as_ref().unwrap();
    let error = source
        .publish_candidate(&nodes, new.to_vec(), |_| Ok(()))
        .expect_err("replay must validate the accepted overlay before publication");
    assert_eq!(error.code(), "provider-candidate-invalid");
    assert_eq!(fs::read(&nodes).unwrap(), both);
    assert_eq!(load().routing.unknown_domain.as_deref(), Some("new"));
}

#[cfg(target_os = "linux")]
#[test]
fn policy_checks_the_composed_snapshot_on_offline_load_and_provider_replay() {
    let dir = tempdir().unwrap();
    let nodes = dir.path().join("nodes.yaml");
    let original = "proxies: [{name: Tokyo, type: socks5, server: 192.0.2.1, port: 1080}]";
    fs::write(&nodes, original).unwrap();
    let yaml = r"
proxy-providers:
  feed: {type: http, path: nodes.yaml, url: 'http://127.0.0.1:1/nodes'}
proxy-groups:
  - {name: Auto, type: url-test, use: [feed]}
rules: ['MATCH,DIRECT']
";
    let native = r"
[policy.work]
allowed_paths = ['auto']
objective = 'lowest-latency'
regions = { TOKYO = 'JP' }
";
    let path = write_dropin(dir.path(), native, yaml);
    let offline =
        || xudao_config::prepare_offline_config(&path, dir.path(), &|| Ok(BTreeMap::new()));
    let config = load_from_path_with_base(&path, dir.path()).unwrap().config;
    assert_eq!(config.policies["work"].allowed_paths, ["auto"]);
    assert_eq!(offline().unwrap().loaded.config.policies, config.policies);

    // A refresh must use the accepted metadata, even if the overlay changes on disk.
    write_dropin(dir.path(), &native.replace("TOKYO", "OSAKA"), yaml);
    let changed = original.replace("1080", "1081").into_bytes();
    let refreshed = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "feed", Some(changed))
        .unwrap()
        .config
        .expect("changed proxy port");
    assert_eq!(refreshed.policies, config.policies);

    let replacement = original.replace("Tokyo", "Osaka").into_bytes();
    let error = config
        .prepare_provider_update(
            &config.rules,
            ProviderSource::Proxy,
            "feed",
            Some(replacement.clone()),
        )
        .err()
        .expect("active metadata would lose its leaf");
    assert_eq!(error.code(), "provider-candidate-invalid");
    let source = config.provider_source.as_ref().unwrap();
    let error = source
        .publish_candidate(&nodes, replacement, |_| Ok(()))
        .unwrap_err();
    assert_eq!(error.code(), "provider-candidate-invalid");
    assert_eq!(fs::read_to_string(nodes).unwrap(), original);
    let error = offline().err().expect("new overlay requires Osaka");
    assert!(error.to_string().contains("[policy-metadata]"), "{error}");
}

#[test]
fn proxy_refresh_and_http_publication_keep_the_accepted_routes_until_reload() {
    let configs = tempdir().unwrap();
    let data = tempdir().unwrap();
    let nodes = data.path().join("nodes.yaml");
    fs::write(&nodes, "proxies: [{name: old, type: direct}]\n").unwrap();
    let native = r"
profile.store-selected = true
outbounds.via = { type = 'direct' }
proxy-groups.zulu = { type = 'url-test', proxies = ['via', 'DIRECT'] }
proxy-groups.route = { type = 'select', proxies = ['REJECT', 'via'] }
proxy-groups.alpha = { type = 'fallback', proxies = ['DIRECT', 'via'] }
[rule-providers.ads]
type = 'http'
behavior = 'domain'
url = 'http://127.0.0.1:1/ads'
path = 'ads.yaml'
proxy = 'route'
interval = '1h'
";
    let yaml = r"
profile: {store-selected: false}
proxy-providers:
  feed: {type: file, path: nodes.yaml, override: {additional-prefix: 'live-'}}
proxy-groups:
  - {name: route, type: select, use: [feed]}
  - {name: pool, type: select, use: [feed]}
rule-providers:
  ads: {type: http, behavior: domain, path: unused, url: invalid}
  peer: {type: http, behavior: domain, proxy: route, path: peer.yaml, url: 'http://127.0.0.1:1/peer'}
rules: ['RULE-SET,ads,pool', 'RULE-SET,peer,route', 'MATCH,route']
";
    let path = write_dropin(configs.path(), native, yaml);
    let prepared = prepare_from_path_with_profile(
        &path,
        data.path(),
        &|config, outbound, _, _| {
            assert!(config.profile.store_selected);
            assert_eq!(outbound, "via");
            assert_eq!(config.outbounds["via"], Outbound::Direct);
            Ok(b"payload: [ads.example]\n".to_vec())
        },
        Some(&|| Ok(BTreeMap::from([("route".into(), "via".into())]))),
    )
    .unwrap();
    assert_eq!(prepared.selections["route"], "via");
    let config = prepared.publish().unwrap().config;
    assert_eq!(config.rule_provider_caches["ads"].interval_secs, Some(3600));
    assert_eq!(config.rule_providers["peer"].rule_count, 1);
    assert_ads_rule(&config.rules[0], "pool", "ads.example");
    assert_eq!(config.group_order, ["route", "pool", "zulu", "alpha"]);
    assert_eq!(config.groups["pool"].members, ["live-old"]);
    assert_eq!(config.groups["route"].members, ["REJECT", "via"]);

    let edited_native = native.replace("REJECT", "DIRECT");
    let edited_yaml = yaml.replace("live-", "pending-");
    write_dropin(configs.path(), &edited_native, &edited_yaml);
    fs::write(&nodes, "proxies: [{name: new, type: direct}]\n").unwrap();
    let next = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "feed", None)
        .unwrap()
        .config
        .expect("changed subscription");
    assert_eq!(next.group_order, config.group_order);
    assert_eq!(next.groups["pool"].members, ["live-new"]);
    assert_eq!(next.groups["route"].members, ["REJECT", "via"]);
    assert_eq!(next.rule_provider_caches, config.rule_provider_caches);
    assert!(!next.outbounds.contains_key("live-old"));

    let cache = data.path().join("ads.yaml");
    let body = b"payload: [changed.example]\n";
    let source = next.provider_source.as_ref().unwrap();
    source
        .publish_candidate(&cache, body.to_vec(), |candidate| {
            assert_eq!(candidate.groups, next.groups);
            assert_eq!(candidate.group_order, next.group_order);
            assert_eq!(candidate.rule_provider_caches, config.rule_provider_caches);
            assert_ads_rule(&candidate.rules[0], "pool", "changed.example");
            Ok(())
        })
        .unwrap();
    assert_eq!(fs::read(cache).unwrap(), body);

    let reloaded = load_from_path_with_base(&path, data.path()).unwrap().config;
    assert_eq!(reloaded.groups["pool"].members, ["pending-new"]);
    assert_eq!(reloaded.groups["route"].members, ["DIRECT", "via"]);
}
