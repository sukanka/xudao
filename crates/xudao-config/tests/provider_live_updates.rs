use std::fs;

use xudao_config::{ProviderSource, load_from_path};

#[test]
fn replace_empty_and_repeated_classical_uses_without_opening_peer_sources() {
    let dir = tempfile::tempdir().expect("directory");
    let local = dir.path().join("local.txt");
    let other = dir.path().join("other.txt");
    fs::write(&local, "").expect("empty classical set");
    fs::write(&other, "peer.example\n").expect("peer set");
    let path = dir.path().join("config.yaml");
    fs::write(
        &path,
        r#"
mixed-port: 7890
rule-providers:
  local: {type: file, behavior: classical, format: text, path: local.txt}
  other: {type: file, behavior: domain, format: text, path: other.txt}
rules: ['RULE-SET,local,DIRECT', 'RULE-SET,other,REJECT', 'RULE-SET,local,REJECT', 'MATCH,DIRECT']
"#,
    )
    .expect("configuration");
    let mut config = load_from_path(&path).expect("load").config;
    fs::remove_file(&other).expect("take peer offline");
    fs::remove_file(&path).expect("take configuration source offline");
    for (content, targets) in [
        (
            "DOMAIN,a.example\nDOMAIN,b.example\n",
            vec!["DIRECT", "DIRECT", "REJECT", "REJECT", "REJECT", "DIRECT"],
        ),
        ("", vec!["REJECT", "DIRECT"]),
        (
            "DOMAIN,new.example\n",
            vec!["DIRECT", "REJECT", "REJECT", "DIRECT"],
        ),
    ] {
        fs::write(&local, content).expect("change local set");
        let mut prepared = config
            .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
            .expect("prepare");
        let updated = prepared.config.take().expect("changed");
        prepared.publish(|| config = updated).expect("publish");
        assert_eq!(
            config
                .rules
                .iter()
                .map(|rule| rule.target())
                .collect::<Vec<_>>(),
            targets
        );
        assert_eq!(
            config.rule_providers["local"].rule_count,
            content.lines().count()
        );
    }
    fs::write(&local, "GEOIP,PRIVATE\n").expect("classical geo entry");
    let prepared = config
        .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
        .expect("prepare shared geo matcher");
    let updated = prepared.config.as_ref().expect("candidate");
    match (&updated.rules[0], &updated.rules[2]) {
        (
            xudao_rules::Rule::GeoIpSet { matcher: first, .. },
            xudao_rules::Rule::GeoIpSet {
                matcher: second, ..
            },
        ) => assert!(std::sync::Arc::ptr_eq(first, second)),
        _ => panic!("expected both uses to share a compiled GeoIP matcher"),
    }
    fs::write(&local, "DOMAIN,prepared.example\n").expect("candidate");
    let prepared = config
        .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
        .expect("prepare");
    fs::write(&local, "MATCH\n").expect("concurrent file edit");
    assert_eq!(
        prepared
            .publish(|| panic!("stale candidate installed"))
            .expect_err("conflict")
            .code(),
        "provider-cache-conflict"
    );
    assert_eq!(
        config
            .prepare_provider_update(&config.rules, ProviderSource::Rule, "local", None)
            .err()
            .expect("invalid classical entry")
            .code(),
        "provider-candidate-invalid"
    );
}
