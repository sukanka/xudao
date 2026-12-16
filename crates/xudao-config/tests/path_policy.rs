use xudao_config::{Config, parse_mihomo, parse_native};

const NATIVE: &str = r#"
version = 1
inbounds.mixed.listen = "127.0.0.1:7890"
outbounds.Tokyo = { type = "socks5", server = "192.0.2.1", port = 1080 }
outbounds.Bypass = { type = "direct" }
outbounds.Block = { type = "reject" }
proxy-groups.Pick = { type = "select", proxies = ["DIRECT", "Tokyo"] }
rules = [{ type = "match", target = "DIRECT" }]
"#;

const YAML: &str = "mixed-port: 7890\nrules: ['MATCH,DIRECT']\n";

#[test]
fn policies_are_opt_in_and_mihomo_keeps_its_unknown_key_warning() {
    assert!(Config::default().policies.is_empty());
    assert!(parse_native(NATIVE).unwrap().config.policies.is_empty());
    let plain = parse_mihomo(YAML).unwrap();
    assert!(plain.config.policies.is_empty());
    let yaml = format!("{YAML}policy: {{work: {{allow_direct: true}}}}\n");
    let loaded = parse_mihomo(&yaml).unwrap();
    assert_eq!(loaded.config, plain.config);
    assert_eq!(
        loaded.warnings,
        ["top-level mihomo config has unsupported keys: policy"]
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn explicit_policies_require_linux() {
    for policy in ["[policy]", "[policy.work]\nallowed_paths = ['Tokyo']"] {
        let error = parse_native(&format!("{NATIVE}{policy}")).unwrap_err();
        assert!(error.to_string().contains("[policy-unsupported]"));
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn private_profiles_reject_explicit_policy_even_when_empty_or_included() {
    use std::{fs, sync::Arc};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(dir.path().join("base.yaml"), YAML).unwrap();
    for text in [
        format!("{NATIVE}[policy]"),
        format!("include = 'base.yaml'\n{NATIVE}[policy.work]\nallowed_paths = ['Tokyo']"),
    ] {
        fs::write(&path, text).unwrap();
        let error = xudao_config::load_private_config(
            &path,
            Arc::new(|path| fs::File::open(path)),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("[policy-unsupported]"),
            "{error}"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use xudao_config::{PathObjective, PathPolicy};

    #[test]
    fn native_policies_preserve_spelling_order_and_daemon_configuration() {
        let mut loaded = parse_native(&format!(
            r#"{NATIVE}
[policy.Work]
allowed_paths = ["tOkYo", "PICK"]
required_region = "JP"
max_cost = 4294967295
regions = {{ TOKYO = "jp" }}
costs = {{ tokyo = 0 }}
allow_direct = false
[policy.backup]
allowed_paths = ["Pick"]
objective = "availability"
[policy.budget]
allowed_paths = ["Tokyo"]
objective = "lowest-cost"
"#
        ))
        .unwrap();
        let config = &mut loaded.config;
        let work: &PathPolicy = config.resolve_policy("WORK").unwrap();
        assert_eq!(work, &config.policies["Work"]);
        assert_eq!(work.allowed_paths, ["tOkYo", "PICK"]);
        assert_eq!(work.objective, PathObjective::LowestLatency);
        assert_eq!(work.required_region.as_deref(), Some("JP"));
        assert_eq!(work.max_cost, Some(u32::MAX));
        assert_eq!(work.regions["TOKYO"], "jp");
        assert_eq!(work.costs["tokyo"], 0);
        assert_eq!(
            config.policies["backup"].objective,
            PathObjective::Availability
        );
        let budget = &config.policies["budget"];
        assert_eq!(budget.objective, PathObjective::LowestCost);
        assert!(!budget.allow_direct && budget.costs.is_empty());
        config.policies.clear();
        let plain = parse_native(NATIVE).unwrap();
        assert_eq!(*config, plain.config);
        assert_eq!(loaded.warnings, plain.warnings);
    }

    #[test]
    fn reject_malformed_policies_and_positional_arrays() {
        for input in [
            "policy = []",
            "policy.work = [['Tokyo']]",
            "[[policy.work]]\nallowed_paths = ['Tokyo']",
            "[policy.work]",
            "policy.work.allowed_paths = []",
            "policy.work.allowed_paths = 'Tokyo'",
            "policy.work.allowed_paths = [1]",
            "[policy.' ']\nallowed_paths = ['Tokyo']",
            "[policy.x]\nallowed_paths = ['Tokyo', 'TOKYO']",
            "[policy.x]\nallowed_paths = ['Tokyo']\n[policy.X]\nallowed_paths = ['Pick']",
        ] {
            assert!(
                parse_native(&format!("{NATIVE}{input}")).is_err(),
                "{input}"
            );
        }
        for field in [
            "allow_direct = true",
            "allow_direct = 'false'",
            "allow_driect = false",
            "objective = 'random'",
            "objective = { availability = {} }",
            "max_cost = -1",
            "max_cost = 4294967296",
            "costs = { Tokyo = -1 }",
            "costs = { Tokyo = 4294967296 }",
            "costs = { Tokyo = 1.0 }",
            "costs = { Tokyo = 1, TOKYO = 1 }",
            "regions = { Tokyo = 'JP', TOKYO = 'JP' }",
            "regions = []",
            "costs = []",
            "required_region = 'J'",
            "required_region = 'J1'",
            "regions = { Tokyo = 'JPN' }",
            "regions = { Tokyo = 'é' }",
        ] {
            let text = format!("{NATIVE}[policy.work]\nallowed_paths = ['Tokyo']\n{field}");
            assert!(parse_native(&text).is_err(), "{field}");
        }
    }

    #[test]
    fn reject_unknown_names_and_direct_or_reject_aliases_in_every_reference() {
        for name in [
            "", "  ", "missing", "dIrect", "REJECT", "bypass", "BLOCK", "pick",
        ] {
            for field in [
                format!("costs = {{ '{name}' = 0 }}"),
                format!("regions = {{ '{name}' = 'JP' }}"),
            ] {
                let text = format!("{NATIVE}[policy.work]\nallowed_paths = ['Tokyo']\n{field}");
                assert!(parse_native(&text).is_err(), "{field}");
            }
            if name != "pick" {
                let text = format!("{NATIVE}[policy.work]\nallowed_paths = ['{name}']");
                assert!(parse_native(&text).is_err(), "{name}");
            }
        }
    }

    #[test]
    fn enforce_policy_path_and_metadata_limits() {
        let named = |name: &str| {
            parse_native(&format!(
                "{NATIVE}[policy.'{name}']\nallowed_paths = ['Tokyo']"
            ))
        };
        let longest = "é".repeat(2048);
        assert!(named(&longest).is_ok());
        let error = named(&format!("{longest}x")).unwrap_err();
        assert!(error.to_string().contains("[policy-name]"), "{error}");

        let mut text = NATIVE.to_owned();
        for i in 0..65 {
            text.push_str(&format!(
                "outbounds.p{i} = {{ type = 'socks5', server = '192.0.2.1', port = 1080 }}\n"
            ));
        }
        for i in 1..64 {
            text.push_str(&format!("policy.p{i}.allowed_paths = ['Tokyo']\n"));
        }
        let paths = (0..64)
            .map(|i| format!("'p{i}'"))
            .collect::<Vec<_>>()
            .join(",");
        let full = format!("{text}policy.work.allowed_paths = [{paths}]\n");
        assert_eq!(parse_native(&full).unwrap().config.policies.len(), 64);
        let costs = (0..1025)
            .map(|i| format!("p{i} = 0"))
            .collect::<Vec<_>>()
            .join(",");
        for invalid in [
            format!("{full}policy.extra.allowed_paths = ['Pick']"),
            format!("{text}policy.work.allowed_paths = [{paths},'p64']"),
            format!("{full}policy.work.costs = {{ {costs} }}"),
        ] {
            let error = parse_native(&invalid).unwrap_err();
            assert!(error.to_string().contains("[policy-limit]"), "{error}");
        }
    }
}
