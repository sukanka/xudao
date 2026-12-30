use std::fs;

use xudao_common::vless::{ClientFingerprint, VlessTlsProfile, VlessUdpMode};
use xudao_config::{
    Config, ConfigError, Outbound, ProviderSource, StreamTransport, VlessOutbound, WsOptions,
    load_from_path, parse_mihomo, parse_native,
};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
// RFC 7748 X25519 test vector.
const PUBLIC_KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
const PUBLIC_KEY_HEX: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const REALITY_OPTIONS: &str = "tls: true, client-fingerprint: ios, flow: xtls-rprx-vision";
const COVER_NAME: &str = "cover.example.invalid";
const IP_SERVER: &str = "192.0.2.1";

fn native(options: &str) -> String {
    native_with_server(IP_SERVER, Some(COVER_NAME), options)
}

fn native_with_server(server: &str, sni: Option<&str>, options: &str) -> String {
    let sni = sni.map_or_else(String::new, |name| format!("sni = \"{name}\"\n"));
    format!(
        r#"version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[outbounds.node]
type = "vless"
server = "{server}"
port = 443
uuid = "{UUID}"
{sni}{options}
"#
    )
}

fn node(name: &str, options: &str) -> String {
    node_with_server(name, IP_SERVER, Some(COVER_NAME), options)
}

fn node_with_server(name: &str, server: &str, sni: Option<&str>, options: &str) -> String {
    let sni = sni.map_or_else(String::new, |name| format!("servername: '{name}', "));
    format!(
        "  - {{name: {name}, type: vless, server: '{server}', port: 443, uuid: {UUID}, \
         {sni}{options}}}\n"
    )
}

fn mihomo(options: &str) -> String {
    format!(
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\nproxies:\n{}",
        node("node", options)
    )
}

fn vless<'a>(config: &'a Config, name: &str) -> &'a VlessOutbound {
    let Some(Outbound::Vless(outbound)) = config.resolve_outbound(name) else {
        panic!("missing VLESS outbound {name}");
    };
    outbound
}

#[test]
fn browser_profiles_match_between_native_and_mihomo() {
    for (name, fingerprint) in [
        ("chrome", ClientFingerprint::Chrome),
        ("safari", ClientFingerprint::Safari),
        ("ios", ClientFingerprint::Ios),
    ] {
        for (toml_transport, yaml_transport, expected) in [
            ("", ", network: tcp", StreamTransport::Tcp),
            (
                "ws = {path = '/tls'}",
                ", network: ws, ws-opts: {path: /tls}",
                StreamTransport::WebSocket(WsOptions::new("/tls")),
            ),
        ] {
            let native = parse_native(&native(&format!(
                "tls = true\nudp = true\nclient_fingerprint = '{name}'\n{toml_transport}"
            )))
            .expect("native browser profile");
            let mihomo = parse_mihomo(&mihomo(&format!(
                "tls: true, udp: true, client-fingerprint: {name}{yaml_transport}"
            )))
            .expect("mihomo browser profile");
            let outbound = vless(&native.config, "node");
            assert_eq!(outbound, vless(&mihomo.config, "node"));
            assert_eq!(outbound.tls_profile, VlessTlsProfile::Browser(fingerprint));
            assert_eq!(outbound.udp, VlessUdpMode::Xudp);
            assert_eq!(outbound.transport, expected);
            assert!(mihomo.warnings.is_empty());
        }
    }
}

#[test]
fn mihomo_global_fingerprint_applies_only_to_vless_tls_without_a_profile() {
    let trojan =
        "  - {name: trojan, type: trojan, server: 192.0.2.1, port: 443, password: synthetic}\n";
    let proxies = format!(
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\nproxies:\n{}{}{}{}{}{trojan}",
        node("inherited", "tls: true"),
        node("empty", "tls: true, client-fingerprint: ''"),
        node("override", "tls: true, client-fingerprint: iOS"),
        node("none", "tls: true, client-fingerprint: none"),
        node("plaintext", "tls: false"),
    );
    let without_global = parse_mihomo(&proxies).expect("default TLS profiles");
    let trojan = without_global.config.resolve_outbound("trojan");
    assert!(matches!(trojan, Some(Outbound::Trojan(_))));
    for (global, expected) in [
        (
            "safari",
            VlessTlsProfile::Browser(ClientFingerprint::Safari),
        ),
        ("none", VlessTlsProfile::Default),
        ("''", VlessTlsProfile::Default),
        ("null", VlessTlsProfile::Default),
    ] {
        let loaded = parse_mihomo(&format!("global-client-fingerprint: {global}\n{proxies}"))
            .expect("global TLS profile");
        for name in ["inherited", "empty"] {
            assert_eq!(vless(&loaded.config, name).tls_profile, expected);
        }
        assert_eq!(
            vless(&loaded.config, "override").tls_profile,
            VlessTlsProfile::Browser(ClientFingerprint::Ios)
        );
        for name in ["none", "plaintext"] {
            assert_eq!(
                vless(&loaded.config, name).tls_profile,
                VlessTlsProfile::Default
            );
        }
        assert_eq!(loaded.config.resolve_outbound("trojan"), trojan);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    }
}

#[test]
fn mihomo_skips_unknown_effective_fingerprints_without_using_a_default() {
    let proxies = format!(
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\nproxies:\n{}{}{}{}",
        node("inherited", "tls: true"),
        node("override", "tls: true, client-fingerprint: ios"),
        node("none", "tls: true, client-fingerprint: none"),
        node("plaintext", "tls: false"),
    );
    for global in [
        "synthetic-profile",
        "default",
        "{unknown: synthetic-profile}",
    ] {
        let loaded = parse_mihomo(&format!("global-client-fingerprint: {global}\n{proxies}"))
            .expect("skip only the inheriting outbound");
        assert!(loaded.config.resolve_outbound("inherited").is_none());
        assert_eq!(
            vless(&loaded.config, "override").tls_profile,
            VlessTlsProfile::Browser(ClientFingerprint::Ios)
        );
        for name in ["none", "plaintext"] {
            assert_eq!(
                vless(&loaded.config, name).tls_profile,
                VlessTlsProfile::Default
            );
        }
        assert_eq!(loaded.warnings.len(), 1);
        assert!(loaded.warnings[0].contains("[vless-unsupported-option]"));
        assert!(!loaded.warnings[0].contains("synthetic-profile"));
    }

    let text = mihomo("tls: true, client-fingerprint: synthetic-profile");
    let loaded = parse_mihomo(&format!("global-client-fingerprint: safari\n{text}"))
        .expect("skip the explicit unknown profile");
    assert!(loaded.config.resolve_outbound("node").is_none());
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("[vless-unsupported-option]"));
    assert!(!loaded.warnings[0].contains("synthetic-profile"));
}

#[test]
fn native_reality_decodes_credentials_and_redacts_debug() {
    for (profile, key, short_id, fingerprint, expected_id) in [
        (
            "safari",
            PUBLIC_KEY.to_owned(),
            "short_id = '0012AB'",
            ClientFingerprint::Safari,
            [0, 0x12, 0xab, 0, 0, 0, 0, 0],
        ),
        (
            "ios",
            format!("{PUBLIC_KEY}="),
            "",
            ClientFingerprint::Ios,
            [0; 8],
        ),
    ] {
        let loaded = parse_native(&native(&format!(
            "tls = true\nclient_fingerprint = '{profile}'\nflow = 'xtls-rprx-vision'\n\
             [outbounds.node.reality]\npublic_key = '{key}'\n{short_id}"
        )))
        .expect("native REALITY profile");
        let outbound = vless(&loaded.config, "node");
        let mut public_key = [0; 32];
        hex::decode_to_slice(PUBLIC_KEY_HEX, &mut public_key).expect("synthetic public key");
        assert_eq!(
            outbound.tls_profile,
            VlessTlsProfile::RealityVision {
                fingerprint,
                public_key,
                short_id: expected_id,
            }
        );
        assert!(outbound.tls);
        assert_eq!(outbound.transport, StreamTransport::Tcp);
        assert!(!outbound.skip_cert_verify);
        assert!(outbound.smux.is_none());
        let debug = format!("{outbound:?}");
        assert!(debug.contains("RealityVision"));
        assert!(!debug.contains("public_key"));
        assert!(!debug.contains("short_id"));
    }
}

#[test]
fn native_rejects_unsupported_security_and_transport_options() {
    let reality = format!("reality = {{public_key = '{PUBLIC_KEY}'}}");
    let vision =
        format!("tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'\n{reality}");
    for options in [
        "tls = true\nclient_fingerprint = 'firefox'".to_owned(),
        "client_fingerprint = 'chrome'".into(),
        vision.replace("tls = true", "tls = false"),
        format!("{vision}\nws = {{path = '/tls'}}"),
        format!("{vision}\nsmux = {{enabled = true}}"),
        format!("{vision}\npacket_encoding = 'packetaddr'"),
        format!("{vision}\npacket_encoding = 'unknown'"),
        format!("{vision}\nskip_cert_verify = true\nfingerprint = 'synthetic-unsupported-pin'"),
        "tls = true\nfingerprint = 'synthetic-unsupported-pin'".into(),
        "tls = true\nencryption = 'synthetic-unsupported-encryption'".into(),
    ] {
        let error = parse_native(&native(&options)).expect_err("native must reject the option");
        assert!(matches!(error, ConfigError::Unsupported(_)), "{error}");
        assert!(error.to_string().contains("[vless-unsupported-option]"));
        assert!(!error.to_string().contains("synthetic-unsupported-pin"));
    }

    let mut public_key = [0; 32];
    hex::decode_to_slice(PUBLIC_KEY_HEX, &mut public_key).expect("synthetic public key");
    for (options, expected) in [
        (
            "tls = true\nflow = 'xtls-rprx-vision'".to_owned(),
            VlessTlsProfile::Vision(None),
        ),
        (
            "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'".to_owned(),
            VlessTlsProfile::Vision(Some(ClientFingerprint::Ios)),
        ),
        (
            format!("tls = true\nclient_fingerprint = 'ios'\n{reality}"),
            VlessTlsProfile::Reality {
                fingerprint: ClientFingerprint::Ios,
                public_key,
                short_id: [0; 8],
            },
        ),
        (
            vision.replace("'ios'", "'chrome'"),
            VlessTlsProfile::RealityVision {
                fingerprint: ClientFingerprint::Chrome,
                public_key,
                short_id: [0; 8],
            },
        ),
    ] {
        let loaded = parse_native(&native(&options)).expect("supported secure profile");
        assert_eq!(vless(&loaded.config, "node").tls_profile, expected);
    }
}

#[test]
fn mihomo_skips_unsupported_profiles_without_falling_back() {
    let reality = format!("reality-opts: {{public-key: '{PUBLIC_KEY}'}}");
    let vision = format!("{REALITY_OPTIONS}, {reality}");
    for options in [
        "tls: true, client-fingerprint: firefox".to_owned(),
        "tls: false, client-fingerprint: chrome".into(),
        format!("tls: true, client-fingerprint: none, flow: xtls-rprx-vision, {reality}"),
        format!("tls: true, flow: xtls-rprx-vision, {reality}"),
        format!("{vision}, network: ws"),
        format!("{vision}, udp: true, packet-encoding: unknown"),
        "tls: true, packet-encoding: unsupported".into(),
        format!("{vision}, smux: {{enabled: true}}"),
        format!("{vision}, skip-cert-verify: true, fingerprint: synthetic-unsupported-pin"),
    ] {
        let loaded = parse_mihomo(&mihomo(&options)).expect("skip unsupported mihomo VLESS");
        assert!(loaded.config.resolve_outbound("node").is_none());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("[vless-unsupported-option]"))
        );
        let warnings = loaded.warnings.join("\n");
        for excluded in [
            "synthetic-unsupported-pin",
            "[vless-reality-tcp-only]",
            "[vless-reality-skip-cert-verify]",
        ] {
            assert!(!warnings.contains(excluded));
        }
    }

    let mut public_key = [0; 32];
    hex::decode_to_slice(PUBLIC_KEY_HEX, &mut public_key).expect("synthetic public key");
    for (options, expected) in [
        (
            format!("tls: true, client-fingerprint: safari, {reality}"),
            VlessTlsProfile::Reality {
                fingerprint: ClientFingerprint::Safari,
                public_key,
                short_id: [0; 8],
            },
        ),
        (
            format!("tls: true, client-fingerprint: chrome, flow: xtls-rprx-vision, {reality}"),
            VlessTlsProfile::RealityVision {
                fingerprint: ClientFingerprint::Chrome,
                public_key,
                short_id: [0; 8],
            },
        ),
    ] {
        let loaded = parse_mihomo(&mihomo(&options)).expect("supported secure profile");
        assert_eq!(
            vless(&loaded.config, "node").tls_profile,
            expected,
            "{options}"
        );
    }
}

#[test]
fn malformed_certificate_pin_diagnostics_omit_the_input() {
    let error = parse_mihomo(&mihomo("tls: true, fingerprint: [synthetic-invalid-pin]"))
        .expect_err("a malformed pin must fail validation");
    assert!(error.to_string().contains("[proxy-fingerprint]"));
    assert!(!error.to_string().contains("synthetic-invalid-pin"));
}

#[test]
fn mihomo_enables_default_xudp_on_all_twenty_vision_nodes() {
    let mut text =
        "mixed-port: 7890\nglobal-client-fingerprint: safari\nrules: ['MATCH,DIRECT']\nproxies:\n"
            .to_owned();
    for index in 0..20 {
        let profile = if index < 12 {
            ""
        } else {
            "client-fingerprint: iOS, "
        };

        text.push_str(&node(
            &format!("reality-{index}"),
            &format!(
                "{profile}tls: true, network: raw, flow: xtls-rprx-vision, udp: true, \
                reality-opts: {{public-key: '{PUBLIC_KEY}'}}"
            ),
        ));
    }

    let loaded = parse_mihomo(&text).expect("REALITY Vision outbounds");
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    assert_eq!(
        loaded
            .config
            .outbounds
            .values()
            .filter(|outbound| matches!(outbound, Outbound::Vless(_)))
            .count(),
        20
    );
    for index in 0..20 {
        let outbound = vless(&loaded.config, &format!("reality-{index}"));
        let VlessTlsProfile::RealityVision { fingerprint, .. } = outbound.tls_profile else {
            panic!("expected a REALITY Vision profile");
        };
        let expected = if index < 12 {
            ClientFingerprint::Safari
        } else {
            ClientFingerprint::Ios
        };
        assert_eq!(fingerprint, expected);
        assert_eq!(outbound.udp, VlessUdpMode::Xudp);
        assert_eq!(outbound.transport, StreamTransport::Tcp);
        assert!(outbound.smux.is_none());
    }
}

#[test]
fn vless_udp_switch_and_packet_encoding_select_the_wire_mode() {
    let vision = format!("{REALITY_OPTIONS}, reality-opts: {{public-key: '{PUBLIC_KEY}'}}");
    let tls_vision = "tls: true, client-fingerprint: ios, flow: xtls-rprx-vision";
    for profile in ["tls: true", tls_vision, &vision] {
        for (options, mode, packetaddr) in [
            ("", VlessUdpMode::Disabled, false),
            (
                ", udp: false, packet-encoding: xudp",
                VlessUdpMode::Disabled,
                false,
            ),
            (", udp: true", VlessUdpMode::Xudp, false),
            (
                ", udp: true, packet-encoding: xudp",
                VlessUdpMode::Xudp,
                false,
            ),
            (", udp: true, xudp: false", VlessUdpMode::Xudp, false),
            (
                ", udp: true, packet-addr: true, xudp: true",
                VlessUdpMode::Xudp,
                false,
            ),
            (
                ", udp: true, packet-encoding: packet, xudp: true",
                VlessUdpMode::Disabled,
                true,
            ),
            (
                ", udp: true, packet-encoding: packetaddr",
                VlessUdpMode::Disabled,
                true,
            ),
            (
                ", udp: true, packet-addr: true",
                VlessUdpMode::Disabled,
                true,
            ),
        ] {
            let loaded = parse_mihomo(&mihomo(&format!("{profile}{options}"))).unwrap();
            assert_eq!(vless(&loaded.config, "node").udp, mode, "{options}");
            if packetaddr {
                assert_eq!(loaded.warnings.len(), 1);
                assert!(loaded.warnings[0].contains("[vless-packetaddr-tcp-only]"));
            } else {
                assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
            }
        }
    }
    let vision = format!(
        "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'\nreality = {{public_key = '{PUBLIC_KEY}'}}"
    );
    for (profile, default) in [
        ("tls = true", VlessUdpMode::Plain),
        (
            "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'",
            VlessUdpMode::Disabled,
        ),
        (vision.as_str(), VlessUdpMode::Disabled),
    ] {
        for (options, expected) in [
            ("", default),
            ("udp = true", VlessUdpMode::Xudp),
            ("packet_encoding = 'xudp'", VlessUdpMode::Xudp),
            ("udp = false", VlessUdpMode::Disabled),
        ] {
            let config = native(&format!(
                "{profile}\n{options}\n[[rules]]\ntype = 'match'\ntarget = 'node'"
            ));
            let loaded = parse_native(&config).unwrap();
            assert_eq!(vless(&loaded.config, "node").udp, expected);
            assert!(
                loaded.warnings.is_empty(),
                "{options}: {:?}",
                loaded.warnings
            );
        }
    }
    // Plaintext unprofiled VLESS keeps its legacy defaults and ignores an empty SNI.
    let plaintext_native = parse_native(&native_with_server(IP_SERVER, Some(""), "tls = false"))
        .expect("plaintext native empty SNI");
    assert_eq!(
        vless(&plaintext_native.config, "node").tls_profile,
        VlessTlsProfile::Default
    );
    assert_eq!(
        vless(&plaintext_native.config, "node").udp,
        VlessUdpMode::Plain
    );
    let plaintext_yaml = parse_mihomo(&format!(
        "mixed-port: 7890\nrules: ['MATCH,DIRECT']\nproxies:\n{}",
        node_with_server("node", IP_SERVER, Some(""), "tls: false")
    ))
    .expect("plaintext mihomo empty servername");
    assert_eq!(
        vless(&plaintext_yaml.config, "node").tls_profile,
        VlessTlsProfile::Default
    );
    assert_eq!(
        vless(&plaintext_yaml.config, "node").udp,
        VlessUdpMode::Disabled
    );
}

#[test]
fn both_frontends_require_a_dns_cover_name_for_reality() {
    let native_options = format!(
        "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'\n\
         reality = {{public_key = '{PUBLIC_KEY}'}}"
    );
    let mihomo_options = format!("{REALITY_OPTIONS}, reality-opts: {{public-key: '{PUBLIC_KEY}'}}");
    for (server, sni, valid) in [
        (COVER_NAME, None, true),
        (IP_SERVER, Some(COVER_NAME), true),
        (IP_SERVER, None, false),
        ("2001:db8::1", None, false),
        ("invalid_name.example.invalid", None, false),
        (COVER_NAME, Some(IP_SERVER), false),
        (COVER_NAME, Some("invalid_name.example.invalid"), false),
        (COVER_NAME, Some(""), false),
    ] {
        let node = node_with_server("node", server, sni, &mihomo_options);
        let inputs = [
            parse_native(&native_with_server(server, sni, &native_options)),
            parse_mihomo(&format!(
                "mixed-port: 7890\nrules: ['MATCH,DIRECT']\nproxies:\n{node}"
            )),
        ];
        for result in inputs {
            if valid {
                let loaded = result.expect("valid DNS cover name");
                let outbound = vless(&loaded.config, "node");
                assert!(matches!(
                    outbound.tls_profile,
                    VlessTlsProfile::RealityVision { .. }
                ));
                assert_eq!(outbound.server, server);
                assert_eq!(outbound.sni.as_deref(), sni);
            } else {
                let error = result.expect_err("invalid DNS cover name");
                assert!(matches!(error, ConfigError::Invalid(_)), "{error}");
                assert!(error.to_string().contains("[vless-invalid-option]"));
            }
        }
    }
}

#[test]
fn reality_skip_cert_verify_is_normalized_by_both_frontends() {
    let native_vision = parse_native(&native(&format!(
        "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'\nskip_cert_verify = true\n\
         reality = {{public_key = '{PUBLIC_KEY}'}}"
    )))
    .expect("native REALITY Vision");
    let imported = parse_mihomo(&mihomo(&format!(
        "{REALITY_OPTIONS}, skip-cert-verify: true, reality-opts: {{public-key: '{PUBLIC_KEY}'}}"
    )))
    .expect("mihomo REALITY Vision");
    assert_eq!(
        vless(&native_vision.config, "node"),
        vless(&imported.config, "node")
    );
    for loaded in [native_vision, imported] {
        let outbound = vless(&loaded.config, "node");
        assert!(matches!(
            outbound.tls_profile,
            VlessTlsProfile::RealityVision { .. }
        ));
        assert!(!outbound.skip_cert_verify);
        let warning = loaded
            .warnings
            .iter()
            .find(|warning| warning.contains("[vless-reality-skip-cert-verify]"))
            .expect("warning for redundant flag");
        assert!(warning.contains("Remove this setting"));
        assert!(warning.contains("peer authentication is always required"));
        assert!(!loaded.warnings.iter().any(|warning| {
            warning.contains("disables TLS certificate verification")
                || warning.contains("TLS certificate verification is disabled")
        }));
    }
    let plain = parse_mihomo(&mihomo("tls: true, skip-cert-verify: true"))
        .expect("ordinary TLS retains the configured verification policy");
    assert!(vless(&plain.config, "node").skip_cert_verify);
    assert!(plain.warnings[0].contains("TLS certificate verification is disabled"));

    // A non-Vision REALITY node keeps the same normalized warning wording.
    let native_non_vision = parse_native(&native(&format!(
        "tls = true\nclient_fingerprint = 'ios'\nskip_cert_verify = true\n\
         reality = {{public_key = '{PUBLIC_KEY}'}}"
    )))
    .expect("native non-Vision REALITY");
    let imported_non_vision = parse_mihomo(&mihomo(&format!(
        "tls: true, client-fingerprint: safari, skip-cert-verify: true, \
         reality-opts: {{public-key: '{PUBLIC_KEY}'}}"
    )))
    .expect("mihomo non-Vision REALITY");
    for (loaded, wording) in [
        (
            &native_non_vision,
            "uses VLESS REALITY with skip_cert_verify",
        ),
        (&imported_non_vision, "VLESS REALITY proxy node(s)"),
    ] {
        let outbound = vless(&loaded.config, "node");
        assert!(matches!(
            outbound.tls_profile,
            VlessTlsProfile::Reality { .. }
        ));
        assert!(!outbound.skip_cert_verify);
        let warning = loaded
            .warnings
            .iter()
            .find(|warning| warning.contains("[vless-reality-skip-cert-verify]"))
            .expect("warning for non-Vision REALITY");
        assert!(warning.contains(wording), "{warning}");
        assert!(!warning.contains("REALITY Vision"), "{warning}");
    }
}

#[test]
fn both_frontends_reject_invalid_reality_credentials_without_values() {
    for (public_key, short_id) in [
        ("synthetic-malformed-public-key", "1122"),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "1122"),
        (PUBLIC_KEY, "synthetic-invalid-short-id"),
        (PUBLIC_KEY, "123"),
        (PUBLIC_KEY, "123456789012345678"),
    ] {
        let inputs = [
            parse_native(&native(&format!(
                "tls = true\nclient_fingerprint = 'ios'\nflow = 'xtls-rprx-vision'\n\
                 reality = {{public_key = '{public_key}', short_id = '{short_id}'}}"
            ))),
            parse_mihomo(&mihomo(&format!(
                "{REALITY_OPTIONS}, reality-opts: {{public-key: '{public_key}', short-id: '{short_id}'}}"
            ))),
        ];
        for result in inputs {
            let error = result.expect_err("invalid credential must fail validation");
            assert!(matches!(error, ConfigError::Invalid(_)), "{error}");
            let diagnostic = format!("{error} {error:?}");
            assert!(diagnostic.contains("[vless-invalid-option]"));
            assert!(!diagnostic.contains(public_key));
            assert!(!diagnostic.contains(short_id));
        }
    }
    for options in [
        format!("{REALITY_OPTIONS}, reality-opts: null"),
        format!("{REALITY_OPTIONS}, reality-opts: {{short-id: '12'}}"),
        format!("{REALITY_OPTIONS}, reality-opts: {{public-key: '{PUBLIC_KEY}', short-id: 12}}"),
    ] {
        assert!(matches!(
            parse_mihomo(&mihomo(&options)),
            Err(ConfigError::Invalid(_))
        ));
    }
}

#[test]
fn provider_nodes_and_refresh_share_vless_profile_validation() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let config_path = dir.path().join("config.yaml");
    let provider_path = dir.path().join("nodes.yaml");
    fs::write(
        &config_path,
        "mixed-port: 7890\nglobal-client-fingerprint: safari\nrules: ['MATCH,DIRECT']\n\
        proxy-providers:\n  local: {type: file, path: nodes.yaml}\n",
    )
    .expect("main config");
    let nodes = |server: &str, short_id: &str| {
        format!(
            "proxies:\n{}{}{}{}{}{}",
            node_with_server(
                "reality",
                server,
                None,
                &format!(
                    "tls: true, flow: xtls-rprx-vision, udp: true, skip-cert-verify: true, \
                     reality-opts: {{public-key: '{PUBLIC_KEY}', short-id: '{short_id}'}}"
                )
            ),
            node("browser", "tls: true, network: ws, client-fingerprint: ios"),
            node("implicit", "tls: true"),
            node("legacy", "tls: false, skip-cert-verify: true"),
            node(
                "hybrid",
                &format!(
                    "{REALITY_OPTIONS}, reality-opts: {{public-key: '{PUBLIC_KEY}', support-x25519mlkem768: true}}"
                )
            ),
            node(
                "unknown-profile",
                "tls: true, client-fingerprint: synthetic-provider-profile"
            ),
        )
    };
    fs::write(&provider_path, nodes(COVER_NAME, "12")).expect("provider nodes");
    let loaded = load_from_path(&config_path).expect("load provider");
    let config = loaded.config;
    assert_eq!(
        config.proxy_providers["local"].nodes,
        ["reality", "browser", "implicit", "legacy"]
    );
    assert_eq!(vless(&config, "reality").server, COVER_NAME);
    assert_eq!(vless(&config, "reality").sni, None);
    assert_eq!(
        vless(&config, "browser").tls_profile,
        VlessTlsProfile::Browser(ClientFingerprint::Ios)
    );
    assert_eq!(
        vless(&config, "implicit").tls_profile,
        VlessTlsProfile::Browser(ClientFingerprint::Safari)
    );
    assert_eq!(
        vless(&config, "legacy").tls_profile,
        VlessTlsProfile::Default
    );
    let warnings = loaded.warnings.join("\n");
    assert!(!warnings.contains("TLS certificate verification is disabled"));
    assert!(!warnings.contains("tcp-only"));
    assert_eq!(vless(&config, "reality").udp, VlessUdpMode::Xudp);
    assert!(warnings.contains("[vless-reality-skip-cert-verify]"));
    assert!(warnings.contains("REALITY support-x25519mlkem768 is unsupported"));
    assert!(warnings.contains("client fingerprint must be chrome, safari, or ios"));
    for redacted in [
        "global-client-fingerprint",
        "synthetic-provider-profile",
        UUID,
        PUBLIC_KEY,
    ] {
        assert!(!warnings.contains(redacted), "{warnings}");
    }

    fs::write(&provider_path, nodes(COVER_NAME, "3456")).expect("update credentials");
    let prepared = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "local", None)
        .expect("prepare provider update");
    assert_eq!(prepared.warnings, loaded.warnings);
    assert!(
        prepared
            .warnings
            .iter()
            .all(|warning| !warning.contains("3456"))
    );
    let updated = prepared.config.as_ref().expect("changed provider");
    assert_eq!(
        updated.proxy_providers["local"].nodes,
        config.proxy_providers["local"].nodes
    );
    assert_eq!(vless(updated, "browser"), vless(&config, "browser"));
    assert_eq!(vless(updated, "implicit"), vless(&config, "implicit"));
    assert_eq!(vless(updated, "reality").server, COVER_NAME);
    assert_eq!(vless(updated, "reality").sni, None);
    assert!(!vless(updated, "reality").skip_cert_verify);
    assert_eq!(vless(updated, "reality").udp, VlessUdpMode::Xudp);
    let VlessTlsProfile::RealityVision {
        fingerprint,
        short_id,
        ..
    } = vless(updated, "reality").tls_profile
    else {
        panic!("expected a REALITY Vision profile");
    };
    assert_eq!(fingerprint, ClientFingerprint::Safari);
    assert_eq!(short_id, [0x34, 0x56, 0, 0, 0, 0, 0, 0]);

    let unchanged = updated
        .prepare_provider_update(&updated.rules, ProviderSource::Proxy, "local", None)
        .expect("unchanged provider update");
    assert!(unchanged.config.is_none());
    assert!(unchanged.warnings.is_empty());

    fs::write(&provider_path, nodes(IP_SERVER, "12")).expect("IP provider node without SNI");
    let error = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "local", None)
        .err()
        .expect("provider requires a DNS cover name");
    assert_eq!(error.code(), "provider-candidate-invalid");

    fs::write(
        &provider_path,
        nodes(COVER_NAME, "synthetic-invalid-short-id"),
    )
    .expect("invalid credentials");
    let error = config
        .prepare_provider_update(&config.rules, ProviderSource::Proxy, "local", None)
        .err()
        .expect("invalid candidate");
    assert_eq!(error.code(), "provider-candidate-invalid");
    assert!(!error.to_string().contains("synthetic-invalid-short-id"));

    let invalid_yaml =
        nodes(COVER_NAME, "12").replace("udp: true", "udp: synthetic-invalid-udp-value");
    fs::write(&provider_path, invalid_yaml).expect("malformed provider row");
    let error = load_from_path(&config_path).expect_err("malformed provider document");
    let diagnostic = format!("{error} {error:?}");
    assert!(diagnostic.contains("proxy provider `local` failed to parse provider document"));
    for redacted in ["synthetic-invalid-udp-value", UUID, PUBLIC_KEY] {
        assert!(!diagnostic.contains(redacted), "{diagnostic}");
    }
}
