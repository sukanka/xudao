use std::fs;

use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};
use russh::keys::{Algorithm, PrivateKey};
use xudao_config::{
    LoadedConfig, Outbound, SshOutbound, load_from_path_with_base, parse_mihomo, parse_native,
};

const NATIVE: &str = include_str!("fixtures/ssh/native.toml");
const MIHOMO: &str = include_str!("fixtures/ssh/mihomo.yaml");
const CREDENTIAL: &str = "fixture-credential";

fn ssh(loaded: &LoadedConfig) -> &SshOutbound {
    match loaded.config.outbounds.get("ssh-peer") {
        Some(Outbound::Ssh(settings)) => settings,
        _ => panic!("expected SSH outbound"),
    }
}

#[test]
fn both_frontends_validate_ssh_and_warn_for_udp() {
    let native = parse_native(NATIVE).expect("native SSH fixture");
    let mihomo = parse_mihomo(MIHOMO).expect("mihomo SSH fixture");
    let settings = ssh(&native);
    assert_eq!(settings, ssh(&mihomo));
    assert_eq!((&*settings.server, settings.port), ("ssh.example", 2222));
    assert_eq!(settings.username, "proxy-user");
    assert_eq!(settings.password.as_deref(), Some(CREDENTIAL));
    assert_eq!(settings.host_key_algorithms, [Algorithm::Ed25519]);
    for loaded in [&native, &mihomo] {
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("[ssh-udp]"))
        );
        assert!(!format!("{:?}", loaded.config).contains(CREDENTIAL));
    }
}

#[test]
fn rejects_missing_invalid_and_incompatible_pins() {
    for invalid in [
        NATIVE
            .lines()
            .filter(|line| !line.starts_with("host_key ="))
            .collect::<Vec<_>>()
            .join("\n"),
        NATIVE
            .lines()
            .map(|line| {
                if line.starts_with("host_key =") {
                    "host_key = []"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        NATIVE.replace("ssh-ed25519 AAAA", "ssh-ed25519 ????"),
        NATIVE.replace("[\"ssh-ed25519\"]", "[\"rsa-sha2-512\"]"),
        NATIVE.replace("[\"ssh-ed25519\"]", "[\"ssh-rsa\"]"),
        NATIVE.replace("udp = true", "skip_cert_verify = true"),
    ] {
        let error = parse_native(&invalid).expect_err("invalid SSH configuration");
        assert!(error.to_string().contains("[ssh-config]"), "{error}");
        assert!(!format!("{error:?}").contains(CREDENTIAL));
    }
    for invalid in [
        MIHOMO.replace("udp: true", "skip-cert-verify: true"),
        MIHOMO.replace("udp: true", "host-key-policy: accept-all"),
        MIHOMO.replace("[ssh-ed25519]", "[fixture-credential]"),
    ] {
        let error = parse_mihomo(&invalid).expect_err("invalid SSH configuration");
        assert!(error.to_string().contains("[ssh-config]"), "{error}");
        assert!(!format!("{error:?}").contains(CREDENTIAL));
    }
}

#[test]
fn loads_inline_and_config_relative_private_keys() {
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[2; 32]).into(), "fixture-user")
        .expect("deterministic client key");
    let encoded = key.to_openssh(LineEnding::LF).expect("encode test key");
    let no_credential = NATIVE.replace("password = \"fixture-credential\"\n", "");
    let config = format!(
        "{no_credential}\nprivate_key = '''\n{encoded}'''\n",
        encoded = encoded.as_str()
    );
    let inline = parse_native(&config).expect("inline SSH key");
    assert_eq!(ssh(&inline).private_key.as_deref(), Some(&key));
    assert!(!format!("{:?}", inline.config).contains("fixture-user"));

    let directory = tempfile::tempdir().expect("private fixture directory");
    let config_path = directory.path().join("ssh.toml");
    fs::write(directory.path().join("client.key"), encoded.as_bytes())
        .expect("write local test key");
    let file_config = format!("{no_credential}\nprivate_key = 'client.key'\n");
    fs::write(&config_path, &file_config).expect("write test config");
    let from_file =
        load_from_path_with_base(&config_path, directory.path()).expect("load config-relative key");
    assert_eq!(ssh(&from_file).private_key.as_deref(), Some(&key));
    assert!(
        parse_native(&file_config).is_err(),
        "text-only configs require inline key material"
    );

    let yaml = MIHOMO.replace(
        "password: fixture-credential",
        "private-key: missing-private-file",
    );
    let error = parse_mihomo(&yaml).expect_err("text-only configs cannot load a file");
    assert!(!error.to_string().contains("missing-private-file"));
}

#[test]
fn validates_encrypted_private_key_passphrases_without_exposing_them() {
    use russh::keys::ssh_key::{Cipher, Kdf};

    const PASSPHRASE: &str = "test-only-key-passphrase";
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[3; 32]).into(), "fixture-user")
        .expect("deterministic client key");
    let encrypted = key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![4; 16],
                rounds: 1,
            },
            1234,
            PASSPHRASE,
        )
        .expect("encrypt fixture key");
    let encoded = encrypted
        .to_openssh(LineEnding::LF)
        .expect("encode fixture key");
    let config = format!(
        "{NATIVE}\nprivate_key = '''\n{encoded}'''\n",
        encoded = encoded.as_str()
    );
    let missing = parse_native(&config).expect_err("requires passphrase");
    assert!(missing.to_string().contains("private-key-passphrase"));
    let wrong = format!("{config}private_key_passphrase = 'incorrect-secret'\n");
    let error = parse_native(&wrong).expect_err("wrong passphrase");
    assert!(error.to_string().contains("decryption failed"));
    assert!(!format!("{error:?}").contains("incorrect-secret"));
    let correct = format!("{config}private_key_passphrase = '{PASSPHRASE}'\n");
    let loaded = parse_native(&correct).expect("decrypt configured client key");
    assert_eq!(ssh(&loaded).private_key.as_deref(), Some(&key));
    assert!(!format!("{:?}", loaded.config).contains(PASSPHRASE));
}
