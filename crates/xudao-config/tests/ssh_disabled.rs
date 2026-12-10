#![cfg(not(feature = "ssh"))]

use xudao_config::{ConfigError, parse_mihomo, parse_native};

#[test]
fn rejects_ssh_configs_without_the_feature() {
    for result in [
        parse_native(include_str!("fixtures/ssh/native.toml")),
        parse_mihomo(include_str!("fixtures/ssh/mihomo.yaml")),
    ] {
        let error = result.expect_err("SSH requires its Cargo feature");
        assert!(
            matches!(error, ConfigError::Unsupported(message) if message.contains("[ssh-feature]"))
        );
    }
}
