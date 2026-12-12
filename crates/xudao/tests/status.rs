#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn status_accepts_json_without_a_config() {
    let output = Command::new(env!("CARGO_BIN_EXE_xudao"))
        .args(["status", "--json", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("Usage: xudao status [OPTIONS]"), "{help}");
    assert!(help.contains("--json"), "{help}");
    assert!(!help.contains("--config"), "{help}");
}

#[test]
fn status_rejects_daemon_options() {
    let output = Command::new(env!("CARGO_BIN_EXE_xudao"))
        .args(["status", "--config", "config.toml", "--help"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--config")
    );
}
