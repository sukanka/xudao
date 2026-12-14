#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The canonical full example and its translated mirror. Only `##` prose and
/// trailing inline notes may differ; settings keep the same text and state.
const SAMPLES: [&str; 2] = ["examples/full.toml", "docs/i18n/zh-CN/full.toml"];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Return active and commented setting lines in file order, tagged with their
/// state. `##` prose, blank lines, and trailing ` # note` text are not settings.
fn setting_lines(text: &str) -> Vec<(bool, &str)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            if line.is_empty() || line.starts_with("##") {
                return None;
            }
            let (enabled, line) = match line.strip_prefix("# ") {
                Some(line) => (false, line),
                None => (true, line),
            };
            let line = line.split_once(" #").map_or(line, |(line, _)| line);
            Some((enabled, line.trim_end()))
        })
        .collect()
}

/// Run the real CLI against a sample with a private, empty data directory.
/// Offline strict checks must succeed without creating caches or profiles.
fn check_offline(root: &Path, sample: &str) {
    let workspace = tempfile::tempdir().expect("create temp dir");
    let data = workspace.path().join("data");
    fs::create_dir(&data).expect("create empty data directory");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700))
        .expect("make data directory private");
    let output = Command::new(env!("CARGO_BIN_EXE_xudao"))
        .env_clear()
        .current_dir(workspace.path())
        .arg("check")
        .arg("--offline")
        .arg("--strict")
        .arg("-d")
        .arg(&data)
        .arg("-f")
        .arg(root.join(sample))
        .output()
        .expect("run xudao check");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(
        output.status.success(),
        "{sample} failed an offline strict check:\n{stdout}{stderr}"
    );
    assert!(
        stdout.contains("configuration is valid"),
        "{sample} did not report a valid configuration:\n{stdout}{stderr}"
    );
    assert!(
        fs::read_dir(&data)
            .expect("read data directory")
            .next()
            .is_none(),
        "{sample} wrote into the empty offline data directory"
    );
}

#[test]
fn full_sample_and_translation_validate_offline_with_matching_settings() {
    let root = repository_root();
    for sample in SAMPLES {
        check_offline(&root, sample);
    }

    let english = fs::read_to_string(root.join(SAMPLES[0])).expect("read the full sample");
    let chinese = fs::read_to_string(root.join(SAMPLES[1])).expect("read the translated sample");
    assert_eq!(
        setting_lines(&chinese),
        setting_lines(&english),
        "the zh-CN full sample changes settings or their enabled/commented state"
    );
}
