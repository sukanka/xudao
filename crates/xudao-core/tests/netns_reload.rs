use std::path::PathBuf;
use std::process::Command;

/// Run the network-namespace harness for in-process configuration reload.
///
/// This test is ignored because it needs root, nftables, iproute2, python3, and
/// a kernel with network namespaces. Build the binary first and run it
/// explicitly:
///
/// ```sh
/// cargo build -p xudao
/// sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_reload -- --ignored
/// ```
#[test]
#[ignore = "requires root, nftables, iproute2, python3, and network namespaces"]
fn reload_netns() {
    run_harness(Command::new("sh"), "reload.sh");
}

/// Build the daemon first, then run this test as an unprivileged user with
/// `XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_reload -- --ignored capture_health`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires user/network namespaces, nftables, iproute2, /dev/net/tun and python3"]
fn capture_health_netns() {
    let mut command = Command::new("unshare");
    command.args(["-Urn", "--", "python3"]).env(
        "XUDAO_PARENT_NETNS",
        std::fs::read_link("/proc/self/ns/net").expect("parent network namespace"),
    );
    run_harness(command, "capture_health.py");
}

fn run_harness(mut command: Command, name: &str) {
    if std::env::var_os("XUDAO_NETNS_E2E").is_none() {
        eprintln!("set XUDAO_NETNS_E2E=1 to run the network-namespace harness");
        return;
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tests/netns").join(name);
    assert!(script.is_file(), "missing harness {}", script.display());

    let binary = std::env::var_os("XUDAO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/debug/xudao"));
    assert!(
        binary.is_file(),
        "xudao binary missing at {}; run `cargo build -p xudao` first",
        binary.display()
    );

    let status = command
        .arg(&script)
        .env("XUDAO_BIN", &binary)
        .status()
        .expect("failed to run the netns harness");
    assert!(status.success(), "network-namespace e2e failed: {status}");
}
