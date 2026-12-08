use std::path::PathBuf;
use std::process::Command;

/// Run the network-namespace harness for process/UID attribution.
///
/// Covers IPv4 and IPv6 local REDIRECT TCP, IPv6 local TUN UDP, and forwarded
/// IPv4/IPv6 traffic without a local socket.
///
/// This test is ignored because it needs root, nftables, iproute2, python3, and
/// a kernel with TUN support. Build the binary first and run it explicitly:
///
/// ```sh
/// cargo build -p xudao
/// sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_process -- --ignored
/// ```
#[test]
#[ignore = "requires root, nftables, iproute2, python3, and network namespaces"]
fn process_uid_netns() {
    if std::env::var_os("XUDAO_NETNS_E2E").is_none() {
        eprintln!("set XUDAO_NETNS_E2E=1 to run the network-namespace harness");
        return;
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tests/netns/process_uid.sh");
    assert!(script.is_file(), "missing harness {}", script.display());

    let binary = std::env::var_os("XUDAO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/debug/xudao"));
    assert!(
        binary.is_file(),
        "xudao binary missing at {}; run `cargo build -p xudao` first",
        binary.display()
    );

    let status = Command::new("sh")
        .arg(&script)
        .env("XUDAO_BIN", &binary)
        .status()
        .expect("failed to run the netns harness");
    assert!(status.success(), "network-namespace e2e failed: {status}");
}
