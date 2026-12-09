use std::path::PathBuf;
use std::process::Command;

/// Run the network-namespace harness for the eBPF DIRECT fast path.
///
/// The harness builds a three-namespace topology, forwards real IPv4 and IPv6
/// TCP/UDP traffic through the TC classifier, asserts the DIRECT and rule-punt
/// counters, checks
/// the published state map, exercises an in-process plan reload with an
/// established direct connection, and verifies cleanup after SIGTERM.
///
/// This test is ignored because it needs root, Linux 6.18+ with BTF, bpftool,
/// nftables, iproute2, python3, and network namespaces. The binary must embed
/// an eBPF object and be built with the `ebpf` feature:
///
/// ```sh
/// ./crates/xudao-ebpf/build-ebpf.sh && cargo build -p xudao --features ebpf
/// sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_ebpf -- --ignored --nocapture
/// ```
#[test]
#[ignore = "requires root, eBPF, bpftool, nftables, iproute2, python3, and network namespaces"]
fn ebpf_direct_netns() {
    if std::env::var_os("XUDAO_NETNS_E2E").is_none() {
        eprintln!("set XUDAO_NETNS_E2E=1 to run the network-namespace harness");
        return;
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tests/netns/ebpf_direct.sh");
    assert!(script.is_file(), "missing harness {}", script.display());

    let binary = std::env::var_os("XUDAO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/debug/xudao"));
    assert!(
        binary.is_file(),
        "xudao binary missing at {}; run \
         `./crates/xudao-ebpf/build-ebpf.sh && cargo build -p xudao --features ebpf` first",
        binary.display()
    );

    let status = Command::new("sh")
        .arg(&script)
        .env("XUDAO_BIN", &binary)
        .status()
        .expect("failed to run the netns harness");
    assert!(status.success(), "network-namespace e2e failed: {status}");
}
