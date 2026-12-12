use std::path::{Path, PathBuf};
use std::process::Command;

/// Run the ABI 3 CIDR fast path through a three-namespace forwarding topology.
///
/// Checks IPv4/IPv6 DIRECT, guarded IPv4 UDP SOCKS delivery with the original
/// reply tuple, ordinary TCP/DNS/QUIC punts, generation reloads and delayed
/// marks, missing-TUN fallback, and owned-state cleanup after SIGTERM.
///
/// This target also covers [`local_tcp_direct_netns`], [`ebpf_udp_socket_netns`],
/// [`ebpf_tcp_socket_netns`], their combined service profiles, UDP segmentation,
/// shared TCP admission and outbound interface pinning.
///
/// This test is ignored because it needs root, Linux 6.18+ with BTF, bpftool,
/// nftables, iproute2, python3, and network namespaces. The binary must embed
/// an eBPF object and be built with the `ebpf` feature:
///
/// ```sh
/// ./crates/xudao-ebpf/build-ebpf.sh && cargo build -p xudao --features ebpf
/// python3 tests/netns/run_ci.py
/// ```
#[test]
#[ignore = "requires root, eBPF, bpftool, nftables, iproute2, python3, and network namespaces"]
fn ebpf_forwarded_netns() {
    run_netns("ebpf_direct.sh", |script, binary| {
        let mut command = Command::new("sh");
        command.arg(script).env("XUDAO_BIN", binary);
        command
    });
}

/// Compare hybrid capture and ABI 3 forwarding for conditional IPv4 TCP rules.
///
/// Checks rule precedence, same-tuple UDP relay behavior, fragments, a real SYN
/// held across reload with NFQUEUE, and cleanup in private namespaces.
#[test]
#[ignore = "requires root, eBPF, NFQUEUE, bpftool, nftables, iproute2, python3, and network namespaces"]
fn ebpf_port_rules_netns() {
    run_python_netns("ebpf_port_rules.py", &[]);
}

/// Exercise mark-free local-output IPv4/IPv6 TCP DIRECT admission.
///
/// The fixture runs the real binary in a private router namespace with only
/// `ebpf.local_tcp` enabled, no LAN interfaces, and `require = true`. It uses
/// documentation addresses on a peer link, proves literal DIRECT and miss
/// redirect behavior, checks the `inet xudao local_tcp_direct` counter, the
/// later foreign output filter, unmarked client sockets, DNS/UDP stability, a
/// same-PID SIGHUP plan swap, and managed-state cleanup. `xt_bpf` and
/// `nft_compat` are explicit loaded-module prerequisites; the fixture never
/// loads or unloads modules.
#[test]
#[ignore = "requires root, xt_bpf/nft_compat, bpftool, nftables, iproute2, python3, and network namespaces"]
fn local_tcp_direct_netns() {
    run_python_netns("local_tcp_direct.py", &[]);
}

/// Exercise the same local-output fixture at the non-root service boundary.
///
/// The daemon runs as an unprivileged UID with only CAP_BPF, CAP_NET_ADMIN,
/// CAP_NET_RAW, and CAP_NET_BIND_SERVICE in its effective, ambient, and
/// bounding sets, NoNewPrivileges enabled, and an 8 MiB memlock limit. The
/// harness stays root so it can create namespaces; the fixture verifies the
/// actual daemon UID, capabilities, and limits before exercising admission.
#[test]
#[ignore = "requires root, xt_bpf/nft_compat, setpriv/prlimit, bpftool, nftables, iproute2, python3, and network namespaces"]
fn local_tcp_direct_service_netns() {
    run_python_netns("local_tcp_direct.py", &["--profile", "service"]);
}

/// Check dual-stack UDP assignment, fallback, reload and cleanup without a CIDR plan.
#[test]
#[ignore = "requires root, TCX, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn ebpf_udp_socket_netns() {
    run_python_netns("ebpf_udp_socket.py", &[]);
}

/// Check local TCP DIRECT hits and misses alongside UDP assignment under service
/// capabilities, then verify detection and cleanup after loss of the owned TCX link.
#[test]
#[ignore = "requires root, TCX, xt_bpf/nft_compat, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn ebpf_udp_socket_local_tcp_netns() {
    run_python_netns("ebpf_udp_socket.py", &["--profile", "combined"]);
}

/// Check IPv4 and IPv6 UDP_SEGMENT boundaries through socket and TUN capture
/// with client UDP_GRO disabled and enabled under the service profile.
#[test]
#[ignore = "requires root, TUN, TCX, UDP_SEGMENT/UDP_GRO, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn ebpf_udp_socket_gso_netns() {
    run_python_netns("ebpf_udp_socket.py", &["--profile", "gso"]);
}

/// Exercise dual-stack local TCP assignment, TPROXY and REDIRECT with TUN UDP.
/// No LAN or compiled DIRECT plan is required. Check reload and missing CAP_BPF.
#[test]
#[ignore = "requires root, TUN, TCX, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn ebpf_tcp_socket_netns() {
    run_python_netns("ebpf_tcp_socket.py", &[]);
}

/// Exercise TCP and UDP assignment alongside local TCP DIRECT without a TUN.
/// Check TCP link loss, required rollback and independent optional fallback.
#[test]
#[ignore = "requires root, TCX, xt_bpf/nft_compat, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn ebpf_tcp_socket_combined_netns() {
    run_python_netns("ebpf_tcp_socket.py", &["--profile", "combined"]);
}

/// Verify shared admission across mixed, forwarded and private TCP listeners,
/// handshake deadlines, reload and descriptor limits under service capabilities.
#[test]
#[ignore = "requires root, TCX, bpftool, nftables, iproute2, setpriv/prlimit, Python 3.12+ and network namespaces"]
fn linux_admission_netns() {
    run_python_netns("linux_admission.py", &[]);
}

/// Check TCP, UDP and DNS egress across two uplinks, pin changes and link loss.
#[test]
#[ignore = "requires root, TUN, veth, nftables, iproute2, Python 3.12+ and network namespaces"]
fn linux_interface_pin_netns() {
    run_python_netns("linux_interface_pin.py", &[]);
}

fn run_python_netns(harness: &str, args: &[&str]) {
    run_netns(harness, |script, binary| {
        let mut command = Command::new("python3");
        command
            .arg("-B")
            .arg(script)
            .arg("--run")
            .arg("--bin")
            .arg(binary)
            .args(args);
        command
    });
}

fn run_netns(harness: &str, command: impl FnOnce(&Path, &Path) -> Command) {
    if std::env::var("XUDAO_NETNS_E2E").as_deref() != Ok("1") {
        eprintln!("set XUDAO_NETNS_E2E=1 to run the network-namespace harness");
        return;
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tests/netns").join(harness);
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

    let status = command(&script, &binary)
        .status()
        .unwrap_or_else(|error| panic!("failed to run {harness}: {error}"));
    assert!(
        status.success(),
        "{harness} did not complete successfully: {status}"
    );
}
