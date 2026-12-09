//! Root-only network-namespace lifecycle test for the eBPF DIRECT path.
//!
//! The test re-executes itself inside a disposable `unshare --net` namespace,
//! creates a veth pair there, installs a minimal `inet xudao` nft table, and
//! exercises start, map publication, the suspend/install/resume barrier,
//! relinking, and shutdown. Nothing outside the throwaway namespace is touched.
//!
//! Run with:
//!
//! ```sh
//! sudo cargo test -p xudao-datapath --features ebpf \
//!     --test ebpf_netns -- --ignored --nocapture
//! ```
//!
//! Without root, or without a kernel that supports namespaces, the test is a
//! no-op.

#![cfg(all(feature = "ebpf", target_os = "linux"))]

use std::env;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use xudao_common::fast_path::{FastPathAction, FastPathPlan, FastPathPrefix, FastPathRule};
use xudao_datapath::ebpf::EbpfServer;
use xudao_ebpf::abi::{ABI_VERSION, MAX_RULES_HARD};

const CHILD_ENV: &str = "XUDAO_EBPF_NETNS_CHILD";
const INTERFACE: &str = "xudao0";
const PEER: &str = "xudao1";

#[test]
#[ignore = "requires root and a disposable network namespace"]
fn ebpf_direct_lifecycle_in_netns() {
    if env::var_os(CHILD_ENV).is_some() {
        child_lifecycle();
        return;
    }

    if !is_root() {
        eprintln!("skipping: root is required to create a network namespace");
        return;
    }

    let executable = env::current_exe().expect("current test executable");
    let status = Command::new("unshare")
        .args(["--net", "--fork", "--kill-child", "--"])
        .arg(&executable)
        .args([
            "ebpf_direct_lifecycle_in_netns",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .status()
        .expect("spawn unshare");
    assert!(
        status.success(),
        "in-namespace lifecycle test failed with {status}"
    );
}

fn child_lifecycle() {
    create_interface();
    let _nft_guard = NftGuard::install();

    let initial = plan(&[[192, 0, 2, 0]], 0);
    let mut server =
        EbpfServer::start(&[INTERFACE.to_owned()], &initial).expect("start the eBPF server");

    let stats = server.stats().expect("initial stats");
    assert_eq!(stats.state.abi_version, ABI_VERSION);
    assert_eq!(stats.state.enabled, 1, "start must enable the fast path");
    assert_eq!(stats.state.active_gen, 0);
    assert_eq!(stats.installed_v4_rules, 1);
    assert_eq!(stats.direct_total, 0);

    assert_jump_present(true);
    assert_filter_present(true);
    assert_clsact_present(true);

    let updated = plan(&[[192, 0, 2, 0], [198, 51, 100, 0]], 0);
    server.update(&updated).expect("update the plan");
    let stats = server.stats().expect("stats after update");
    assert_eq!(stats.state.enabled, 1);
    assert_eq!(stats.state.active_gen, 1, "update must use the other slot");
    assert_eq!(stats.installed_v4_rules, 2);

    // Exercise the barrier core uses around its userspace snapshot swap.
    server.suspend().expect("suspend");
    let stats = server.stats().expect("stats while suspended");
    assert_eq!(stats.state.enabled, 0);

    let third = plan(&[[192, 0, 2, 0], [198, 51, 100, 0], [203, 0, 113, 0]], 0);
    server.install(&third).expect("install while suspended");
    let stats = server.stats().expect("stats after install");
    assert_eq!(stats.state.enabled, 0, "install must not enable the path");
    assert_eq!(stats.state.active_gen, 0, "install cycles back to slot 0");
    assert_eq!(stats.installed_v4_rules, 3);

    server.resume().expect("resume");
    let stats = server.stats().expect("stats after resume");
    assert_eq!(stats.state.enabled, 1);
    assert_eq!(stats.state.active_gen, 0);

    // A rejected reload while enabled must leave the old generation enabled.
    let oversized = FastPathPlan::new(
        (0..=MAX_RULES_HARD)
            .map(|rule_id| FastPathRule {
                prefix: FastPathPrefix::v4([192, 0, 2, 0], 24).expect("valid prefix"),
                action: FastPathAction::Direct,
                rule_id,
            })
            .collect(),
        vec![],
    );
    let error = server.install(&oversized).expect_err("oversized plan");
    assert_eq!(error.code(), "ebpf.plan.unsupported");
    let stats = server.stats().expect("stats after a rejected install");
    assert_eq!(
        stats.state.enabled, 1,
        "a rejected install must keep the old path enabled"
    );
    assert_eq!(stats.state.active_gen, 0);
    assert_eq!(stats.installed_v4_rules, 3);

    server.shutdown().expect("shutdown");
    assert_jump_present(false);
    assert_filter_present(false);
    assert_clsact_present(false);
    server.shutdown().expect("shutdown is idempotent");

    // Simulate an abnormal exit: the server is forgotten, leaving the filter,
    // qdisc, program, maps, and nft jump behind. The next start must remove the
    // stale xudao filter and the qdisc it left, then attach cleanly.
    let stale = EbpfServer::start(&[INTERFACE.to_owned()], &initial)
        .expect("start a server that will be abandoned");
    std::mem::forget(stale);
    assert_jump_present(true);
    assert_filter_present(true);
    assert_clsact_present(true);

    let mut recovered = EbpfServer::start(&[INTERFACE.to_owned()], &initial)
        .expect("start must reconcile the abandoned server");
    assert_filter_present(true);
    assert_clsact_present(true);
    recovered.shutdown().expect("shutdown after reconciliation");
    assert_jump_present(false);
    assert_filter_present(false);
    assert_clsact_present(false);
}

fn create_interface() {
    let veth = Command::new("ip")
        .args([
            "link", "add", INTERFACE, "type", "veth", "peer", "name", PEER,
        ])
        .output()
        .expect("run ip link add");
    if !veth.status.success() {
        run_ok("ip", &["link", "add", INTERFACE, "type", "dummy"]);
    }
    run_ok("ip", &["link", "set", INTERFACE, "up"]);
    if veth.status.success() {
        run_ok("ip", &["link", "set", PEER, "up"]);
    }
}

fn plan(prefixes: &[[u8; 4]], first_rule_id: u32) -> FastPathPlan {
    let rules = prefixes
        .iter()
        .enumerate()
        .map(|(index, bytes)| FastPathRule {
            prefix: FastPathPrefix::v4(*bytes, 24).expect("valid IPv4 prefix"),
            action: FastPathAction::Direct,
            rule_id: first_rule_id + index as u32,
        })
        .collect();
    FastPathPlan::new(rules, vec![])
}

fn assert_jump_present(expected: bool) {
    let listing = nft(&["list", "chain", "inet", "xudao", "prerouting"]);
    assert_eq!(
        listing.contains("jump direct"),
        expected,
        "unexpected nft prerouting chain: {listing}"
    );
}

fn assert_filter_present(expected: bool) {
    let listing = tc(&["filter", "show", "dev", INTERFACE, "ingress"]);
    assert_eq!(
        listing.contains("xudao_classify"),
        expected,
        "unexpected ingress filter: {listing}"
    );
}

fn assert_clsact_present(expected: bool) {
    let listing = tc(&["qdisc", "show", "dev", INTERFACE]);
    assert_eq!(
        listing.split_whitespace().any(|token| token == "clsact"),
        expected,
        "unexpected qdisc list: {listing}"
    );
}

struct NftGuard;

impl NftGuard {
    fn install() -> Self {
        let script = "\
add table inet xudao
add chain inet xudao prerouting { type filter hook prerouting priority mangle; policy accept; }
add chain inet xudao direct
";
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nft");
        child
            .stdin
            .as_mut()
            .expect("nft stdin")
            .write_all(script.as_bytes())
            .expect("write nft script");
        let output = child.wait_with_output().expect("wait for nft");
        assert!(
            output.status.success(),
            "cannot install the test nft table: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self
    }
}

impl Drop for NftGuard {
    fn drop(&mut self) {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "xudao"])
            .output();
    }
}

fn nft(args: &[&str]) -> String {
    stdout_ok("nft", args)
}

fn tc(args: &[&str]) -> String {
    stdout_ok("tc", args)
}

fn stdout_ok(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("cannot run {program}: {error}"));
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run_ok(program: &str, args: &[&str]) {
    let output: Output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("cannot run {program}: {error}"));
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn is_root() -> bool {
    let status = match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => status,
        Err(_) => return false,
    };
    status.lines().any(|line| {
        line.strip_prefix("Uid:")
            .and_then(|value| value.split_whitespace().next())
            .is_some_and(|uid| uid == "0")
    })
}
