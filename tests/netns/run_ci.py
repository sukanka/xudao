"""Run the ignored Linux fixtures from a trusted checkout after building xudao."""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys


NETNS_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# Test targets built by this script. SOURCES maps the same targets to the files
# that define their ignored fixtures, so verify_manifest can catch a new test
# that was not added to TESTS. Only these files and new conventional netns test
# files in the two packages below are considered; unrelated ignored tests
# elsewhere in the workspace are intentionally out of scope.
SOURCES = {
    "netns_udp": "crates/xudao-core/tests/netns_udp.rs",
    "netns_tproxy_dns": "crates/xudao-core/tests/netns_tproxy_dns.rs",
    "netns_reload": "crates/xudao-core/tests/netns_reload.rs",
    "netns_process": "crates/xudao-core/tests/netns_process.rs",
    "netns_ebpf": "crates/xudao-core/tests/netns_ebpf.rs",
    "ebpf_netns": "crates/xudao-datapath/tests/ebpf_netns.rs",
}
TESTS = {
    "netns_udp": ["hybrid_udp_datapath_netns"],
    "netns_tproxy_dns": ["standalone_dns_redirect_netns"],
    "netns_reload": ["reload_netns", "capture_health_netns"],
    "netns_process": ["process_uid_netns"],
    "netns_ebpf": [
        "ebpf_forwarded_netns", "ebpf_port_rules_netns",
        "local_tcp_direct_netns", "local_tcp_direct_service_netns",
        "ebpf_udp_socket_netns", "ebpf_udp_socket_local_tcp_netns",
        "ebpf_udp_socket_gso_netns",
        "ebpf_tcp_socket_netns", "ebpf_tcp_socket_combined_netns",
        "linux_admission_netns", "linux_interface_pin_netns",
    ],
    "ebpf_netns": ["ebpf_direct_lifecycle_in_netns"],
}
# `xudao_ebpf` runs its kernel harness as ignored unit tests in the library
# target, not as a `--test` integration binary. Cargo reports that test
# executable with the library crate types (this target is `["rlib", "cdylib"]`)
# and `profile.test`, while libtest prints the `test_run` module prefix. The
# build embeds both objects, so run it only after the generic and GKI builds.
LIB_TARGET = "xudao_ebpf"
LIB_SOURCE = "crates/xudao-ebpf/src/test_run.rs"
LIB_MODULE = "test_run"
LIB_TESTS = [
    "test_run::classifier_test_run_returns_tc_act_ok_and_punts_every_focused_frame",
    "test_run::classifier_test_run_accepts_bounded_arbitrary_frames",
]

_IGNORE = re.compile(r"^\s*#\[ignore(?:\s|=|\])")
_FN = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
_ATTR = re.compile(r"^\s*#\[")
# libtest prints one `<full test name>: test` line per listed test, followed by
# a blank line and a summary. Ignore benchmark entries and the summary.
_LISTED = re.compile(r"^(?P<name>.+): test$")
# libtest exits zero when `--exact` selects no test, so require the one-passed
# summary that a single executed test prints.
_ONE_PASSED = re.compile(r"^test result: ok\. 1 passed; 0 failed;")


def ignored_tests(source):
    """Return the top-level test functions marked #[ignore] in *source*."""
    names = []
    lines = source.read_text(encoding="utf-8").splitlines()
    index = 0
    while index < len(lines):
        if not _IGNORE.match(lines[index]):
            index += 1
            continue
        cursor = index + 1
        while cursor < len(lines):
            line = lines[cursor]
            if not line.strip() or line.lstrip().startswith("//"):
                cursor += 1
                continue
            if _ATTR.match(line):
                cursor += 1
                continue
            match = _FN.match(line)
            if match:
                names.append(match[1])
                break
            raise SystemExit(
                f"{source}: expected a function after #[ignore] at line {index + 1}"
            )
        else:
            raise SystemExit(
                f"{source}: #[ignore] at line {index + 1} is not followed by a function"
            )
        index = cursor + 1
    return names


def discover_netns_sources(root):
    """Find conventional netns test files in the packages this script builds."""
    patterns = (
        "crates/xudao-core/tests/netns_*.rs",
        "crates/xudao-datapath/tests/*_netns.rs",
    )
    return {
        path.relative_to(root).as_posix()
        for pattern in patterns
        for path in root.glob(pattern)
    }


def parse_listing(output):
    """Return the full test names from libtest's `--list` output."""
    names = set()
    for line in output.splitlines():
        match = _LISTED.match(line)
        if match:
            names.add(match["name"])
    return names


def verify_listing(target, names, listed):
    """Fail unless the compiled and manifest ignored-test sets are identical."""
    missing = [name for name in names if name not in listed]
    extra = [name for name in listed if name not in names]
    if missing or extra:
        problems = []
        if missing:
            problems.append("missing from the runner: " + ", ".join(missing))
        if extra:
            problems.append("not in TESTS: " + ", ".join(extra))
        raise SystemExit(
            f"{target} ignored test listing differs: {'; '.join(problems)}"
        )


def verify_manifest():
    """Fail when an ignored netns test is missing from TESTS or vice versa."""
    problems = []
    if set(SOURCES) != set(TESTS):
        problems.append(
            "SOURCES and TESTS targets differ: "
            + ", ".join(sorted(set(SOURCES) ^ set(TESTS)))
        )
    root = Path(__file__).resolve().parents[2]
    for source in sorted(discover_netns_sources(root) - set(SOURCES.values())):
        problems.append(
            f"new netns test source {source} is not in SOURCES and TESTS"
        )
    for target, names in TESTS.items():
        source = SOURCES.get(target)
        if source is None:
            continue
        path = root / source
        if not path.is_file():
            problems.append(f"{target}: missing source file {source}")
            continue
        declared = ignored_tests(path)
        missing = [name for name in declared if name not in names]
        extra = [name for name in names if name not in declared]
        if missing:
            problems.append(
                f"{target}: add ignored tests to TESTS: {', '.join(missing)}"
            )
        if extra:
            problems.append(
                f"{target}: TESTS lists tests that are not ignored fixtures: "
                + ", ".join(extra)
            )
        if len(names) != len(set(names)):
            problems.append(f"{target}: TESTS contains duplicate entries")
    lib_source = root / LIB_SOURCE
    if not lib_source.is_file():
        problems.append(f"{LIB_TARGET}: missing lib test module {LIB_SOURCE}")
    else:
        declaration = re.compile(
            rf"^\s*mod\s+{re.escape(LIB_MODULE)}\s*;", re.MULTILINE
        )
        lib_root = lib_source.with_name("lib.rs")
        if not lib_root.is_file() or not declaration.search(
            lib_root.read_text(encoding="utf-8")
        ):
            problems.append(
                f"{LIB_TARGET}: {lib_root.name} does not declare `mod {LIB_MODULE};`"
            )
        declared = [f"{LIB_MODULE}::{name}" for name in ignored_tests(lib_source)]
        missing = [name for name in declared if name not in LIB_TESTS]
        extra = [name for name in LIB_TESTS if name not in declared]
        if missing:
            problems.append(
                f"{LIB_TARGET}: add lib ignored tests to LIB_TESTS: {', '.join(missing)}"
            )
        if extra:
            problems.append(
                f"{LIB_TARGET}: LIB_TESTS lists tests that are not ignored lib fixtures: "
                + ", ".join(extra)
            )
        if len(LIB_TESTS) != len(set(LIB_TESTS)):
            problems.append(f"{LIB_TARGET}: LIB_TESTS contains duplicate entries")
    if problems:
        raise SystemExit("netns manifest is incomplete:\n" + "\n".join(problems))
    total = sum(len(names) for names in TESTS.values()) + len(LIB_TESTS)
    print(f"Verified {total} ignored Linux fixtures")


def namespace(target, name, daemon):
    env = [
        "env", "-i", f"PATH={NETNS_PATH}", "LC_ALL=C",
        "PYTHONDONTWRITEBYTECODE=1", "XUDAO_NETNS_E2E=1", f"XUDAO_BIN={daemon}",
    ]
    if name == "capture_health_netns":
        return env  # The Rust test creates its own user and network namespaces.
    if target in ("netns_process", "netns_ebpf", "ebpf_netns", LIB_TARGET):
        prefix = ["sudo", "-n", "unshare"]
    else:
        prefix = ["unshare", "--map-root-user"]
    # Keep ip netns names and observer sockets private. The UID fixture silently
    # drops its cross-UID controls without setpriv and a local nobody account.
    setup = ["mount -t tmpfs tmpfs /run"]
    if target == "netns_process":
        setup += ["command -v setpriv >/dev/null", 'test "$(id -u nobody)" -gt 0', "id -g nobody >/dev/null"]
    setup.append('exec "$@"')
    return [
        *prefix, "--mount", "--net", "--propagation", "private", "--pid", "--fork",
        "--kill-child", "--mount-proc", "--", *env, "sh", "-ec", "\n".join(setup), "sh",
    ]


def check_prerequisites():
    if not hasattr(os, "setns") or not hasattr(os, "CLONE_NEWNET"):
        raise SystemExit(
            "Linux fixtures require Python 3.12+ with os.setns and os.CLONE_NEWNET"
        )
    # Check before any fixture can trigger a host-wide module load. The GSO
    # profile requires TUN and interface pinning would skip hybrid cases without it.
    from ebpf_bench import BenchmarkError
    from ebpf_udp_socket import SEGMENT_SIZE, UDP_GRO, UDP_SEGMENT, kernel_prerequisites

    try:
        tun = kernel_prerequisites(combined=True)
    except BenchmarkError as error:
        raise SystemExit(str(error)) from error
    if not tun:
        raise SystemExit(
            "UDP GSO and interface pinning require /dev/net/tun with TUN built in or already loaded"
        )
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.IPPROTO_UDP, UDP_SEGMENT, SEGMENT_SIZE)
                sock.setsockopt(socket.IPPROTO_UDP, UDP_GRO, 1)
        except OSError as error:
            raise SystemExit(
                f"UDP GSO requires UDP_SEGMENT and UDP_GRO for {family.name}: {error}"
            ) from error


def integration_runners():
    """Build and return the `--test` integration runners by target name."""
    build = [
        "cargo", "test", "--locked", "-p", "xudao-core", "-p", "xudao-datapath",
        "--features", "ebpf", "--target-dir", "target", "--no-run", "--message-format=json-render-diagnostics",
    ]
    for target in TESTS:
        build.extend(["--test", target])
    artifacts = map(json.loads, subprocess.check_output(build).splitlines())
    return {
        row["target"]["name"]: row["executable"] for row in artifacts
        if row.get("executable") and row["target"]["kind"] == ["test"]
    }


def _is_lib_test_artifact(row):
    """Return True for the library unit-test executable, not a `--test` one.

    A library unit-test harness keeps the library crate types (this target is
    `["rlib", "cdylib"]`) and sets `profile.test`. A `--test` integration
    binary instead reports `kind == ["test"]`, so that kind must not match.
    """
    target = row.get("target") or {}
    profile = row.get("profile") or {}
    return (
        bool(row.get("executable"))
        and profile.get("test") is True
        and "test" not in target.get("kind", [])
        and target.get("name") == LIB_TARGET
    )


def lib_runners():
    """Build and return the `xudao-ebpf` library unit-test runner."""
    build = [
        "cargo", "test", "--locked", "-p", "xudao-ebpf",
        "--features", "kernel-test", "--lib", "--target-dir", "target",
        "--no-run", "--message-format=json-render-diagnostics",
    ]
    artifacts = map(json.loads, subprocess.check_output(build).splitlines())
    return {
        row["target"]["name"]: row["executable"] for row in artifacts
        if _is_lib_test_artifact(row)
    }


def run_exact(target, name, runner, daemon):
    """Run one ignored test and fail unless it actually executed and passed."""
    print(f"Running {target}::{name}", flush=True)
    command = [*namespace(target, name, daemon), runner, "--ignored", "--exact", name, "--nocapture"]
    # libtest exits zero when `--exact` selects no test, so stream the output
    # and require the one-passed summary in addition to the exit status.
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    summary = None
    for line in process.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        if line.startswith("test result:"):
            summary = line
    status = process.wait()
    if status:
        raise SystemExit(f"{target}::{name} failed with status {status}")
    if summary is None or not _ONE_PASSED.match(summary):
        raise SystemExit(f"{target}::{name} did not run exactly one passing test")


def run_target(target, runner, names, daemon):
    """Verify the compiled listing, then run each ignored test by exact name."""
    # libtest succeeds when an exact filter matches zero tests, so verify the
    # actual compiled names both ways before requesting each one.
    listing = subprocess.check_output([runner, "--ignored", "--list"], text=True)
    verify_listing(target, names, parse_listing(listing))
    for name in names:
        run_exact(target, name, runner, daemon)


def main():
    if "--check-manifest" in sys.argv[1:]:
        verify_manifest()
        return
    verify_manifest()
    if os.geteuid() == 0:
        raise SystemExit("Run Cargo as a non-root user")
    daemon = Path("target/debug/xudao").resolve()
    if not daemon.is_file() or not os.access(daemon, os.X_OK):
        raise SystemExit(f"Expected an executable daemon at {daemon}")
    # Probe with the same Python as the fixtures, in a private network namespace.
    probe = [
        "unshare", "--map-root-user", "--net", "--", "python3", "-B", "-c",
        "import run_ci; run_ci.check_prerequisites()",
    ]
    if subprocess.run(
        probe, cwd=Path(__file__).parent, env={"PATH": NETNS_PATH}, timeout=5
    ).returncode:
        raise SystemExit("Linux namespace prerequisite check failed")
    runners = integration_runners()
    kernel_runners = lib_runners()
    for target, names in TESTS.items():
        if target not in runners:
            raise SystemExit(f"Cargo did not build the {target} test executable")
        run_target(target, runners[target], names, daemon)
    if LIB_TARGET not in kernel_runners:
        raise SystemExit(f"Cargo did not build the {LIB_TARGET} lib test executable")
    run_target(LIB_TARGET, kernel_runners[LIB_TARGET], LIB_TESTS, daemon)


if __name__ == "__main__":
    main()
