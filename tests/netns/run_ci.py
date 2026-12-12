"""Run the ignored Linux fixtures from a trusted checkout after building xudao."""

import json
import os
from pathlib import Path
import socket
import subprocess


NETNS_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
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


def namespace(target, name, daemon):
    env = [
        "env", "-i", f"PATH={NETNS_PATH}", "LC_ALL=C",
        "PYTHONDONTWRITEBYTECODE=1", "XUDAO_NETNS_E2E=1", f"XUDAO_BIN={daemon}",
    ]
    if name == "capture_health_netns":
        return env  # The Rust test creates its own user and network namespaces.
    if target in ("netns_process", "netns_ebpf", "ebpf_netns"):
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


def main():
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
    build = [
        "cargo", "test", "--locked", "-p", "xudao-core", "-p", "xudao-datapath",
        "--features", "ebpf", "--target-dir", "target", "--no-run", "--message-format=json-render-diagnostics",
    ]
    for target in TESTS:
        build.extend(["--test", target])
    artifacts = map(json.loads, subprocess.check_output(build).splitlines())
    runners = {
        row["target"]["name"]: row["executable"] for row in artifacts
        if row.get("executable") and row["target"]["kind"] == ["test"]
    }
    for target, names in TESTS.items():
        if target not in runners:
            raise SystemExit(f"Cargo did not build the {target} test executable")
        runner = runners[target]
        listing = subprocess.check_output([runner, "--ignored", "--list"], text=True).splitlines()
        for name in names:
            # libtest succeeds when an exact filter matches zero tests.
            if f"{name}: test" not in listing:
                raise SystemExit(f"Missing ignored test {target}::{name}")
            print(f"Running {target}::{name}", flush=True)
            command = [*namespace(target, name, daemon), runner, "--ignored", "--exact", name, "--nocapture"]
            status = subprocess.run(command).returncode
            if status:
                raise SystemExit(f"{target}::{name} failed with status {status}")


if __name__ == "__main__":
    main()
