#!/usr/bin/env python3
"""Privileged network-namespace E2E for mark-free local-output TCP DIRECT.

ADR 0039 admits only an ordinary local TCP SYN whose destination has a true
literal DIRECT action in the active eBPF plan.  This fixture runs the real
xudao binary in a private router namespace, sends ordinary local IPv4 and IPv6
TCP/UDP traffic from that namespace, and observes the peer link.  It uses only
documentation destination addresses, so pre-exempt private ranges cannot make a
DIRECT path look successful.

The fixture is deliberately standalone and bounded: two anonymous namespaces,
one veth, one TUN, one daemon, a peer echo process and a test-owned nftables
witness table.  It never touches a host interface, route, service or module,
and it never loads or unloads kernel modules.  Run it only with root or
passwordless sudo, after an administrator has made ``xt_bpf`` and
``nft_compat`` available (for example ``sudo modprobe xt_bpf nft_compat``).
"""

import argparse
from contextlib import ExitStack, contextmanager
import ipaddress
import errno
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True

from ebpf_bench import BenchmarkError, Netns, ROOT, Skip, exe_in, read_line

# Documentation destinations keep DIRECT proofs outside the pre-exempt bypass
# ranges. The router's local source is private/ULA on purpose: peer replies then
# match the existing bypass returns and reach the local socket instead of the
# hybrid prerouting TPROXY.
DIRECT4 = "198.51.100.2"
DIRECT6 = "2001:db8:100::2"
MISS4 = "203.0.113.2"
MISS6 = "2001:db8:101::2"
ROUTER4 = "10.99.0.1"
ROUTER6 = "fd00:99::1"
TCP_PORT = 19010
UDP_PORT = 19010
PUBLIC_TCP_PORT = 19012
SOURCE4 = "198.51.100.1"
SOURCE6 = "2001:db8:100::1"
SOURCE_PORT4 = 19100
SOURCE_PORT6 = 19101
CAPTURE_SECONDS = 6
DNS_PORT = 53
TUN = "xdlt0"
WITNESS = "xudao_local_tcp_witness"
PROXY_ENV = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"}
TOOLS = ("ip", "nft", "bpftool", "ss", "unshare", "nsenter", "sysctl", "taskset")
CLEAN_ENV = {
    key: value
    for key, value in os.environ.items()
    if key.lower() not in PROXY_ENV
}
CLEAN_ENV.update(LC_ALL="C", RUST_LOG="debug", TOKIO_WORKER_THREADS="1")
SERVICE_UID = 65534
SERVICE_GID = 65534
SERVICE_MEMLOCK = 8 * 1024 * 1024
SERVICE_CAP_BITS = ((39, "bpf"), (12, "net_admin"), (13, "net_raw"), (10, "net_bind_service"))
SERVICE_CAPS = sum(1 << bit for bit, _name in SERVICE_CAP_BITS)
SERVICE_CAP_ADD = "+bpf,+net_admin,+net_raw,+net_bind_service"
SERVICE_FORBIDDEN = (
    (16, "cap_sys_module"),
    (19, "cap_sys_ptrace"),
    (21, "cap_sys_admin"),
    (24, "cap_sys_resource"),
    (38, "cap_perfmon"),
)
SECURE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SETPRIV = shutil.which("setpriv", path=SECURE_PATH)
PRLIMIT = shutil.which("prlimit", path=SECURE_PATH)


def service_env(service):
    env = dict(CLEAN_ENV)
    env.update(
        PATH=SECURE_PATH,
        HOME=str(service["home"]),
        TMPDIR=str(service["tmp"]),
        USER="nobody",
        LOGNAME="nobody",
    )
    return env


def prepare_service_layout(root):
    os.chmod(root, 0o710)
    os.chown(root, 0, SERVICE_GID)
    state = root / "state"
    home = root / "home"
    tmp = root / "tmp"
    for path in (state, home, tmp):
        path.mkdir(mode=0o700)
        os.chown(path, SERVICE_UID, SERVICE_GID)
    config = root / "config.yaml"
    config.write_text(policy_text(False))
    os.chmod(config, 0o644)
    os.chown(config, 0, 0)
    return {
        "root": root,
        "state": state,
        "home": home,
        "tmp": tmp,
        "config": config,
    }


def require(condition, message):
    if not condition:
        raise BenchmarkError(message)


def unavailable(mode, message):
    if mode == "optional":
        raise Skip(message)
    raise BenchmarkError(message)


def has_proxy_env():
    return any(key.lower() in PROXY_ENV for key in os.environ)


def emit_status(sock, expected_source=None):
    status = {
        "mark": int(sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)),
        "proxy_env": has_proxy_env(),
    }
    if expected_source is not None:
        local = sock.getsockname()
        status["local"] = local[0]
        status["local_port"] = local[1]
    print(json.dumps(status), flush=True)


def roundtrip(connection, payload):
    connection.sendall(payload)
    received = b""
    while len(received) < len(payload):
        chunk = connection.recv(4096)
        if not chunk:
            raise AssertionError("connection closed before the echo arrived")
        received += chunk
    if received != payload:
        raise AssertionError(f"echo mismatch: {received!r}")


def tcp_exchange(host, port, payload, source=None, source_port=0):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        if source is not None:
            client.bind((source, source_port))
        emit_status(client, source)
        client.connect((host, port))
        roundtrip(client, payload)
    print("ok", flush=True)


def tcp_hold(host, port, ready_path, go_path):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        emit_status(client)
        client.connect((host, port))
        roundtrip(client, b"before-reload")
        Path(ready_path).touch()
        print("ready", flush=True)
        deadline = time.monotonic() + 30
        while not Path(go_path).exists():
            if time.monotonic() >= deadline:
                raise AssertionError("timed out waiting for the reload marker")
            time.sleep(0.05)
        roundtrip(client, b"after-reload")
    print("done", flush=True)


def udp_exchange(host, port, payload):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        emit_status(client)
        client.sendto(payload, (host, port))
        reply, peer = client.recvfrom(65535)
    if reply != payload or peer[:2] != (host, port):
        raise AssertionError(f"wrong UDP echo or reply tuple: {reply!r} from {peer}")
    print("ok", flush=True)


def peer_record(write, proto, target, port, peer):
    write({
        "proto": proto,
        "target": target,
        "port": port,
        "source": peer[0],
        "source_port": peer[1],
    })


def peer_tcp(listener, target, port, write):
    while True:
        connection, peer = listener.accept()
        peer_record(write, "tcp", target, port, peer)
        with connection:
            connection.settimeout(30)
            try:
                while data := connection.recv(16384):
                    connection.sendall(data)
            except OSError:
                pass


def peer_udp(listener, target, port, write):
    while True:
        data, peer = listener.recvfrom(65535)
        peer_record(write, "udp", target, port, peer)
        listener.sendto(data, peer)


def peer_main(events_path):
    output = Path(events_path)
    lock = threading.Lock()

    def write(event):
        with lock:
            with output.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(event) + "\n")

    specs = (
        (DIRECT4, TCP_PORT),
        (DIRECT4, DNS_PORT),
        (DIRECT6, TCP_PORT),
        (DIRECT6, DNS_PORT),
        (DIRECT4, PUBLIC_TCP_PORT),
        (DIRECT6, PUBLIC_TCP_PORT),
        (MISS4, TCP_PORT),
        (MISS6, TCP_PORT),
    )
    listeners = []
    try:
        for host, port in specs:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                listener = socket.socket(family, kind)
                if family == socket.AF_INET6:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if kind == socket.SOCK_STREAM:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((host, port))
                if kind == socket.SOCK_STREAM:
                    listener.listen(16)
                listeners.append((listener, host, port, kind))
    except OSError as error:
        print(f"peer bind failed: {error}", flush=True)
        return 1

    print("ready", flush=True)
    for listener, host, port, kind in listeners:
        target = peer_tcp if kind == socket.SOCK_STREAM else peer_udp
        threading.Thread(
            target=target, args=(listener, host, port, write), daemon=True
        ).start()
    while True:
        time.sleep(3600)


def platform_prerequisites():
    if sys.platform != "linux":
        raise Skip("this fixture requires Linux")
    if os.geteuid() != 0:
        raise Skip("run with sudo: root is required for eBPF, nftables and netns")
    version = re.match(r"(\d+)\.(\d+)", platform.release())
    if version is None or tuple(map(int, version.groups())) < (6, 18):
        raise Skip(f"Linux 6.18 or newer is required, found {platform.release()}")
    status = Path("/proc/self/status").read_text()
    capabilities = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", status, re.MULTILINE)
    needed = (1 << 12) | (1 << 21)  # CAP_NET_ADMIN and CAP_SYS_ADMIN.
    if capabilities is None or int(capabilities[1], 16) & needed != needed:
        raise Skip("CAP_NET_ADMIN and CAP_SYS_ADMIN are required")
    for path in ("/sys/kernel/btf/vmlinux", "/dev/net/tun"):
        if not os.access(path, os.R_OK):
            raise Skip(f"{path} is required")
    for tool in TOOLS:
        if shutil.which(tool) is None:
            raise Skip(f"{tool} is required")


def module_prerequisites(mode):
    for module in ("nft_compat", "xt_bpf"):
        if not Path(f"/sys/module/{module}").is_dir():
            unavailable(
                mode,
                f"kernel module `{module}` is not loaded; run "
                "`sudo modprobe xt_bpf nft_compat` before this test. "
                "The fixture never loads or unloads shared host modules.",
            )


def binary_prerequisite(mode, binary):
    if not binary.is_file() or not os.access(binary, os.X_OK):
        unavailable(mode, f"executable xudao binary required at {binary}")
    if binary.stat().st_size < 1024:
        unavailable(mode, f"xudao binary at {binary} is not a real build")


def file_capabilities(binary):
    try:
        return os.getxattr(str(binary), "security.capability")
    except OSError as error:
        if error.errno in (errno.ENODATA, errno.ENOTSUP):
            return b""
        raise


def service_prerequisites(args):
    for tool in (SETPRIV, PRLIMIT):
        require(
            tool is not None and Path(tool).is_file() and os.access(tool, os.X_OK),
            f"service profile requires executable {tool}",
        )
    for helper in ("nft", "ip", "tc"):
        require(
            shutil.which(helper, path=SECURE_PATH) is not None,
            f"service profile requires {helper} in secure PATH {SECURE_PATH}",
        )
    require(
        not file_capabilities(args.bin),
        f"service profile requires no file capabilities on {args.bin}",
    )


def max_locked_memory(limits_path):
    for line in Path(limits_path).read_text().splitlines():
        if line.startswith("Max locked memory"):
            fields = line.split()
            require(len(fields) >= 5, f"unexpected limits line: {line}")
            number = lambda value: None if value == "unlimited" else int(value)
            return [number(fields[3]), number(fields[4])]
    raise BenchmarkError(f"Max locked memory is missing from {limits_path}")


def boundary_payload(status_path, limits_path, binary, config, state, home, tmp):
    status = {}
    for line in Path(status_path).read_text().splitlines():
        key, separator, value = line.partition(":")
        if separator:
            status[key] = value.strip()
    caps = {
        name.lower(): int(status[f"Cap{name}"], 16)
        for name in ("Inh", "Prm", "Eff", "Bnd", "Amb")
    }
    return {
        "uid": [int(value) for value in status["Uid"].split()],
        "gid": [int(value) for value in status["Gid"].split()],
        "caps": caps,
        "no_new_privs": int(status["NoNewPrivs"]),
        "memlock": max_locked_memory(limits_path),
        "binary_exec": os.access(binary, os.X_OK),
        "config_read": os.access(config, os.R_OK),
        "state_write": os.access(state, os.W_OK),
        "home_write": os.access(home, os.W_OK),
        "tmp_write": os.access(tmp, os.W_OK),
    }


def boundary_probe(binary, config, state, home, tmp):
    payload = boundary_payload(
        "/proc/self/status", "/proc/self/limits", binary, config, state, home, tmp
    )
    print(json.dumps(payload), flush=True)
    return 0


def verify_service_payload(payload, label):
    require(payload["uid"] == [SERVICE_UID] * 4, f"{label}: UID is {payload['uid']}")
    require(payload["gid"] == [SERVICE_GID] * 4, f"{label}: GID is {payload['gid']}")
    for capability in ("inh", "prm", "eff", "bnd", "amb"):
        require(
            payload["caps"][capability] == SERVICE_CAPS,
            f"{label}: Cap{capability.title()} {payload['caps'][capability]:#x} "
            f"!= {SERVICE_CAPS:#x}",
        )
    require(payload["no_new_privs"] == 1, f"{label}: NoNewPrivs is {payload['no_new_privs']}")
    require(
        payload["memlock"] == [SERVICE_MEMLOCK, SERVICE_MEMLOCK],
        f"{label}: max locked memory is {payload['memlock']}",
    )
    require(
        payload["binary_exec"]
        and payload["config_read"]
        and payload["state_write"]
        and payload["home_write"]
        and payload["tmp_write"],
        f"{label}: binary/config/state access is {payload}",
    )
    for bit, name in SERVICE_FORBIDDEN:
        for capability in ("eff", "amb", "bnd"):
            require(
                payload["caps"][capability] & (1 << bit) == 0,
                f"{label}: forbidden {name} is present in Cap{capability.title()}",
            )


def service_prefix():
    return [
        PRLIMIT,
        f"--memlock={SERVICE_MEMLOCK}:{SERVICE_MEMLOCK}",
        "--",
        SETPRIV,
        f"--reuid={SERVICE_UID}",
        f"--regid={SERVICE_GID}",
        "--clear-groups",
        f"--inh-caps=-all,{SERVICE_CAP_ADD}",
        f"--ambient-caps=-all,{SERVICE_CAP_ADD}",
        f"--bounding-set=-all,{SERVICE_CAP_ADD}",
        "--no-new-privs",
    ]


def verify_service_boundary(args, router, binary, service):
    command = exe_in(
        router, args.router_cpu, *service_prefix(), sys.executable, "-B", __file__,
        "boundary-probe", str(binary), str(service["config"]),
        str(service["state"]), str(service["home"]), str(service["tmp"]),
    )
    with clean_child(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env=service_env(service),
    ) as process:
        line = read_line(process, 10)
        require(process.wait(10) == 0, f"service boundary probe failed: {line}")
    payload = json.loads(line)
    verify_service_payload(payload, "service boundary probe")
    print(
        f"ok service boundary probe uid={payload['uid'][0]} gid={payload['gid'][0]} "
        f"eff={payload['caps']['eff']:#x} amb={payload['caps']['amb']:#x} "
        f"bnd={payload['caps']['bnd']:#x} memlock={payload['memlock']} file_caps=none",
        flush=True,
    )


def verify_service_process(pid, binary, service, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not Path(f"/proc/{pid}").exists():
            return False
        status_path = Path(f"/proc/{pid}/status")
        limits_path = Path(f"/proc/{pid}/limits")
        if status_path.exists() and limits_path.exists():
            try:
                same_binary = os.path.samefile(f"/proc/{pid}/exe", binary)
            except OSError:
                same_binary = False
            if same_binary:
                payload = boundary_payload(
                    status_path, limits_path, binary, service["config"],
                    service["state"], service["home"], service["tmp"],
                )
                verify_service_payload(payload, "service daemon")
                print(
                    f"ok service daemon uid={payload['uid'][0]} gid={payload['gid'][0]} "
                    f"eff={payload['caps']['eff']:#x} amb={payload['caps']['amb']:#x} "
                    f"bnd={payload['caps']['bnd']:#x} memlock={payload['memlock']}",
                    flush=True,
                )
                return True
        time.sleep(0.05)
    return False


def policy_text(swapped):
    direct4, direct6 = (MISS4, MISS6) if swapped else (DIRECT4, DIRECT6)
    reject4, reject6 = (DIRECT4, DIRECT6) if swapped else (MISS4, MISS6)
    direct4_net = ipaddress.ip_network(f"{direct4}/24", strict=False)
    direct6_net = ipaddress.ip_network(f"{direct6}/64", strict=False)
    reject4_net = ipaddress.ip_network(f"{reject4}/24", strict=False)
    reject6_net = ipaddress.ip_network(f"{reject6}/64", strict=False)
    return f"""mode: rule
mixed-port: 17890
log-level: debug
tun:
  enable: true
  device: {TUN}
  mtu: 1500
  stack: mips
  auto-route: false
  auto-redirect: false
ebpf:
  local_tcp: true
  require: true
rules:
  - IP-CIDR,{direct4_net},DIRECT
  - IP-CIDR6,{direct6_net},DIRECT
  - IP-CIDR,{reject4_net},REJECT
  - IP-CIDR6,{reject6_net},REJECT
  - MATCH,REJECT
"""


def configure_network(router, peer):
    for namespace in (router, peer):
        namespace.run(
            "sysctl", "-qw",
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
            "net.ipv6.conf.all.disable_ipv6=0",
            "net.ipv6.conf.default.disable_ipv6=0",
            "net.ipv6.conf.all.accept_dad=0",
            "net.ipv6.conf.default.accept_dad=0",
            "net.ipv6.conf.default.addr_gen_mode=1",
        )
        namespace.run("ip", "link", "set", "lo", "up")

    router.run("ip", "link", "add", "lt-route", "type", "veth", "peer", "name", "lt-peer")
    router.run("ip", "link", "set", "lt-peer", "netns", str(peer.path))
    router.run(
        "ip", "link", "set", "lt-route",
        "address", "02:00:00:00:10:01", "mtu", "1500", "up",
    )
    router.run("ip", "link", "set", "lt-route", "addrgenmode", "eui64")
    router.run("ip", "addr", "add", f"{ROUTER4}/24", "dev", "lt-route")
    router.run("ip", "-6", "addr", "add", f"{ROUTER6}/64", "dev", "lt-route", "nodad")
    router.run("ip", "addr", "add", f"{SOURCE4}/32", "dev", "lt-route")
    router.run("ip", "-6", "addr", "add", f"{SOURCE6}/128", "dev", "lt-route", "nodad")
    router.run("ip", "route", "add", "198.51.100.0/24", "dev", "lt-route", "src", ROUTER4)
    router.run("ip", "-6", "route", "add", "2001:db8:100::/64", "dev", "lt-route", "src", ROUTER6)
    router.run("ip", "route", "add", "203.0.113.0/24", "dev", "lt-route", "src", ROUTER4)
    router.run("ip", "-6", "route", "add", "2001:db8:101::/64", "dev", "lt-route", "src", ROUTER6)

    peer.run(
        "ip", "link", "set", "lt-peer",
        "address", "02:00:00:00:10:02", "mtu", "1500", "up",
    )
    peer.run("ip", "link", "set", "lt-peer", "addrgenmode", "eui64")
    peer.run("ip", "addr", "add", f"{DIRECT4}/24", "dev", "lt-peer")
    peer.run("ip", "addr", "add", f"{MISS4}/32", "dev", "lt-peer")
    peer.run("ip", "-6", "addr", "add", f"{DIRECT6}/64", "dev", "lt-peer", "nodad")
    peer.run("ip", "-6", "addr", "add", f"{MISS6}/128", "dev", "lt-peer", "nodad")
    peer.run("ip", "route", "add", "10.99.0.0/24", "dev", "lt-peer")
    peer.run("ip", "-6", "route", "add", "fd00:99::/64", "dev", "lt-peer")


@contextmanager
def clean_child(command, *, grace=1, env=CLEAN_ENV, **kwargs):
    process = subprocess.Popen(command, env=env, text=True, **kwargs)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(grace)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()


def daemon_hint(log):
    text = log.read_text() if log.exists() else ""
    if ("ebpf.require is true but ebpf.interfaces is empty" in text
            or "unknown key `local_tcp`" in text):
        return (
            "the binary does not accept `ebpf.local_tcp` with empty interfaces; "
            "build the integrated ADR 0039 artifact"
        )
    for code in (
        "ebpf.unavailable.kernel",
        "ebpf.unavailable.btf",
        "ebpf.unavailable.cap",
        "ebpf.unavailable.object",
        "ebpf.unavailable.unsupported",
        "ebpf.local_tcp.unavailable.module",
        "ebpf.local_tcp.unavailable.object",
        "ebpf.local_tcp.load",
        "ebpf.local_tcp.nft",
        "ebpf.local_tcp.plan",
        "ebpf.local_tcp.publish",
    ):
        if code in text:
            return f"local-output TCP admission is unavailable ({code})"
    if "no embedded eBPF object" in text:
        return "the binary has no embedded eBPF object; build it first"
    return f"daemon did not become ready; last log:\n{text[-4096:]}"


def wait_for_daemon(daemon, log, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if "xudao is running" in log.read_text():
            return
        if daemon.poll() is not None:
            raise BenchmarkError(daemon_hint(log))
        time.sleep(0.05)
    raise BenchmarkError(daemon_hint(log))


def listener_port(log):
    matches = re.findall(r"\btcp_port=(\d+)", log.read_text())
    require(matches, "daemon log did not report the hybrid TCP listener port")
    return int(matches[-1])


def stop_daemon(daemon):
    if daemon.poll() is None:
        daemon.send_signal(signal.SIGTERM)
        try:
            return daemon.wait(10)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
            return None
    return daemon.returncode


def chain(router, table, name):
    data = router.read_json("nft", "-j", "list", "chain", "inet", table, name)
    return [entry["rule"] for entry in data["nftables"] if entry.get("rule")]


def local_counter(router):
    try:
        rules = chain(router, "xudao", "local_tcp_direct")
    except BenchmarkError as error:
        raise BenchmarkError(
            "the `inet xudao local_tcp_direct` admission chain is missing or "
            f"unreadable: {error}"
        ) from error
    require(len(rules) == 1, f"local_tcp_direct must contain exactly one rule, found {len(rules)}")
    counters = [
        expression["counter"]["packets"]
        for expression in rules[0].get("expr", [])
        if "counter" in expression
    ]
    require(counters, "local_tcp_direct admission rule has no packet counter")
    return sum(int(value) for value in counters)


def witness_counter(router, comment):
    rules = chain(router, WITNESS, "output")
    matching = [rule for rule in rules if rule.get("comment") == comment]
    require(len(matching) == 1, f"expected one witness rule for {comment}")
    counters = [
        expression["counter"]["packets"]
        for expression in matching[0].get("expr", [])
        if "counter" in expression
    ]
    require(len(counters) == 1, f"expected one witness counter for {comment}")
    return int(counters[0])


def install_witness(router, path, proxy_port):
    path.write_text(
        f"""add table inet {WITNESS}
add chain inet {WITNESS} output {{ type filter hook output priority 10; policy accept; }}
add rule inet {WITNESS} output meta nfproto ipv4 meta l4proto tcp ip daddr {DIRECT4} tcp dport {TCP_PORT} counter comment "direct4"
add rule inet {WITNESS} output meta nfproto ipv6 meta l4proto tcp ip6 daddr {DIRECT6} tcp dport {TCP_PORT} counter comment "direct6"
add rule inet {WITNESS} output meta nfproto ipv4 meta l4proto tcp ip daddr {MISS4} tcp dport {TCP_PORT} counter comment "miss4"
add rule inet {WITNESS} output meta nfproto ipv6 meta l4proto tcp ip6 daddr {MISS6} tcp dport {TCP_PORT} counter comment "miss6"
add rule inet {WITNESS} output meta nfproto ipv4 meta l4proto tcp ip daddr {DIRECT4} tcp dport {PUBLIC_TCP_PORT} counter comment "public4"
add rule inet {WITNESS} output meta nfproto ipv6 meta l4proto tcp ip6 daddr {DIRECT6} tcp dport {PUBLIC_TCP_PORT} counter comment "public6"
add rule inet {WITNESS} output meta l4proto tcp tcp dport {proxy_port} counter comment "redirected"
"""
    )
    router.run("nft", "-f", str(path))


def read_events(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def event_count(events, proto, target, port):
    return len([
        event for event in events
        if event["proto"] == proto and event["target"] == target and event["port"] == port
    ])


def event_sources(events, proto, target, port):
    return [
        event["source"] for event in events
        if event["proto"] == proto and event["target"] == target and event["port"] == port
    ]


def event_matches(events, proto, target, port, source, source_port):
    return [
        event for event in events
        if event["proto"] == proto
        and event["target"] == target
        and event["port"] == port
        and event["source"] == source
        and event["source_port"] == source_port
    ]


def run_tcp(router, cpu, host, port, payload, expect_ok, source=None, source_port=0):
    if source is None:
        command = exe_in(
            router, cpu, sys.executable, "-B", __file__, "tcp", host, str(port), payload.decode()
        )
    else:
        command = exe_in(
            router, cpu, sys.executable, "-B", __file__, "tcp-source",
            host, str(port), payload.decode(), source, str(source_port),
        )
    with clean_child(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        status = json.loads(read_line(process, 10))
        require(status["mark"] == 0, f"{host}:{port}: client socket SO_MARK is {status['mark']}, want 0")
        require(not status["proxy_env"], f"{host}:{port}: proxy environment leaked into the client")
        if source is not None:
            require(
                status.get("local") == source and status.get("local_port") == source_port,
                f"{host}:{port}: bound source is {status.get('local')}:{status.get('local_port')}, "
                f"want {source}:{source_port}",
            )
        if expect_ok:
            line = read_line(process, 10)
            require(line == "ok", f"{host}:{port}: client did not receive its echo: {line}")
            require(process.wait(10) == 0, f"{host}:{port}: client failed")
        else:
            try:
                code = process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise BenchmarkError(f"{host}:{port}: non-DIRECT client hung instead of redirecting")
            require(code != 0, f"{host}:{port}: non-DIRECT connection unexpectedly succeeded")


def run_udp(router, cpu, host, port, payload):
    command = exe_in(
        router, cpu, sys.executable, "-B", __file__, "udp", host, str(port), payload.decode()
    )
    with clean_child(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        status = json.loads(read_line(process, 10))
        require(status["mark"] == 0, f"{host}:{port}: client socket SO_MARK is {status['mark']}, want 0")
        require(not status["proxy_env"], f"{host}:{port}: proxy environment leaked into the client")
        line = read_line(process, 10)
        require(line == "ok", f"{host}:{port}: UDP echo failed: {line}")
        require(process.wait(10) == 0, f"{host}:{port}: UDP client failed")


def parse_tcp_frame(frame, family):
    if len(frame) < 14:
        return None
    ethertype = int.from_bytes(frame[12:14], "big")
    if family == "4":
        if ethertype != 0x0800 or len(frame) < 34:
            return None
        ihl = (frame[14] & 0x0F) * 4
        if ihl < 20 or frame[23] != 6:
            return None
        l4 = 14 + ihl
        if len(frame) < l4 + 20:
            return None
        return (
            socket.AF_INET,
            frame[26:30],
            frame[30:34],
            int.from_bytes(frame[l4:l4 + 2], "big"),
            int.from_bytes(frame[l4 + 2:l4 + 4], "big"),
            frame[l4 + 13],
        )
    if family == "6":
        if ethertype != 0x86DD or len(frame) < 54:
            return None
        if frame[14] >> 4 != 6 or frame[20] != 6:
            return None
        l4 = 54
        if len(frame) < l4 + 20:
            return None
        return (
            socket.AF_INET6,
            frame[22:38],
            frame[38:54],
            int.from_bytes(frame[l4:l4 + 2], "big"),
            int.from_bytes(frame[l4 + 2:l4 + 4], "big"),
            frame[l4 + 13],
        )
    return None


def capture_main(interface, family, local, local_port, remote, remote_port, seconds):
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        capture.bind((interface, 0))
        capture.settimeout(0.2)
        print("ready", flush=True)
        counts = {"out": 0, "in": 0, "out_syn": 0, "in_synack": 0}
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                frame = capture.recv(65535)
            except socket.timeout:
                continue
            parsed = parse_tcp_frame(frame, family)
            if parsed is None:
                continue
            af, src, dst, sport, dport, flags = parsed
            src_text = socket.inet_ntop(af, src)
            dst_text = socket.inet_ntop(af, dst)
            if (
                src_text == local and dst_text == remote
                and sport == local_port and dport == remote_port
            ):
                counts["out"] += 1
                if flags & 0x02:
                    counts["out_syn"] += 1
            elif (
                src_text == remote and dst_text == local
                and sport == remote_port and dport == local_port
            ):
                counts["in"] += 1
                if (flags & 0x12) == 0x12:
                    counts["in_synack"] += 1
        print(json.dumps(counts), flush=True)
        return 0
    finally:
        capture.close()


def read_capture(capture):
    line = read_line(capture, CAPTURE_SECONDS + 5)
    require(capture.wait(10) == 0, "return-path capture failed")
    return json.loads(line)


def run_public_tcp_source(args, router, events, family, host, source, source_port, label, comment):
    before = local_counter(router)
    before_events = len(
        event_matches(read_events(events), "tcp", host, PUBLIC_TCP_PORT, source, source_port)
    )
    before_witness = witness_counter(router, comment)
    command = exe_in(
        router, args.router_cpu, sys.executable, "-B", __file__, "capture",
        "lt-route", family, source, str(source_port), host, str(PUBLIC_TCP_PORT),
        str(CAPTURE_SECONDS),
    )
    with clean_child(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as capture:
        ready = read_line(capture, 10)
        require(ready == "ready", f"{label}: return-path capture did not start: {ready}")
        try:
            run_tcp(
                router, args.router_cpu, host, PUBLIC_TCP_PORT, label.encode(), True,
                source=source, source_port=source_port,
            )
        except BenchmarkError as error:
            counts = read_capture(capture)
            raise BenchmarkError(f"{label}: {error}; return-path capture={counts}") from error
        counts = read_capture(capture)
    after = local_counter(router)
    require(after > before, f"{label}: positive local admission counter did not increment")
    matching = event_matches(read_events(events), "tcp", host, PUBLIC_TCP_PORT, source, source_port)
    require(len(matching) == before_events + 1,
            f"{label}: peer flow identity count {len(matching)} != {before_events + 1}")
    after_witness = witness_counter(router, comment)
    require(after_witness > before_witness,
            f"{label}: later output filter did not see DIRECT")
    require(counts["out"] > 0, f"{label}: no outbound SYN observed: {counts}")
    require(counts["in"] > 0, f"{label}: no return packet observed: {counts}")
    print(
        f"ok {label} src={source}:{source_port} dst={host}:{PUBLIC_TCP_PORT} "
        f"local_delta={after - before} witness_delta={after_witness - before_witness} "
        f"peer={matching[0]} capture={counts}",
        flush=True,
    )


def run_public_source_cases(args, router, events):
    failures = []
    for family, host, source, source_port, label, comment in (
        ("4", DIRECT4, SOURCE4, SOURCE_PORT4, "public-source-v4", "public4"),
        ("6", DIRECT6, SOURCE6, SOURCE_PORT6, "public-source-v6", "public6"),
    ):
        try:
            run_public_tcp_source(
                args, router, events, family, host, source, source_port, label, comment
            )
        except BenchmarkError as error:
            failures.append(str(error))
    if failures:
        raise BenchmarkError(
            "non-bypass documentation source return-path failures:\n" + "\n".join(failures)
        )


def await_reload(daemon, log, offset, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise BenchmarkError(daemon_hint(log))
        if "configuration reloaded" in log.read_text()[offset:]:
            return
        time.sleep(0.05)
    raise BenchmarkError("SIGHUP did not report a completed configuration reload")


def run_checks(args, router, events, config, daemon, log, proxy_port):
    peer_events = lambda: read_events(events)

    before = local_counter(router)
    before_events = event_count(peer_events(), "tcp", DIRECT4, TCP_PORT)
    before_direct = witness_counter(router, "direct4")
    before_redirect = witness_counter(router, "redirected")
    run_tcp(router, args.router_cpu, DIRECT4, TCP_PORT, b"v4-direct", True)
    require(local_counter(router) > before, "IPv4 DIRECT did not increment local_tcp_direct")
    current = peer_events()
    require(event_count(current, "tcp", DIRECT4, TCP_PORT) == before_events + 1,
            "IPv4 DIRECT did not reach the peer exactly once")
    require(event_sources(current, "tcp", DIRECT4, TCP_PORT)[-1] == ROUTER4,
            "IPv4 DIRECT did not use the router's original source")
    require(witness_counter(router, "direct4") > before_direct,
            "the later foreign output filter did not see IPv4 DIRECT")
    require(witness_counter(router, "redirected") == before_redirect,
            "IPv4 DIRECT was unexpectedly redirected")

    before = local_counter(router)
    before_events = event_count(peer_events(), "tcp", DIRECT6, TCP_PORT)
    before_direct = witness_counter(router, "direct6")
    before_redirect = witness_counter(router, "redirected")
    run_tcp(router, args.router_cpu, DIRECT6, TCP_PORT, b"v6-direct", True)
    require(local_counter(router) > before, "IPv6 DIRECT did not increment local_tcp_direct")
    current = peer_events()
    require(event_count(current, "tcp", DIRECT6, TCP_PORT) == before_events + 1,
            "IPv6 DIRECT did not reach the peer exactly once")
    require(event_sources(current, "tcp", DIRECT6, TCP_PORT)[-1] == ROUTER6,
            "IPv6 DIRECT did not use the router's original source")
    require(witness_counter(router, "direct6") > before_direct,
            "the later foreign output filter did not see IPv6 DIRECT")
    require(witness_counter(router, "redirected") == before_redirect,
            "IPv6 DIRECT was unexpectedly redirected")

    for host, label in ((MISS4, "IPv4"), (MISS6, "IPv6")):
        before = local_counter(router)
        before_events = event_count(peer_events(), "tcp", host, TCP_PORT)
        before_redirect = witness_counter(router, "redirected")
        run_tcp(router, args.router_cpu, host, TCP_PORT, b"miss", False)
        require(local_counter(router) == before,
                f"{label} miss incremented the DIRECT admission counter")
        require(event_count(peer_events(), "tcp", host, TCP_PORT) == before_events,
                f"{label} miss reached the peer instead of the redirect")
        require(witness_counter(router, "redirected") > before_redirect,
                f"{label} miss did not traverse the output redirect")

    for host, label, source in ((DIRECT4, "IPv4", ROUTER4), (DIRECT6, "IPv6", ROUTER6)):
        before = local_counter(router)
        before_events = event_count(peer_events(), "tcp", host, DNS_PORT)
        before_redirect = witness_counter(router, "redirected")
        run_tcp(router, args.router_cpu, host, DNS_PORT, b"dns-tcp", True)
        require(local_counter(router) == before,
                f"{label} TCP/53 incremented the DIRECT admission counter")
        current = peer_events()
        require(event_count(current, "tcp", host, DNS_PORT) == before_events + 1,
                f"{label} TCP/53 no longer reaches the peer")
        require(event_sources(current, "tcp", host, DNS_PORT)[-1] == source,
                f"{label} TCP/53 source selection changed")
        require(witness_counter(router, "redirected") == before_redirect,
                f"{label} TCP/53 was unexpectedly redirected")

    for host, label, source in ((DIRECT4, "IPv4", ROUTER4), (DIRECT6, "IPv6", ROUTER6)):
        before = local_counter(router)
        before_events = event_count(peer_events(), "udp", host, UDP_PORT)
        run_udp(router, args.router_cpu, host, UDP_PORT, b"udp")
        require(local_counter(router) == before,
                f"{label} UDP incremented the DIRECT admission counter")
        current = peer_events()
        require(event_count(current, "udp", host, UDP_PORT) == before_events + 1,
                f"{label} UDP no longer reaches the peer")
        require(event_sources(current, "udp", host, UDP_PORT)[-1] == source,
                f"{label} UDP source selection changed")

    for host, label, source in ((DIRECT4, "IPv4", ROUTER4), (DIRECT6, "IPv6", ROUTER6)):
        before = local_counter(router)
        before_events = event_count(peer_events(), "udp", host, DNS_PORT)
        run_udp(router, args.router_cpu, host, DNS_PORT, b"dns-udp")
        require(local_counter(router) == before,
                f"{label} UDP/53 incremented the DIRECT admission counter")
        current = peer_events()
        require(event_count(current, "udp", host, DNS_PORT) == before_events + 1,
                f"{label} UDP/53 no longer reaches the peer")
        require(event_sources(current, "udp", host, DNS_PORT)[-1] == source,
                f"{label} UDP/53 source selection changed")

    run_public_source_cases(args, router, events)

    ready = config.parent / "held.ready"
    go = config.parent / "held.go"
    with clean_child(
        exe_in(router, args.router_cpu, sys.executable, "-B", __file__,
               "tcp-hold", DIRECT4, str(TCP_PORT), str(ready), str(go)),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as held:
        status = json.loads(read_line(held, 10))
        require(status["mark"] == 0, "held client socket is marked")
        require(not status["proxy_env"], "proxy environment leaked into the held client")
        require(read_line(held, 10) == "ready", "held client did not establish its connection")

        held_counter = local_counter(router)
        held_events = event_count(peer_events(), "tcp", DIRECT4, TCP_PORT)
        before_redirect = witness_counter(router, "redirected")
        offset = len(log.read_text())
        pid = daemon.pid
        next_config = config.with_suffix(".next")
        next_config.write_text(policy_text(True))
        os.replace(next_config, config)
        daemon.send_signal(signal.SIGHUP)
        require(daemon.pid == pid, "SIGHUP restarted the daemon instead of reloading it")
        await_reload(daemon, log, offset)

        go.touch()
        require(read_line(held, 10) == "done", "held TCP flow did not survive the reload")
        require(held.wait(10) == 0, "held TCP client failed across reload")
        require(local_counter(router) == held_counter,
                "the existing TCP flow re-entered the local admission after reload")
        require(event_count(peer_events(), "tcp", DIRECT4, TCP_PORT) == held_events,
                "the existing TCP flow created a new peer connection after reload")
        require(witness_counter(router, "redirected") == before_redirect,
                "the existing TCP flow was redirected after reload")

        for host, label in ((DIRECT4, "IPv4"), (DIRECT6, "IPv6")):
            before = local_counter(router)
            before_events = event_count(peer_events(), "tcp", host, TCP_PORT)
            before_redirect = witness_counter(router, "redirected")
            run_tcp(router, args.router_cpu, host, TCP_PORT, b"new-miss", False)
            require(local_counter(router) == before,
                    f"reloaded {label} miss incremented the DIRECT admission counter")
            require(event_count(peer_events(), "tcp", host, TCP_PORT) == before_events,
                    f"reloaded {label} miss reached the peer")
            require(witness_counter(router, "redirected") > before_redirect,
                    f"reloaded {label} miss did not traverse the output redirect")

        for host, label, source, comment in (
            (MISS4, "IPv4", ROUTER4, "miss4"),
            (MISS6, "IPv6", ROUTER6, "miss6"),
        ):
            before = local_counter(router)
            before_events = event_count(peer_events(), "tcp", host, TCP_PORT)
            before_direct = witness_counter(router, comment)
            run_tcp(router, args.router_cpu, host, TCP_PORT, b"new-direct", True)
            require(local_counter(router) > before,
                    f"reloaded {label} DIRECT did not increment local_tcp_direct")
            current = peer_events()
            require(event_count(current, "tcp", host, TCP_PORT) == before_events + 1,
                    f"reloaded {label} DIRECT did not reach the peer")
            require(event_sources(current, "tcp", host, TCP_PORT)[-1] == source,
                    f"reloaded {label} DIRECT source selection changed")
            require(witness_counter(router, comment) > before_direct,
                    f"the later foreign output filter did not see reloaded {label} DIRECT")


def table_names(router):
    data = router.read_json("nft", "-j", "list", "tables")
    return {entry["table"]["name"] for entry in data["nftables"] if entry.get("table")}


def link_names(router):
    data = router.read_json("ip", "-j", "link", "show")
    return {entry["ifname"] for entry in data if entry.get("ifname")}


def table_references(router, family, kind, extra=()):
    data = router.read_json("ip", "-j", "-Numeric", family, kind, "show", *extra)
    return [str(entry.get("table", "")) for entry in (data if isinstance(data, list) else [data])]


def map_ids(router):
    data = router.read_json("bpftool", "-j", "map", "show")
    require(isinstance(data, list), "unexpected bpftool map output")
    return {
        entry["id"] for entry in data
        if entry.get("name", "").startswith("XUDAO_")
    }


def program_ids(router):
    data = router.read_json("bpftool", "-j", "prog", "show")
    require(isinstance(data, list), "unexpected bpftool program output")
    return {
        entry["id"] for entry in data
        if "xudao" in entry.get("name", "").lower()
    }


def cleanup_checks(router, proxy_port, owned_maps, owned_programs):
    errors = []
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and "xudao" in table_names(router):
        time.sleep(0.1)
    tables = table_names(router)
    if "xudao" in tables:
        errors.append("the owned `inet xudao` table survived shutdown")
    if WITNESS in tables:
        errors.append("the test-owned witness table survived shutdown")
    if TUN in link_names(router):
        errors.append(f"the TUN device {TUN} survived shutdown")
    for family in ("-4", "-6"):
        for kind, extra in (("rule", ()), ("route", ("table", "all"))):
            tables_used = table_references(router, family, kind, extra)
            if any(table in ("2023", "2024") for table in tables_used):
                errors.append(f"{family} xudao {kind} state survived shutdown")
    listeners = router.run("ss", "-ltn")
    if f":{proxy_port}" in listeners:
        errors.append(f"the transparent listener port {proxy_port} survived shutdown")
    remaining_maps = owned_maps & map_ids(router)
    if remaining_maps:
        errors.append(f"leaked eBPF map ids: {sorted(remaining_maps)}")
    remaining_programs = owned_programs & program_ids(router)
    if remaining_programs:
        errors.append(f"leaked eBPF program ids: {sorted(remaining_programs)}")
    return errors


def run(args):
    platform_prerequisites()
    module_prerequisites(args.mode)
    binary_prerequisite(args.mode, args.bin)
    if args.profile == "service":
        service_prerequisites(args)
    available = sorted(os.sched_getaffinity(0))
    if args.cpus:
        require(len(args.cpus) in (1, 2), "--cpus accepts one or two CPU ids")
        require(set(args.cpus).issubset(available), f"--cpus must select allowed CPUs from {available}")
        router_cpu = args.cpus[0]
        peer_cpu = args.cpus[-1]
    else:
        router_cpu = available[0]
        peer_cpu = available[-1]
    args.router_cpu = router_cpu

    with tempfile.TemporaryDirectory(prefix="xdlt-") as directory, ExitStack() as stack:
        scratch = Path(directory)
        service = None
        if args.profile == "service":
            service_directory = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="xdlt-service-")
            )
            service = prepare_service_layout(Path(service_directory))
        router, peer = Netns(stack), Netns(stack)
        configure_network(router, peer)
        events = scratch / "peer.jsonl"
        events.touch()
        peer_process = stack.enter_context(clean_child(
            exe_in(peer, peer_cpu, sys.executable, "-B", __file__, "peer", str(events)),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ))
        ready = read_line(peer_process, 10)
        require(ready == "ready", f"peer echo server did not start: {ready}")

        preexisting_maps = map_ids(router)
        preexisting_programs = program_ids(router)
        if service is not None:
            config = service["config"]
            verify_service_boundary(args, router, args.bin, service)
        else:
            config = scratch / "xudao.yaml"
            config.write_text(policy_text(False))
            os.chmod(config, 0o644)
        log = scratch / "daemon.log"
        log_stream = log.open("w")
        if service is not None:
            daemon_command = exe_in(
                router, router_cpu, *service_prefix(), str(args.bin),
                "run", "-f", str(config), "-d", str(service["state"]),
            )
            daemon_env = service_env(service)
            daemon_cwd = service["state"]
        else:
            daemon_command = exe_in(router, router_cpu, str(args.bin), "run", "-f", str(config))
            daemon_env = CLEAN_ENV
            daemon_cwd = scratch
        daemon = subprocess.Popen(
            daemon_command, env=daemon_env, cwd=daemon_cwd,
            text=True, stdout=log_stream, stderr=subprocess.STDOUT,
        )
        completed = False
        daemon_verified = False
        try:
            if service is not None:
                daemon_verified = verify_service_process(daemon.pid, args.bin, service)
                if not daemon_verified:
                    if daemon.poll() is None:
                        raise BenchmarkError(
                            "service daemon is running but its boundary could not be verified"
                        )
                    print(
                        "service daemon exited before its process boundary could be inspected; "
                        "the pre-daemon boundary probe remains diagnostic only",
                        file=sys.stderr,
                    )
            wait_for_daemon(daemon, log)
            if service is not None:
                require(
                    daemon_verified,
                    "service daemon boundary was not verified before product admission",
                )
            owned_maps = map_ids(router) - preexisting_maps
            owned_programs = program_ids(router) - preexisting_programs
            proxy_port = listener_port(log)
            install_witness(router, scratch / "witness.nft", proxy_port)
            run_checks(args, router, events, config, daemon, log, proxy_port)
            require(stop_daemon(daemon) == 0, "daemon did not exit cleanly on SIGTERM")
            try:
                router.run("nft", "delete", "table", "inet", WITNESS)
            except BenchmarkError:
                pass
            errors = cleanup_checks(router, proxy_port, owned_maps, owned_programs)
            require(not errors, "; ".join(errors))
            completed = True
        finally:
            if not completed:
                try:
                    if events.exists():
                        print(f"peer events:\n{events.read_text()[-4096:]}", file=sys.stderr)
                except OSError as error:
                    print(f"cannot read peer events: {error}", file=sys.stderr)
                for command in (
                    ("nft", "-j", "list", "chain", "inet", "xudao", "local_tcp_direct"),
                    ("nft", "-j", "list", "chain", "inet", "xudao", "output_nat"),
                    ("ss", "-ltn"),
                ):
                    try:
                        print(f"--- {' '.join(command)} ---\n{router.run(*command)}", file=sys.stderr)
                    except Exception as error:
                        print(f"cannot run {' '.join(command)}: {error}", file=sys.stderr)
            log_stream.close()
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait()
            try:
                router.run("nft", "delete", "table", "inet", WITNESS)
            except BenchmarkError:
                pass
            if not completed:
                print(f"xudao log:\n{log.read_text()[-8192:]}", file=sys.stderr)


def main():
    command = sys.argv[1:2]
    if command == ["peer"]:
        return peer_main(sys.argv[2])
    if command == ["tcp"]:
        _, _, host, port, payload = sys.argv
        try:
            tcp_exchange(host, int(port), payload.encode())
        except Exception as error:  # The parent distinguishes expected rejects.
            print(f"client failed: {error}", flush=True)
            return 1
        return 0
    if command == ["tcp-source"]:
        _, _, host, port, payload, source, source_port = sys.argv
        try:
            tcp_exchange(host, int(port), payload.encode(), source, int(source_port))
        except Exception as error:
            print(f"client failed: {error}", flush=True)
            return 1
        return 0
    if command == ["capture"]:
        _, _, interface, family, local, local_port, remote, remote_port, seconds = sys.argv
        return capture_main(
            interface, family, local, int(local_port), remote, int(remote_port), int(seconds)
        )
    if command == ["boundary-probe"]:
        _, _, binary, config, state, home, tmp = sys.argv
        return boundary_probe(
            Path(binary), Path(config), Path(state), Path(home), Path(tmp)
        )
    if command == ["tcp-hold"]:
        _, _, host, port, ready, go = sys.argv
        try:
            tcp_hold(host, int(port), ready, go)
        except Exception as error:
            print(f"client failed: {error}", flush=True)
            return 1
        return 0
    if command == ["udp"]:
        _, _, host, port, payload = sys.argv
        try:
            udp_exchange(host, int(port), payload.encode())
        except Exception as error:
            print(f"client failed: {error}", flush=True)
            return 1
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="opt in to the privileged test")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/debug/xudao")
    parser.add_argument("--cpus", type=int, nargs="+", metavar="CPU")
    parser.add_argument(
        "--profile", choices=("root", "service"), default="root",
        help="service runs the daemon as UID 65534 with the systemd-equivalent "
             "capability set, NoNewPrivileges and an 8 MiB memlock limit",
    )
    parser.add_argument(
        "--mode", choices=("require", "optional"), default="require",
        help="optional exits 77 only for missing platform/module prerequisites; "
             "a missing local_tcp feature still fails",
    )
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    if not args.run:
        print("SKIP: pass --run to opt in to the privileged test", file=sys.stderr)
        return 77
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, _frame: sys.exit(128 + signum))
    try:
        run(args)
    except Skip as error:
        if args.mode == "require":
            print(f"FAIL: {error}", file=sys.stderr)
            return 1
        print(f"SKIP: {error}", file=sys.stderr)
        return 77
    except (BenchmarkError, OSError, subprocess.SubprocessError, KeyError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: local-output TCP DIRECT admission, redirect, reload and cleanup", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
