#!/usr/bin/env python3
"""Opt-in Linux 6.18+ E2E for TUN-free UDP socket delivery (ADR 0048).

sudo -n python3 -B tests/netns/ebpf_udp_socket.py --run --bin /absolute/path/to/xudao

The default profile needs no CIDR plan. Add --profile combined to exercise
local TCP DIRECT alongside UDP assignment and check TCX link loss.
Use --profile gso for synthetic UDP_SEGMENT batches on port 443 with client
UDP_GRO off and on. This profile requires an already available TUN and tests
both backends with QUIC blocking disabled.

Requires Python 3.12+, BTF, bpftool with TCX support, nftables, iproute2 and
util-linux. Veth and nftables support must already be available, including
nft_compat and xt_bpf for the combined profile. Use a trusted build with the
embedded Linux object and status --json (ADR 0050). All links, firewall rules,
routes and Internet sockets live in anonymous network namespaces.
"""

import argparse
import errno
import json
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

sys.dont_write_bytecode = True

from client import build_query, parse_a
from ebpf_bench import (
    CLIENT4,
    CLIENT6,
    ROUTER_WAN4,
    ROUTER_WAN6,
    TRAFFIC,
    BenchmarkError,
    Netns,
    Skip,
    counter_delta,
    interrupt,
    one_record,
    read_line,
)
from ebpf_bench_traffic import (
    DIRECT4,
    DIRECT6,
    PROXY4,
    PROXY6,
    SOCKS_IP,
    SOCKS_PORT,
    TCP_PORT,
    TRANSPORT4,
    TRANSPORT6,
    UDP_PORT,
    peer_key,
    peer_snapshot,
)
from local_tcp_direct import (
    SECURE_PATH,
    SERVICE_GID,
    SERVICE_UID,
    binary_prerequisite,
    chain,
    clean_child,
    link_names,
    local_counter,
    require,
    roundtrip,
    service_prefix,
    service_prerequisites,
    table_names,
    verify_service_process,
)

SOCKET_PROFILES = ("no-plan", "combined")
SOCKET_STARTED = "eBPF UDP socket datapath started"
HYBRID_STARTED = "hybrid TPROXY/TUN datapath started"
SOCKET_PATHS = {
    "udp": ("assigned", "fallback", "forwarded"),
    "tcp": ("assigned", "fallback", "established", "drop"),
}
DIRECT_SOURCE, REJECT_SOURCE, DROP_SOURCE = 21001, 21002, 21003
# Linux uapi/linux/udp.h. Python does not always export these options.
UDP_SEGMENT = getattr(socket, "UDP_SEGMENT", 103)
UDP_GRO = getattr(socket, "UDP_GRO", 104)
SEGMENT_SIZE = 1200
FAMILIES = (
    (PROXY4, DIRECT4, TRANSPORT4, CLIENT4, ROUTER_WAN4),
    (PROXY6, DIRECT6, TRANSPORT6, CLIENT6, ROUTER_WAN6),
)


def policy(
    tun,
    *,
    required=True,
    target="RELAY",
    udp_socket=True,
    block_quic=True,
    local_tcp=False,
    tcp_socket=None,
):
    tcp = "" if tcp_socket is None else f"tcp_socket = {str(tcp_socket).lower()}\n"
    # Only the combined profile has a plan before the source-port barrier.
    direct = ""
    if local_tcp:
        direct = f'''[[rules]]
type = "ip-cidr"
value = "{DIRECT4}/32"
target = "DIRECT"
[[rules]]
type = "ip-cidr"
value = "{DIRECT6}/128"
target = "DIRECT"
'''
    # A missing or incorrect transparent inbound must reach REJECT.
    return f'''version = 1
[general]
mode = "rule"
log_level = "debug"

[inbounds.capture]
listen = "0.0.0.0:17893"
transparent = true
block_quic = {str(block_quic).lower()}

[tun]
enable = true
device = "{tun}"
auto_detect_interface = false
dns_hijack = ["any:53"]
route_exclude_address = ["{TRANSPORT4}/32", "{TRANSPORT6}/128"]

[ebpf]
enable = true
interfaces = []
require = {str(required).lower()}
udp_socket = {str(udp_socket).lower()}
local_tcp = {str(local_tcp).lower()}
{tcp}
[dns]
enable = true
listen = "127.0.0.1:11053"
nameservers = ["127.0.0.1:15353"]
use_system_hosts = false
[dns.hosts]
"socket.test" = "192.0.2.53"

[outbounds.RELAY]
type = "socks5"
server = "{SOCKS_IP}"
port = {SOCKS_PORT}

{direct}[[rules]]
type = "src-port"
value = {DIRECT_SOURCE}
target = "DIRECT"
[[rules]]
type = "src-port"
value = {REJECT_SOURCE}
target = "REJECT"
[[rules]]
type = "and"
rules = [{{ type = "in-name", value = "capture" }}, {{ type = "in-port", value = 17893 }}]
target = "{target}"
[[rules]]
type = "match"
target = "REJECT"
'''


def kernel_prerequisites(combined):
    version = re.match(r"(\d+)\.(\d+)", os.uname().release)
    require(
        version and tuple(map(int, version.groups())) >= (6, 18),
        "Linux 6.18+ is required",
    )
    require(os.access("/sys/kernel/btf/vmlinux", os.R_OK), "kernel BTF is required")
    # A netlink request can trigger a host-wide module load even in a netns.
    # Accept built-ins on kernels that omit their entries from /sys/module.
    available = {path.name for path in Path("/sys/module").iterdir()}
    builtin = Path("/lib/modules") / os.uname().release / "modules.builtin"
    if builtin.is_file():
        available.update(Path(line).stem for line in builtin.read_text().splitlines())
    needed = {
        "veth",
        "nf_tables",
        "nft_ct",
        "nft_chain_nat",
        "nft_redir",
        "nft_tproxy",
        "nft_fib_inet",
        "nft_fib_ipv4",
        "nft_fib_ipv6",
    }
    if combined:
        needed.update(("nft_compat", "xt_bpf"))
    missing = sorted(needed - available)
    require(
        not missing, f"kernel support must be built in or already loaded: {missing}"
    )
    return "tun" in available and Path("/dev/net/tun").is_char_device()


def network(router, client, peer, suffix):
    for ns in (router, client, peer):
        ns.run(
            "sysctl",
            "-qw",
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
            "net.ipv4.conf.lo.rp_filter=0",
            "net.ipv6.conf.all.disable_ipv6=0",
            "net.ipv6.conf.default.disable_ipv6=0",
            "net.ipv6.conf.all.accept_dad=0",
            "net.ipv6.conf.default.accept_dad=0",
        )
        ns.run("ip", "link", "set", "lo", "up")
    router.run(
        "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"
    )
    lan4, lan6, peer6 = "10.99.0.1", "2001:db8:1::1", "fd00:98::2"
    for name, remote, v4, v6, other4, other6 in (
        ("lan", client, lan4, lan6, CLIENT4, CLIENT6),
        ("wan", peer, ROUTER_WAN4, ROUTER_WAN6, SOCKS_IP, peer6),
    ):
        left, right = name + suffix, name + suffix + "p"
        router.run("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        router.run("ip", "link", "set", right, "netns", str(remote.path))
        for ns, dev, addr4, addr6 in (
            (router, left, v4, v6),
            (remote, right, other4, other6),
        ):
            ns.run("ip", "addr", "add", f"{addr4}/24", "dev", dev)
            ns.run("ip", "-6", "addr", "add", f"{addr6}/64", "dev", dev, "nodad")
            ns.run("ip", "link", "set", dev, "up")
    # Only the two private veth pairs connect these namespaces. The peer has
    # no default route. Both SOCKS and the real DIRECT destinations live there.
    for proxy, direct, excluded, source, gateway in FAMILIES:
        v6 = ":" in proxy
        family = "-6" if v6 else "-4"
        for address in (proxy, direct, excluded):
            peer.run(
                "ip",
                family,
                "addr",
                "add",
                f"{address}/{128 if v6 else 32}",
                "dev",
                "lo",
            )
        client.run("ip", family, "route", "add", "default", "via", lan6 if v6 else lan4)
        router.run(
            "ip",
            family,
            "route",
            "add",
            "default",
            "via",
            peer6 if v6 else SOCKS_IP,
            "src",
            gateway,
        )
        peer.run("ip", family, "route", "add", source, "via", gateway)


@contextmanager
def inside(namespace):
    # Only enter pinned namespaces created and checked by Netns. Keep sockets
    # open across reloads without giving a client subprocess a host-side mode.
    with (
        Path("/proc/self/ns/net").open("rb") as previous,
        namespace.path.open("rb") as target,
    ):
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            require(
                namespace.path.samefile("/proc/self/ns/net"),
                "wrong client network namespace",
            )
            yield
        finally:
            os.setns(previous.fileno(), os.CLONE_NEWNET)


def rule_counter(rule):
    counters = [expr["counter"] for expr in rule["expr"] if "counter" in expr]
    require(len(counters) == 1, f"expected one counter in {rule}")
    return counters[0]


def socket_counts(rules, protocol):
    counts = {}
    for path in SOCKET_PATHS[protocol]:
        comment = f"xudao {protocol} socket {path}"
        matching = [rule for rule in rules if rule.get("comment") == comment]
        require(matching, f"missing counter rule {comment!r}")
        counts[path] = sum(rule_counter(rule)["packets"] for rule in matching)
    return counts


def path_counts(router):
    return socket_counts(chain(router, "xudao", "prerouting"), "udp")


def observer_json(router, *command, pass_fds=()):
    output = subprocess.check_output(
        router.at(*command),
        pass_fds=pass_fds,
        env=dict(PATH=SECURE_PATH, LC_ALL="C"),
        timeout=10,
    )
    return json.loads(output)


def tcx_ingress(router, *prefix):
    # Query exactly what status sees. A netfilter enumeration error is unrelated
    # to the TC listing and cannot establish that TCX details are missing.
    net = one_record(observer_json(router, *prefix, "bpftool", "-j", "net", "show"))
    require(isinstance(net["tc"], list), f"invalid TC listing: {net}")
    return [entry for entry in net["tc"] if entry["kind"] == "tcx/ingress"]


def service_tcx(privileged, restricted):
    # IDs establish that both observers saw the same private links. Only the
    # service's own device and program names can establish attachment for it.
    links = {link["link_id"]: link for link in privileged}
    require(
        sorted(links) == sorted(link["link_id"] for link in restricted),
        f"service TCX links differ: {restricted} vs {privileged}",
    )
    names = set()
    missing = False
    for link in restricted:
        full = links[link["link_id"]]
        require(
            link["prog_id"] == full["prog_id"]
            and link["ifindex"] == full["ifindex"]
            and full["devname"] == "lo"
            and link.get("devname") in (None, "lo")
            and link.get("name") in (None, full["name"]),
            f"inconsistent service TCX link: {link} vs {full}",
        )
        if link.get("devname") is None or link.get("name") is None:
            missing = True
        else:
            names.add(link["name"])
    unmatched = "unknown" if missing else "absent"
    return {
        protocol: "attached" if f"xudao_{protocol}_sock" in names else unmatched
        for protocol in SOCKET_PATHS
    }


def status_snapshot(router, exercised):
    ruleset = router.read_json("nft", "-j", "-a", "-t", "list", "ruleset")
    totals = {}
    for item in ruleset["nftables"]:
        rule = item.get("rule", {})
        if rule.get("table") != "xudao":
            continue
        if rule["chain"] == "local_tcp_direct":
            key = ("local_tcp", "direct")
        elif match := re.fullmatch(
            r"xudao (tcp|udp) socket (\w+)", rule.get("comment", "")
        ):
            key = (f"{match[1]}_socket", match[2])
        else:
            continue
        counter = rule_counter(rule)
        total = totals.setdefault(key, dict(packets=0, bytes=0))
        for field in total:
            total[field] += counter[field]
            # Only established traffic can advance while test streams close.
            if exercised and key == ("tcp_socket", "established"):
                del counter[field]
    privileged = tcx_ingress(router)
    restricted = tcx_ingress(router, *service_prefix())
    return (ruleset, privileged, restricted), totals


def check_paths(label, report, sections, exercised, low, high):
    for name, enabled, paths in sections:
        section = report[name]
        require(
            section["rules"] == ("present" if enabled else "absent"),
            f"{label} unexpected {name} rules: {section}",
        )
        for path in paths:
            value = section[path]
            if not enabled:
                require(
                    value is None, f"{label} unexpected {name}.{path} counter: {value}"
                )
                continue
            start, end = low[name, path], high[name, path]
            require(
                isinstance(value, dict)
                and all(
                    type(value[field]) is int
                    and start[field] <= value[field] <= end[field]
                    for field in ("packets", "bytes")
                ),
                f"{label} {name}.{path}: got {value}, expected between {start} and {end}",
            )
        if enabled:
            for field in ("packets", "bytes"):
                require(
                    any(section[path][field] for path in paths) == exercised,
                    f"{label} unexpected {field} on {name}: {section}",
                )


def check_status(
    router, binary, mode="off", *, pid=None, tun=None, tcp_socket=False, exercised=False
):
    capture = "absent" if mode == "off" else "active-looking"
    sockets = {"tcp": tcp_socket, "udp": mode in SOCKET_PROFILES}
    sections = (
        ("local_tcp", mode == "combined", ("direct",)),
        ("tcp_socket", sockets["tcp"], SOCKET_PATHS["tcp"]),
        ("udp_socket", sockets["udp"], SOCKET_PATHS["udp"]),
    )
    before, low = status_snapshot(router, exercised)
    _, privileged, restricted = before
    full = {p: "attached" if enabled else "absent" for p, enabled in sockets.items()}
    with binary.open("rb") as image:
        fd = image.fileno()
        for observer, prefix, expected in (
            ("privileged", (), full),
            ("service", service_prefix(), service_tcx(privileged, restricted)),
        ):
            label = f"{mode} {observer}"
            report = observer_json(
                router,
                *prefix,
                f"/proc/self/fd/{fd}",
                "status",
                "--json",
                pass_fds=(fd,),
            )
            after, high = status_snapshot(router, exercised)
            require(
                before == after,
                f"{label} status changed nftables rules, counters or TCX links",
            )
            diagnostics = (
                ["bpftool returned incomplete lo TCX details"]
                if "unknown" in expected.values()
                else []
            )
            require(
                (report["capture"], report["pid"], report["tun"]) == (capture, pid, tun)
                and report["lan_interfaces"] == []
                and report["diagnostics"] == diagnostics,
                f"{label} unexpected capture status: {report}",
            )
            actual = {p: report[f"{p}_socket"]["tcx"] for p in sockets}
            require(actual == expected, f"{label} TCX {actual}, expected {expected}")
            check_paths(label, report, sections, exercised, low, high)
            print(f"ok {label} status TCX {actual}", flush=True)
            before, low = after, high


def check_topology(router, links, tun, mode, *, tcp_socket=False):
    active, hybrid = mode != "off", mode == "hybrid"
    expected_links = links | ({tun} if hybrid else set())
    actual = link_names(router)
    require(
        actual == expected_links, f"{mode} links {actual}, expected {expected_links}"
    )
    require(
        ("xudao" in table_names(router)) == active,
        f"{mode} unexpected inet xudao state",
    )
    ingress = tcx_ingress(router)
    programs = {"xudao_udp_sock"} if mode in SOCKET_PROFILES else set()
    if tcp_socket:
        programs.add("xudao_tcp_sock")
    require(
        all(link["devname"] == "lo" for link in ingress)
        and sorted(link["name"] for link in ingress) == sorted(programs),
        f"{mode} expected lo TCX programs {programs}, got {ingress}",
    )
    for family in ("-4", "-6"):
        expected = ["2023", "2024"] if hybrid else (["2023"] if active else [])
        for kind, extra in (("rule", ()), ("route", ("table", "all"))):
            rows = router.read_json("ip", family, "-j", "-N", kind, "show", *extra)
            entries = [row for row in rows if str(row.get("table")) in ("2023", "2024")]
            require(
                sorted(str(row["table"]) for row in entries) == expected,
                f"{mode} {family} expected {kind} tables {expected}, got {entries}",
            )
            for row in entries:
                local = str(row["table"]) == "2023"
                if kind == "rule":
                    mark = 1 if local else 2
                    require(
                        all(
                            int(str(row[key]), 0) == mark
                            for key in ("fwmark", "fwmask")
                        ),
                        f"{family} wrong capture selector {row}",
                    )
                else:
                    require(
                        row.get("dev") == ("lo" if local else tun)
                        and row.get("dst") in ("default", "0.0.0.0/0", "::/0")
                        and (not local or str(row.get("type")) in ("local", "2")),
                        f"{family} wrong capture route {row}",
                    )
    if not active:
        # Avoid socket-diag module autoload. There are no other servers in
        # the router namespace. TCP TIME_WAIT entries are harmless here.
        with inside(router):
            for protocol in ("tcp", "tcp6", "udp", "udp6"):
                rows = Path(f"/proc/self/net/{protocol}").read_text().splitlines()[1:]
                listeners = [
                    row
                    for row in rows
                    if protocol.startswith("udp") or row.split()[3] == "0A"
                ]
                require(
                    not listeners,
                    f"{protocol} sockets survived daemon exit: {listeners}",
                )
    return {link["name"]: link for link in ingress}


def detach_owned_link(router, daemon, link):
    # Link IDs are global. Only detach the private lo ingress link if the
    # live daemon in this namespace holds that exact TCX link and program.
    proc = Path(f"/proc/{daemon.pid}")
    require(router.path.samefile(proc / "ns/net"), "daemon left router namespace")
    expected = {key: str(link[key]) for key in ("link_id", "prog_id", "ifindex")}
    expected["link_type"] = "tcx"
    for path in (proc / "fdinfo").iterdir():
        try:
            fields = dict(
                re.findall(r"^(\w+):\s+(\S+)", path.read_text(), re.MULTILINE)
            )
        except FileNotFoundError:
            continue  # A transient daemon fd closed during enumeration.
        if expected.items() <= fields.items():
            break
    else:
        raise BenchmarkError("cannot prove daemon ownership of lo TCX link")
    require(daemon.poll() is None, "daemon exited before TCX loss")
    router.run("bpftool", "link", "detach", "id", expected["link_id"])


def check_link_loss(router, daemon, log, link):
    detach_owned_link(router, daemon, link)
    require(daemon.wait(timeout=16) > 0, "TCX loss did not fail the health check")
    require("E_UDP_SOCKET_LINK" in log.read_text(), "missing TCX loss diagnosis")
    print("ok owned TCX link loss detected", flush=True)


def wait_log(daemon, log, message, offset=0):
    deadline = time.monotonic() + 8
    while daemon.poll() is None and time.monotonic() < deadline:
        if message in log.read_text(errors="replace")[offset:]:
            return
        time.sleep(0.05)
    raise BenchmarkError(
        f"waiting for {message!r} failed, daemon status {daemon.poll()}"
    )


def reload_config(daemon, config, log, text, accepted):
    staged = config.with_suffix(".next")
    staged.write_text(text)
    staged.chmod(0o644)
    staged.replace(config)
    offset = len(log.read_text(errors="replace"))
    daemon.send_signal(signal.SIGHUP)
    wait_log(
        daemon,
        log,
        "configuration reloaded" if accepted else "configuration reload failed",
        offset,
    )
    if not accepted:
        require(
            "restart" in log.read_text(errors="replace")[offset:],
            "topology reload failed without requesting a restart",
        )


@contextmanager
def service(router, binary, directory, mode, text, *, bpf):
    state = directory / mode
    state.mkdir(mode=0o700)
    os.chown(state, SERVICE_UID, SERVICE_GID)
    config, log = directory / "config.toml", directory / f"{mode}.log"
    config.write_text(text)
    config.chmod(0o644)
    prefix = service_prefix()
    if not bpf:
        # Remove BPF from inheritable, ambient and bounding sets. The service
        # profile already excludes SYS_ADMIN, so only the hybrid can start.
        prefix = [arg.replace(",+bpf", "") for arg in prefix]
    env = dict(
        PATH=SECURE_PATH,
        HOME=str(state),
        TMPDIR=str(state),
        LC_ALL="C",
        RUST_LOG="debug",
        TOKIO_WORKER_THREADS="1",
    )
    try:
        # The trusted binary may be below a private checkout. Pass an open
        # descriptor through setpriv without changing checkout permissions.
        with (
            binary.open("rb") as image,
            log.open("w") as output,
            clean_child(
                router.at(
                    *prefix,
                    f"/proc/self/fd/{image.fileno()}",
                    "run",
                    "-f",
                    str(config),
                    "-d",
                    str(state),
                ),
                pass_fds=(image.fileno(),),
                env=env,
                cwd=state,
                stdout=output,
                stderr=subprocess.STDOUT,
            ) as daemon,
        ):
            yield daemon, config, log
    except BaseException:
        if log.exists():
            print(
                f"--- {mode} daemon log ---\n{log.read_text(errors='replace')[-10000:]}",
                file=sys.stderr,
            )
        raise


@contextmanager
def running(router, binary, directory, tun, mode):
    links = link_names(router)
    text = policy(tun, required=mode != "hybrid", local_tcp=mode == "combined")
    with service(
        router, binary, directory, mode, text, bpf=mode in SOCKET_PROFILES
    ) as (daemon, config, log):
        if mode == "required-failure":
            require(
                daemon.wait(timeout=8) > 0,
                "required socket delivery did not fail startup",
            )
            require(
                "xudao is running" not in log.read_text(),
                "required failure reached readiness",
            )
        else:
            wait_log(daemon, log, "xudao is running")
            started = SOCKET_STARTED if mode in SOCKET_PROFILES else HYBRID_STARTED
            require(started in log.read_text(), f"missing {started!r}")
            check_topology(router, links, tun, mode)
        if mode in SOCKET_PROFILES:
            state = directory / mode
            layout = dict(config=config, state=state, home=state, tmp=state)
            require(
                verify_service_process(daemon.pid, binary, layout),
                f"could not verify {mode} service capabilities",
            )
            check_status(router, binary, mode, pid=daemon.pid)
        else:
            text = log.read_text()
            require(
                "ebpf.unavailable.cap" in text or "CAP_BPF" in text,
                "daemon did not diagnose the missing BPF capability",
            )
        yield daemon, config, log
        if mode in SOCKET_PROFILES:
            check_status(router, binary, mode, pid=daemon.pid, exercised=True)
            programs = check_topology(router, links, tun, mode)
            if mode == "combined":
                check_link_loss(router, daemon, log, programs["xudao_udp_sock"])
        if mode in ("no-plan", "hybrid"):
            require(daemon.poll() is None, f"{mode} daemon exited before SIGTERM")
            daemon.terminate()
            require(daemon.wait(timeout=8) == 0, f"{mode} SIGTERM shutdown failed")
    check_topology(router, links, tun, "off")


@contextmanager
def udp_socket(host, source_port=0):
    v6 = ":" in host
    family = socket.AF_INET6 if v6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.bind(("::" if v6 else "0.0.0.0", source_port))
        require(
            client.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0,
            "marked UDP client",
        )
        yield client


class Traffic:
    def __init__(self, router, control, mode):
        self.router = router
        self.control = control
        self.mode = mode

    def snapshot(self):
        paths = {} if self.mode == "hybrid" else path_counts(self.router)
        if self.mode == "combined":
            paths["local_tcp_direct"] = local_counter(self.router)
        return {**paths, **peer_snapshot(self.control)}

    @contextmanager
    def observe(self, label, path, peer):
        before = self.snapshot()
        try:
            yield
        except OSError as error:
            raise BenchmarkError(
                f"{label}: {error}, counters before {before}, after {self.snapshot()}"
            ) from error
        diff = counter_delta(before, self.snapshot())
        actual = {key: value for key, value in diff.items() if value}
        expected = {peer: 1} if peer else {}
        if path and self.mode != "hybrid":
            expected[path] = 1
        require(actual == expected, f"{label}: observed {actual}, expected {expected}")
        print(f"ok {label} {actual}", flush=True)

    def udp(
        self, client, host, port, label, path="assigned", *, source=None, drop=False
    ):
        peer = (
            peer_key("wan_udp", host, port, source)
            if source
            else peer_key("socks_udp", host, port)
        )
        target, data = (host, port), label.encode()
        with self.observe(label, path, None if drop else peer):
            try:
                require(
                    client.sendto(data, target) == len(data),
                    f"{label}: incomplete UDP send",
                )
            except PermissionError as error:
                # A local output drop can synchronously return EPERM.
                if not (drop and port == 443 and error.errno == errno.EPERM):
                    raise
            if not drop:
                reply, sender = client.recvfrom(65535)
                require(
                    reply == data and sender[:2] == target,
                    f"{label}: expected {data!r} from {target}, got {reply!r} from {sender}",
                )
            require(
                not select.select([client], [], [], 0.25 if drop else 0.06)[0],
                f"{label}: unexpected or duplicate UDP reply",
            )

    def tcp(self, stack, host, label, *, source=None):
        target = (host, TCP_PORT)
        path = "local_tcp_direct" if source else None
        peer = peer_key("wan_tcp" if source else "socks_tcp", *target, source)
        with self.observe(label, path, peer):
            client = stack.enter_context(socket.create_connection(target, timeout=3))
            require(client.getpeername()[:2] == target, f"{label}: wrong TCP target")
            roundtrip(client, label.encode())
            return client

    def dns(self, host, forwarded, *, source_port=0):
        # Both families must use the daemon's hosts entry, not the peer's 127.0.0.1.
        expected = "192.0.2.53"
        label = f"{'forwarded' if forwarded else 'local'} DNS {host}"
        if source_port:
            label += f" from port {source_port}"
        query = build_query("socket.test", 0x4567)
        before = self.snapshot()
        with udp_socket(host, source_port) as client:
            client.sendto(query, (host, 53))
            reply, sender = client.recvfrom(4096)
            require(
                sender[:2] == (host, 53)
                and reply[:2] == query[:2]
                and parse_a(reply) == expected,
                f"{label}: unexpected DNS reply from {sender}: {reply!r}",
            )
        # A dedicated forwarded DNS rule can precede the generic UDP counter.
        diff = counter_delta(before, self.snapshot())
        if forwarded and self.mode != "hybrid":
            require(diff.pop("forwarded") in (0, 1), f"{label}: duplicate DNS capture")
        require(
            not any(diff.values()),
            f"{label}: unexpected UDP capture or peer traffic {diff}",
        )
        print(f"ok {label} {expected}", flush=True)


def gso_counters(router, tun, control):
    if tun:
        link = one_record(
            router.read_json("ip", "-j", "-s", "link", "show", "dev", tun)
        )
        tx = (link.get("stats64") or link["stats"])["tx"]
        counts = {"tun_packets": tx["packets"], "tun_bytes": tx["bytes"]}
    else:
        rules = chain(router, "xudao", "prerouting")
        counts = socket_counts(rules, "udp")
        counts["fallback_bytes"] = sum(
            rule_counter(rule)["bytes"]
            for rule in rules
            if rule.get("comment") == "xudao udp socket fallback"
        )
    return {**counts, **peer_snapshot(control)}


def receive_batch(sock, label, expected, *, target=None, socks_header=b""):
    received = []
    deadline = time.monotonic() + 3
    while len(received) < len(expected):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([sock], [], [], remaining)[0]:
            break
        data, control, flags, sender = sock.recvmsg(65535, socket.CMSG_SPACE(4))
        require(
            not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
            f"{label}: truncated datagram or control data",
        )
        if target:
            require(sender[:2] == target, f"{label}: wrong reply tuple {sender}")
        elif socks_header:
            # The mock uses IPv4 transport for both inner families. Strip the
            # IP and UDP headers and check the complete SOCKS destination.
            require(len(data) >= 28, f"{label}: short IPv4 UDP packet")
            udp = data[(data[0] & 0x0F) * 4 :]
            require(
                len(udp) >= 8 and int.from_bytes(udp[4:6], "big") == len(udp),
                f"{label}: inconsistent outer UDP length",
            )
            require(
                udp[8:].startswith(socks_header), f"{label}: wrong SOCKS UDP header"
            )
            data = udp[8 + len(socks_header) :]
        else:
            require(sender[1] != DIRECT_SOURCE, f"{label}: client bypassed capture")
            sock.sendto(data, sender)
        if control:
            # Only a client GRO cmsg can justify splitting a received buffer.
            gro = (socket.IPPROTO_UDP, UDP_GRO, struct.pack("=i", SEGMENT_SIZE))
            require(
                target
                and sock.getsockopt(socket.IPPROTO_UDP, UDP_GRO)
                and control == [gro],
                f"{label}: unexpected UDP metadata",
            )
            print(f"{label} GRO buffer {len(data)}, segment {SEGMENT_SIZE}", flush=True)
            received.extend(
                data[pos : pos + SEGMENT_SIZE]
                for pos in range(0, len(data), SEGMENT_SIZE)
            )
        else:
            received.append(data)
    lengths = list(map(len, received))
    wanted = sorted(map(len, expected))
    require(sorted(lengths) == wanted, f"{label}: lengths {lengths}, expected {wanted}")
    require(
        sorted(received) == sorted(expected), f"{label}: corrupt or duplicate segment"
    )
    require(not select.select([sock], [], [], 0.06)[0], f"{label}: extra datagram")
    return lengths


def gso_exchange(router, peer, control, tun, host, socks):
    target = (host, 443)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    path = f"{'TUN' if tun else 'socket'} {'SOCKS' if socks else 'DIRECT'} {host}:443"
    segment = (socket.IPPROTO_UDP, UDP_SEGMENT, struct.pack("=H", SEGMENT_SIZE))
    overhead = 48 if family == socket.AF_INET6 else 28
    if tun:
        expected = dict(tun_packets=2, tun_bytes=2 * (SEGMENT_SIZE + overhead))
    else:
        # TCX deliberately punts a GSO skb. Prerouting counts the aggregate
        # before the kernel segments it for the transparent UDP listener.
        expected = dict(fallback=1, fallback_bytes=2 * SEGMENT_SIZE + overhead)
    header = b""
    if socks:
        expected[peer_key("socks_udp", *target)] = 2
        header = (
            (b"\0\0\0\x04" if family == socket.AF_INET6 else b"\0\0\0\x01")
            + socket.inet_pton(family, host)
            + struct.pack("!H", target[1])
        )
    with (
        inside(peer),
        socket.socket(
            socket.AF_INET if socks else family,
            socket.SOCK_RAW if socks else socket.SOCK_DGRAM,
            socket.IPPROTO_UDP,
        ) as observer,
    ):
        observer.bind((SOCKS_IP, 0) if socks else target)
        observer.settimeout(3)
        with inside(router), udp_socket(host, 0 if socks else DIRECT_SOURCE) as client:
            client.connect(target)
            for gro, tags in ((0, (1, 2)), (1, (3, 4))):
                label = f"{path} UDP_GRO={gro}"
                client.setsockopt(socket.IPPROTO_UDP, UDP_GRO, gro)
                payloads = [bytes([tag]) * SEGMENT_SIZE for tag in tags]
                before = gso_counters(router, tun, control)
                sent = client.sendmsg(payloads, [segment])
                require(
                    sent == sum(map(len, payloads)), f"{label}: short sendmsg {sent}"
                )
                try:
                    sizes = receive_batch(
                        observer, f"{label} peer", payloads, socks_header=header
                    )
                    replies = receive_batch(
                        client, f"{label} client", payloads, target=target
                    )
                finally:
                    delta = counter_delta(before, gso_counters(router, tun, control))
                    actual = {key: value for key, value in delta.items() if value}
                    print(f"{label} counters {actual}", flush=True)
                require(actual == expected, f"{label}: expected {expected}")
                print(
                    f"ok {label} peer {sizes}, replies {replies} from {target}",
                    flush=True,
                )


def exercise_gso(router, peer, control, binary, tun):
    links = link_names(router)
    for sockets in (True, False):
        mode = "no-plan" if sockets else "hybrid"
        text = policy(tun, required=sockets, udp_socket=sockets, block_quic=False)
        with service(router, binary, control.parent, mode, text, bpf=True) as server:
            daemon, _, log = server
            wait_log(daemon, log, "xudao is running")
            check_topology(router, links, tun, mode)
            for proxy, direct, *_ in FAMILIES:
                for host, socks in ((direct, False), (proxy, True)):
                    gso_exchange(
                        router, peer, control, None if sockets else tun, host, socks
                    )
            require(daemon.poll() is None, f"{mode} daemon exited before SIGTERM")
            daemon.terminate()
            require(daemon.wait(timeout=8) == 0, f"{mode} SIGTERM shutdown failed")
        check_topology(router, links, tun, "off")


def exercise_combined(traffic, daemon):
    # Let the first ten-second capture and admission check run before probing.
    time.sleep(11)
    require(daemon.poll() is None, "combined daemon failed its first health check")
    with inside(traffic.router), ExitStack() as stack:
        for proxy, direct, _, _, gateway in FAMILIES:
            traffic.tcp(stack, direct, f"local TCP DIRECT {direct}", source=gateway)
            traffic.tcp(stack, proxy, f"local TCP miss {proxy}")
            with udp_socket(proxy) as sock:
                traffic.udp(
                    sock, direct, UDP_PORT, f"assigned DIRECT {direct}", source=gateway
                )
                traffic.udp(sock, proxy, UDP_PORT, f"assigned SOCKS {proxy}")


def exercise(traffic, client, tun, daemon, config, log):
    router = traffic.router
    with inside(router), ExitStack() as stack:
        held = []
        for proxy, direct, excluded, _, gateway in FAMILIES:
            sock = stack.enter_context(udp_socket(proxy))
            traffic.udp(sock, proxy, UDP_PORT, f"local {proxy}")
            # Keep one source tuple while changing just the destination port,
            # then just the address. Port 123 also exercises low-port replies.
            traffic.udp(sock, proxy, 123, f"low port {proxy}")
            traffic.udp(sock, direct, 123, f"second address {direct}")
            traffic.udp(
                sock, excluded, UDP_PORT, f"excluded {excluded}", None, source=gateway
            )
            traffic.udp(sock, proxy, 443, f"blocked QUIC {proxy}", None, drop=True)
            with udp_socket(direct, DIRECT_SOURCE) as direct_client:
                traffic.udp(
                    direct_client, direct, UDP_PORT, f"DIRECT {direct}", source=gateway
                )
            with udp_socket(proxy, REJECT_SOURCE) as rejected:
                traffic.udp(rejected, proxy, UDP_PORT, f"REJECT {proxy}", drop=True)
            local_tcp = traffic.tcp(stack, proxy, f"local TCP {proxy}")
            traffic.dns(direct, False)
            with inside(client):
                with udp_socket(proxy) as lan:
                    traffic.udp(lan, proxy, UDP_PORT, f"forwarded {proxy}", "forwarded")
                    traffic.udp(
                        lan, proxy, 443, f"forwarded QUIC {proxy}", None, drop=True
                    )
                lan_tcp = traffic.tcp(stack, proxy, f"forwarded TCP {proxy}")
                traffic.dns(direct, True)
                traffic.dns(direct, True, source_port=53)
            held.append((sock, proxy, gateway, local_tcp, lan_tcp))

        # The excluded peer echoes UDP/53. Its 53 -> 53 reply to the LAN
        # client must remain on the forwarding path, not enter DNS capture.
        with inside(client), udp_socket(TRANSPORT6, 53) as lan:
            traffic.udp(
                lan, TRANSPORT6, 53, "excluded UDP/53 reply", None, source=CLIENT6
            )

        with udp_socket(PROXY4) as options:
            options.setsockopt(
                socket.IPPROTO_IP, socket.IP_OPTIONS, bytes.fromhex("01010100")
            )
            traffic.udp(options, PROXY4, UDP_PORT, "IPv4 options", "fallback")

        witness = "witness_" + tun
        router.run(
            "nft",
            f"add table inet {witness}; "
            f"add chain inet {witness} later {{ type filter hook prerouting priority filter; }}; "
            f'add rule inet {witness} later iifname "lo" udp sport {DROP_SOURCE} counter drop',
        )
        with udp_socket(PROXY4, DROP_SOURCE) as blocked:
            traffic.udp(blocked, PROXY4, UDP_PORT, "later firewall drop", drop=True)
        (rule,) = chain(router, witness, "later")
        require(
            any(part.get("counter", {}).get("packets") == 1 for part in rule["expr"]),
            f"later firewall did not see exactly one assigned packet: {rule}",
        )

        # Both files are valid at startup. The second changes topology, so
        # the daemon must retain the DIRECT policy and the older SOCKS flows.
        changed = policy(tun, target="DIRECT")
        restart = policy(tun, required=False, target="REJECT", udp_socket=False)
        for text, accepted, port in ((changed, True, 21004), (restart, False, 21005)):
            reload_config(daemon, config, log, text, accepted)
            phase = "reload" if accepted else "rejected reload"
            for sock, proxy, gateway, local_tcp, lan_tcp in held:
                traffic.udp(sock, proxy, UDP_PORT, f"held after {phase} {proxy}")
                with udp_socket(proxy, port) as fresh:
                    traffic.udp(
                        fresh,
                        proxy,
                        UDP_PORT,
                        f"new after {phase} {proxy}",
                        source=gateway,
                    )
                with traffic.observe(f"held TCP after {phase} {proxy}", None, None):
                    roundtrip(local_tcp, f"local {phase}".encode())
                    roundtrip(lan_tcp, f"forwarded {phase}".encode())
    return witness


@contextmanager
def socket_fixture(args, prefix):
    require(args.run, "pass --run to opt in to the privileged test")
    require(
        sys.platform == "linux" and os.geteuid() == 0,
        "run as root on Linux in a trusted checkout",
    )
    require(
        hasattr(os, "setns") and hasattr(os, "CLONE_NEWNET"),
        "Python 3.12+ with os.setns and os.CLONE_NEWNET is required",
    )
    require(
        args.bin is not None and args.bin.is_absolute(),
        "--bin must be an absolute path",
    )
    identity = args.bin.stat()
    binary_prerequisite("require", args.bin)
    combined = args.profile == "combined"
    can_test_hybrid = kernel_prerequisites(combined)
    suffix = secrets.token_hex(4)
    tun = prefix + suffix
    with tempfile.TemporaryDirectory(prefix=prefix + "-") as tmp, ExitStack() as stack:
        # Pin the trusted executable for the preflight, both observers and every
        # daemon launch, even if a concurrent build replaces the original path.
        image = stack.enter_context(args.bin.open("rb"))
        require(
            os.path.samestat(identity, os.fstat(image.fileno())),
            "binary changed during preflight",
        )
        stack.callback(setattr, args, "bin", args.bin)
        args.bin = Path(f"/proc/self/fd/{image.fileno()}")
        service_prerequisites(args)
        directory = Path(tmp)
        os.chown(directory, 0, SERVICE_GID)
        directory.chmod(0o710)
        router, client, peer = (Netns(stack) for _ in range(3))
        require(
            len({ns.path.stat().st_ino for ns in (router, client, peer)}) == 3,
            "network namespace anchors must be distinct",
        )
        network(router, client, peer, suffix)
        check_status(router, args.bin)
        control = directory / "peer.sock"
        echo = stack.enter_context(
            clean_child(
                peer.at(
                    sys.executable,
                    "-B",
                    str(TRAFFIC),
                    "peer",
                    str(control),
                    "transport-rules",
                ),
                stdout=subprocess.PIPE,
            )
        )
        require(
            read_line(echo, 5) == str(SOCKS_PORT),
            "private SOCKS/echo peer failed to bind",
        )
        yield router, client, peer, control, tun, can_test_hybrid


def run(args):
    with socket_fixture(args, "xdus") as fixture, ExitStack() as stack:
        router, client, peer, control, tun, can_test_hybrid = fixture
        if args.profile == "gso":
            require(can_test_hybrid, "GSO profile requires an already available TUN")
            exercise_gso(router, peer, control, args.bin, tun)
            return "dual-stack UDP_SEGMENT boundaries through sockets and TUN"
        directory = control.parent
        traffic = Traffic(router, control, args.profile)
        if args.profile == "combined":
            with running(router, args.bin, directory, tun, args.profile) as (
                daemon,
                _,
                _,
            ):
                exercise_combined(traffic, daemon)
            return "local TCP DIRECT and UDP assignment, TCX health and cleanup"
        for host in (DIRECT4, DIRECT6):
            dns = stack.enter_context(
                clean_child(
                    peer.at(
                        sys.executable,
                        "-B",
                        str(TRAFFIC.with_name("mock_dns.py")),
                        host,
                        "53",
                    ),
                    stdout=subprocess.PIPE,
                )
            )
            require(
                "mock DNS listening" in read_line(dns, 5),
                f"private DNS peer failed on {host}",
            )
        with running(router, args.bin, directory, tun, args.profile) as server:
            witness = exercise(traffic, client, tun, *server)
        require(
            witness in table_names(router),
            "shutdown removed the foreign firewall table",
        )
        with running(router, args.bin, directory, tun, "required-failure"):
            print("ok required startup failed without CAP_BPF", flush=True)
        if can_test_hybrid:
            with running(router, args.bin, directory, tun, "hybrid"), inside(router):
                traffic = Traffic(router, control, "hybrid")
                for host in (PROXY4, PROXY6):
                    with udp_socket(host) as sock:
                        traffic.udp(
                            sock, host, UDP_PORT, f"optional hybrid fallback {host}"
                        )
        else:
            print(
                "SKIP optional hybrid fallback (TUN support not already available)",
                flush=True,
            )
    return "dual-stack eBPF UDP socket delivery, reload and cleanup"


def socket_main(description, run, *, timeout=60, profiles=SOCKET_PROFILES):
    def timed_out(_signum, _frame):
        raise BenchmarkError(f"socket fixture exceeded {timeout} seconds")

    parser = argparse.ArgumentParser(
        description=description, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--run", action="store_true", help="opt in to the privileged test"
    )
    parser.add_argument(
        "--bin", type=Path, help="absolute path to a trusted xudao executable"
    )
    parser.add_argument("--profile", choices=profiles, default="no-plan")
    args = parser.parse_args()
    if not args.run:
        print("SKIP: pass --run to opt in to the privileged test", file=sys.stderr)
        return 77
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, interrupt)
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(timeout)
    try:
        result = run(args)
    except (
        BenchmarkError,
        Skip,
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        AssertionError,
        KeyboardInterrupt,
    ) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    print(f"PASS: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(socket_main(__doc__, run, profiles=(*SOCKET_PROFILES, "gso")))
