#!/usr/bin/env python3
"""Opt-in Linux eBPF datapath benchmark. See docs/ebpf-benchmarks.md."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from itertools import cycle, permutations
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

# The harness can be run from a read-only checkout and leaves no caches.
sys.dont_write_bytecode = True

from ebpf_bench_traffic import (
    DIRECT4, DIRECT6, PROXY4, PROXY6, SOCKS_IP, SOCKS_PORT, UDP_PORT, TCP_PORT,
    TRANSPORT4, TRANSPORT6,
    peer_key, peer_snapshot, udp_sustained,
)
from ebpf_map import state_generation, stats_total

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TRAFFIC = HERE / "ebpf_bench_traffic.py"
CPU_ROOT = Path("/sys/devices/system/cpu")
NODE_ROOT = Path("/sys/devices/system/node")
LAN = "bench-lan"
WAN = "bench-wan"
TUN = "xdbench0"
MTU = 1500
CLIENT4 = "10.99.0.2"
CLIENT6 = "2001:db8:1::2"
ROUTER_WAN4 = "10.98.0.1"
ROUTER_WAN6 = "fd00:98::1"
TOOLS = ("ip", "tc", "nft", "bpftool", "ethtool", "unshare", "nsenter", "sysctl", "taskset")
ENV = dict(os.environ, LC_ALL="C", RUST_LOG="info", TOKIO_WORKER_THREADS="1")
STAT_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq",
               "steal", "guest", "guest_nice")
BUSY_STAT_FIELDS = ("user", "nice", "system", "irq", "softirq")
REQUIRED_STAT_FIELDS = STAT_FIELDS.index("steal") + 1
ROUTER_CPU_METRICS = ("busy_seconds", "seconds_per_completion",
                      "microseconds_per_completion", "cpu_seconds_per_gbit")
ROUTER_CPU_SUMMARY_METRICS = {
    key: "router_cpu_seconds_per_gbit" if key == "cpu_seconds_per_gbit"
    else f"router_cpu_{key}"
    for key in ROUTER_CPU_METRICS
}
TC_STATS = {
    "direct4": 0,
    "direct6": 1,
    "punt_no_rule4": 2,
    "punt_no_rule6": 3,
    "punt_dns": 4,
    "punt_quic": 5,
    "punt_fragment": 6,
    "punt_rule": 11,
    "request": 16,
    "punt_proxy_ineligible": 17,
    "punt_generation": 18,
}
NFT_STATS = {"nft_commit": "xudao eBPF commit", "nft_fallthrough": "xudao eBPF fallthrough"}
OFFLOADS = {
    "generic-receive-offload": "gro",
    "generic-segmentation-offload": "gso",
    "tcp-segmentation-offload": "tso",
    "rx-udp-gro-forwarding": "rx-udp-gro-forwarding",
    "tx-udp-segmentation": "tx-udp-segmentation",
}
PENDING = [
    "PMU router hardware cycles per delivered UDP datagram (--router-cpu busy CPU sampling is coarser)",
    "syscalls and userspace packet copies",
    "TCP bulk and concurrent connection capacity",
    "concurrent mixed traffic, DNS and reload-load performance",
    "fixed-host repeatability, capture benefit and the 5% regression decision",
]
EBPF_UNAVAILABLE = {
    "kernel": "the running kernel does not meet the eBPF baseline",
    "btf": "kernel BTF is unavailable",
    "cap": "the loader lacks eBPF capabilities",
    "object": "the binary has no embedded eBPF object",
    "unsupported": "the binary lacks the eBPF Cargo feature",
}
LINK_LOCAL = ipaddress.IPv6Network("fe80::/64")

CONFIG = f"""mode: rule
log-level: info
allow-lan: true
mixed-port: 17890
tun:
  enable: true
  device: {TUN}
  mtu: {MTU}
proxies:
  - name: BENCH-SOCKS
    type: socks5
    server: {SOCKS_IP}
    port: {SOCKS_PORT}
rules:
  - IP-CIDR,198.51.100.0/24,DIRECT
  - IP-CIDR6,2001:db8:2::/64,DIRECT
  - IP-CIDR,203.0.113.0/24,BENCH-SOCKS
  - IP-CIDR6,2001:db8:3::/64,BENCH-SOCKS
"""


class Skip(Exception):
    pass


class BenchmarkError(Exception):
    pass


class InnerLayoutMismatch(BenchmarkError):
    """The attached classifier's active trie has a different layout."""


@dataclass(frozen=True)
class Case:
    name: str
    kind: str
    host: str
    port: int
    size: int
    proxied: bool
    transport_rule: bool = False


def cases_for(sizes):
    for size in sizes:
        yield Case(f"proxy4-udp-{size}", "udp", PROXY4, UDP_PORT, size, True)
        yield Case(f"proxy4-short-{size}", "udp-short", PROXY4, UDP_PORT, size, True)
    for name, kind, host, port, proxied in (
        ("direct4-udp", "udp", DIRECT4, UDP_PORT, False),
        ("direct6-udp", "udp", DIRECT6, UDP_PORT, False),
        ("proxy6-udp", "udp", PROXY6, UDP_PORT, True),
        ("punt-quic-udp", "udp", PROXY4, 443, True),
        ("direct4-tcp", "tcp-short", DIRECT4, TCP_PORT, False),
        ("proxy4-tcp", "tcp-short", PROXY4, TCP_PORT, True),
    ):
        yield Case(name, kind, host, port, 512, proxied)


PORT_CASE = Case("port-direct4-tcp", "tcp-short", TRANSPORT4, UDP_PORT, 512, False,
                 transport_rule=True)


def emit(record, **data):
    print(json.dumps({"record": record, **data}, allow_nan=False), flush=True)


def checked(*command):
    result = subprocess.run(command, env=ENV, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise BenchmarkError(f"{' '.join(map(str, command))}: {result.stderr.strip()}")
    return result.stdout


@contextmanager
def child(command, *, grace=1, **kwargs):
    process = subprocess.Popen(command, env=ENV, text=True, **kwargs)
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


class Netns:
    """Hold an anonymous netns open via a child, without touching /run/netns."""

    def __init__(self, stack):
        self.anchor = stack.enter_context(child(
            ["unshare", "--net", "--", sys.executable, "-c",
             "import signal; print('ready', flush=True); signal.pause()"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ))
        try:
            if read_line(self.anchor, 5) != "ready":
                raise BenchmarkError("network namespace anchor did not become ready")
        except BenchmarkError as error:
            raise Skip(f"cannot create private network namespaces: {error}") from error
        namespace = stack.enter_context(Path(f"/proc/{self.anchor.pid}/ns/net").open("rb"))
        self.path = Path(f"/proc/{os.getpid()}/fd/{namespace.fileno()}")
        if self.path.samefile("/proc/self/ns/net"):
            raise BenchmarkError("network namespace anchor shares the host namespace")

    def at(self, *command):
        if self.anchor.poll() is not None:
            raise BenchmarkError("private network namespace anchor exited")
        return ("nsenter", f"--net={self.path}", "--", *command)

    def run(self, *command):
        return checked(*self.at(*command))

    def read_json(self, *command):
        return json.loads(self.run(*command))


def read_line(process, timeout):
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise BenchmarkError(f"timeout waiting for {process.args[-1]}")
    line = process.stdout.readline()
    if not line:
        # A pipe on stderr is used only by the tiny namespace anchor.
        error = process.stderr.read().strip() if process.stderr is not None else ""
        raise BenchmarkError(f"child exited before reporting readiness or data {error}".rstrip())
    return line.rstrip("\n")


def poll_daemon(process, log):
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        if "xudao is running" in log.read_text():
            return
        time.sleep(0.05)
    raise BenchmarkError("xudao did not become ready")


def private_prerequisites(router):
    try:
        router.run("sysctl", "-n", "net.ipv6.conf.all.forwarding")
        router.run("ip", "link", "add", "probe-veth", "type", "veth", "peer", "name", "probe-peer")
        router.run("ip", "link", "del", "probe-veth")
        router.run("ip", "link", "add", "probe-dummy", "type", "dummy")
        router.run("ip", "link", "del", "probe-dummy")
        router.run("nft", "-c",
                   "add table inet bench_probe; "
                   "add chain inet bench_probe pre { type filter hook prerouting priority mangle; }; "
                   "add rule inet bench_probe pre meta l4proto tcp tproxy ip to :7893 accept")
        router.run("ip", "tuntap", "add", "dev", "tun-check", "mode", "tun")
        router.run("ip", "tuntap", "del", "dev", "tun-check", "mode", "tun")
        router.run("tc", "qdisc", "add", "dev", "lo", "clsact")
        router.run("tc", "qdisc", "del", "dev", "lo", "clsact")
    except BenchmarkError as error:
        raise Skip(f"private network prerequisites unavailable: {error}") from error


def link_features(namespace, name):
    return namespace.run("ethtool", "-k", name).splitlines()[1:]


def fix_offloads(namespace, name):
    available = {}
    for row in link_features(namespace, name):
        feature, sep, value = row.strip().partition(": ")
        if sep:
            available[feature] = value
    changes = [
        argument for feature, flag in OFFLOADS.items()
        if available.get(feature, "off").startswith("on")
        for argument in (flag, "off")
    ]
    if changes:
        namespace.run("ethtool", "-K", name, *changes)
    features = link_features(namespace, name)
    for line in features:
        feature, _, value = line.strip().partition(": ")
        if feature in OFFLOADS and value.startswith("on"):
            raise BenchmarkError(f"{name} offload {feature} is still on")
    return features


def setup_network(router, client, peer, transport_rules=False):
    for namespace in (router, client, peer):
        namespace.run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0",
                      "net.ipv4.conf.default.rp_filter=0", "net.ipv6.conf.all.disable_ipv6=0",
                      "net.ipv6.conf.default.disable_ipv6=0", "net.ipv6.conf.all.accept_dad=0",
                      "net.ipv6.conf.default.accept_dad=0", "net.ipv6.conf.default.addr_gen_mode=1")
        namespace.run("ip", "link", "set", "lo", "up")
    router.run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    for left, right, remote in ((LAN, "bench-client", client), (WAN, "bench-peer", peer)):
        router.run("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        router.run("ip", "link", "set", "dev", right, "netns", str(remote.path))
    links = (
        (router, LAN, "02:00:00:00:01:01", "10.99.0.1/24", "2001:db8:1::1/64"),
        (client, "bench-client", "02:00:00:00:01:02", f"{CLIENT4}/24", f"{CLIENT6}/64"),
        (router, WAN, "02:00:00:00:02:01", f"{ROUTER_WAN4}/24", f"{ROUTER_WAN6}/64"),
        (peer, "bench-peer", "02:00:00:00:02:02", f"{SOCKS_IP}/24", "fd00:98::2/64"),
    )
    offloads = {}
    for namespace, name, mac, v4, v6 in links:
        namespace.run("ip", "link", "set", name, "address", mac, "mtu", str(MTU))
        namespace.run("ip", "link", "set", name, "addrgenmode", "eui64")
        namespace.run("ip", "addr", "add", v4, "dev", name)
        namespace.run("ip", "-6", "addr", "add", v6, "dev", name, "nodad")
        namespace.run("ip", "link", "set", name, "up")
    for namespace, name, *_ in links:
        offloads[name] = fix_offloads(namespace, name)

    targets = (DIRECT4, PROXY4, DIRECT6, PROXY6)
    if transport_rules:
        targets += (TRANSPORT4, TRANSPORT6)
    for target in targets:
        v6 = ":" in target
        family = "-6" if v6 else "-4"
        network = f"{target.rsplit('::', 1)[0]}::/64" if v6 else f"{target.rsplit('.', 1)[0]}.0/24"
        hop, source = ("fd00:98::2", ROUTER_WAN6) if v6 else (SOCKS_IP, ROUTER_WAN4)
        peer.run("ip", family, "addr", "add", f"{target}/{128 if v6 else 32}", "dev", "lo")
        router.run("ip", family, "route", "add", network, "via", hop, "dev", WAN, "src", source)
    client.run("ip", "-4", "route", "add", "default", "via", "10.99.0.1", "dev", "bench-client")
    client.run("ip", "-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "bench-client")
    peer.run("ip", "-4", "route", "add", "10.99.0.0/24", "via", ROUTER_WAN4, "dev", "bench-peer")
    peer.run("ip", "-6", "route", "add", "2001:db8:1::/64", "via", ROUTER_WAN6, "dev", "bench-peer")
    # Satisfy the daemon's default-interface discovery within the private router.
    router.run("ip", "link", "add", "bench-dummy", "type", "dummy")
    router.run("ip", "link", "set", "bench-dummy", "up")
    router.run("ip", "route", "add", "default", "dev", "bench-dummy")
    return offloads


def exe_in(namespace, cpu, *command):
    return namespace.at("taskset", "-c", str(cpu), *command)


def one_record(data):
    if isinstance(data, list) and len(data) == 1:
        return data[0]
    if isinstance(data, dict):
        return data
    raise BenchmarkError(f"expected one object, got {data}")


def ingress_program_ids(filters):
    attached = []
    for item in filters:
        options = item.get("options")
        if item.get("kind") != "bpf" or not options:
            continue  # tc can emit a filter header before the actual instance.
        older = options.get("id")
        newer = options.get("prog", {}).get("id")
        program_id = newer if newer is not None else older
        if (not isinstance(program_id, int) or program_id <= 0
                or (older is not None and newer is not None and older != newer)):
            raise BenchmarkError(f"cannot identify an ingress BPF program from its TC filter: {item}")
        attached.append(program_id)
    return attached


def scoped_maps(router, abi, generation=1, *, interface=LAN):
    filters = router.read_json("tc", "-j", "filter", "show", "dev", interface, "ingress")
    attached = ingress_program_ids(filters)
    if abi == 0:
        if attached:
            raise BenchmarkError("hybrid unexpectedly attached a BPF classifier")
        return {}
    if len(attached) != 1:
        raise BenchmarkError(f"expected a private ingress classifier, found {attached}")
    program = one_record(router.read_json("bpftool", "-j", "prog", "show", "id", str(attached[0])))
    if program.get("name") != "xudao_classify":
        raise BenchmarkError(f"unexpected ingress program {program}")
    maps = {}
    for map_id in program.get("map_ids", []):
        mapping = one_record(router.read_json("bpftool", "-j", "map", "show", "id", str(map_id)))
        maps[mapping["name"]] = mapping
    state, stats = maps["XUDAO_STATE"], maps["XUDAO_STATS"]
    fields = ("type", "bytes_key", "bytes_value", "max_entries")
    state_layout = ("array", 4, 16 if abi == 1 else 4, 1)
    stats_layout = ("percpu_array", 4, 8, 16 if abi == 1 else 19)
    if (tuple(state[field] for field in fields) != state_layout
            or tuple(stats[field] for field in fields) != stats_layout):
        raise BenchmarkError(f"classifier {attached[0]} has unexpected ABI {abi} map layouts")
    scoped = {"program": attached[0], "state": state["id"], "stats": stats["id"]}
    active = active_state(router, scoped, abi, generation)
    key = [f"{byte:02x}" for byte in (active & 1).to_bytes(4, sys.byteorder)]
    for family, key_width in ((4, 8), (6, 20)):
        outer = maps[f"XUDAO_RULES_V{family}"]
        if tuple(outer[field] for field in fields) != ("array_of_maps", 4, 4, 2):
            raise BenchmarkError(f"invalid IPv{family} generation map: {outer}")
        entry = one_record(router.read_json(
            "bpftool", "-j", "map", "lookup", "id", str(outer["id"]), "key", "hex", *key
        ))
        inner_id = entry.get("inner_map_id")
        if inner_id is None:  # Older bpftool emits only the native map ID bytes.
            inner_id = int.from_bytes(bytes(int(byte, 16) for byte in entry["value"]), sys.byteorder)
        inner = one_record(router.read_json("bpftool", "-j", "map", "show", "id", str(inner_id)))
        layout = (inner["type"], inner["bytes_key"], inner["bytes_value"])
        expected = ("lpm_trie", key_width, {1: 8, 2: 12, 3: 16}[abi])
        if layout != expected:
            raise InnerLayoutMismatch(
                f"classifier {attached[0]} active IPv{family} inner map has layout "
                f"{layout}, expected ABI {abi} {expected}"
            )
        scoped[f"rules_v{family}"] = inner_id
    return scoped


def map_dump(router, map_id):
    return router.read_json("bpftool", "-j", "map", "dump", "id", str(map_id))


def publication(router, maps, abi):
    entries = map_dump(router, maps["state"])
    if abi >= 2:
        return state_generation(entries)
    entry = entries[0]
    state = entry.get("formatted", {}).get("value")
    if isinstance(state, dict):
        version, enabled, generation = (state[key] for key in ("abi_version", "enabled", "active_gen"))
    else:
        data = bytes(int(value, 16) for value in entry["value"])
        version, enabled, generation = (
            int.from_bytes(data[offset:offset + 4], "little") for offset in (0, 4, 8)
        )
    if (version, enabled) != (1, 1) or generation not in (0, 1):
        raise BenchmarkError("ABI 1 classifier is inactive or incompatible")
    return generation


def active_state(router, maps, abi, generation=1):
    active = publication(router, maps, abi)
    if abi >= 2 and active != generation:
        raise BenchmarkError(f"ABI {abi} generation is {active}, expected {generation}")
    return active


def nft_stats(entries, abi):
    counters = dict.fromkeys(NFT_STATS, 0)
    comments = {}
    for entry in entries:
        rule = entry.get("rule", {})
        if rule.get("chain") == "ebpf_udp4":
            comment = rule.get("comment")
            if comment in comments:
                raise BenchmarkError(f"duplicate nftables request rule {comment}")
            comments[comment] = rule.get("expr", [])
    if abi < 2:
        if comments:
            raise BenchmarkError(f"ABI {abi} unexpectedly has an nftables request chain")
        return counters
    for name, comment in NFT_STATS.items():
        values = [part["counter"]["packets"] for part in comments.get(comment, []) if "counter" in part]
        if len(values) != 1:
            raise BenchmarkError(f"ABI {abi} is missing the nftables counter {comment}")
        counters[name] = values[0]
    return counters


def snapshot(router, maps, abi, control, generation=1):
    tc = dict.fromkeys(TC_STATS, 0)
    if maps:
        active_state(router, maps, abi, generation)
        stats = map_dump(router, maps["stats"])
        tc.update({
            name: stats_total(stats, index)
            for name, index in TC_STATS.items() if abi >= 2 or index < 16
        })
    nft = nft_stats(router.read_json("nft", "-j", "list", "table", "inet", "xudao")["nftables"], abi)
    link = router.read_json("ip", "-j", "-s", "link", "show", "dev", TUN)[0]
    tun = link.get("stats64") or link["stats"]
    return dict(tc, **nft, tun_rx=tun["rx"]["packets"], tun_tx=tun["tx"]["packets"],
                tun_rx_dropped=tun["rx"]["dropped"], tun_tx_dropped=tun["tx"]["dropped"],
                **peer_snapshot(control))


def counter_delta(before, after):
    delta = {key: after.get(key, 0) - before.get(key, 0) for key in before.keys() | after.keys()}
    if min(delta.values(), default=0) < 0:
        raise BenchmarkError("a path counter reset during measurement")
    return dict(sorted(delta.items()))


def validate_path(case, abi, result, delta):
    sent, delivered = result["sent"], result["completed"]
    udp = case.kind != "tcp-short"
    v6 = ":" in case.host
    kernel_direct = abi and not case.proxied and (not case.transport_rule or abi == 3)
    wants_request = abi >= 2 and udp and case.proxied and not v6 and case.port != 443
    expected_tc = None
    if abi:
        if case.port == 443:
            expected_tc = "punt_quic"
        elif kernel_direct:
            expected_tc = "direct6" if v6 else "direct4"
        elif case.transport_rule:
            expected_tc = "punt_no_rule4"
        elif abi >= 2 and not v6:
            expected_tc = "request" if udp else "punt_proxy_ineligible"
        else:
            expected_tc = "punt_rule"

    def require(condition, message):
        if not condition:
            raise BenchmarkError(f"{case.name}: {message}; traffic={result}; deltas={delta}")

    def only_peer(kind, key=None):
        observed = delta.get(key, 0)
        others = sum(value for name, value in delta.items() if name.startswith(kind) and name != key)
        require(others == 0, f"unexpected {kind} peer traffic")
        return observed

    require(0 < delivered <= sent and result["duplicate_replies"] == 0
            and result["late_warmup_replies"] == 0, "missing, duplicate, or late replies")
    if expected_tc:
        require(delta[expected_tc] >= delivered, f"missing TC evidence for {expected_tc}")
    require(all(delta[name] == 0 for name in TC_STATS if name != expected_tc),
            "unexpected TC decision")
    if wants_request:
        require(delivered <= delta["request"] == delta["nft_commit"] <= sent,
                "TC requests did not commit one-to-one to the TUN route")
    else:
        require(delta["nft_commit"] == 0, "unexpected nftables request commit")
    require(delta["nft_fallthrough"] == 0, "unexpected nftables request fallthrough")

    expects_tun = udp and not kernel_direct
    if expects_tun:
        require(all(delivered <= delta[key] <= sent for key in ("tun_tx", "tun_rx")),
                "TUN counters do not match relayed datagrams")
        if wants_request:
            require(delta["tun_tx"] <= delta["nft_commit"], "TUN transmitted uncommitted datagrams")
    else:
        require(all(delta[key] == 0 for key in ("tun_tx", "tun_rx", "tun_tx_dropped", "tun_rx_dropped")),
                "unexpected TUN traffic")

    transport = "udp" if udp else "tcp"
    if case.proxied:
        hits = only_peer("socks_", peer_key(f"socks_{transport}", case.host, case.port))
        # A SOCKS CONNECT may precede a failed application send on a TCP loss.
        require(delivered <= hits <= (sent if udp else result["attempted"]),
                "missing or duplicate SOCKS traffic for the original target")
        only_peer("wan_")
    else:
        only_peer("socks_")
        source = (CLIENT6 if v6 else CLIENT4) if kernel_direct else (ROUTER_WAN6 if v6 else ROUTER_WAN4)
        hits = only_peer("wan_", peer_key(f"wan_{transport}", case.host, case.port, source))
        require(delivered <= hits <= (sent if udp else result["attempted"]),
                "missing or duplicate WAN traffic from the expected source")


def setup_snapshot(router, client, peer, offloads):
    routes = {}
    for name, namespace in (("router", router), ("client", client), ("peer", peer)):
        routes[name] = {
            f"{family}_{kind}": namespace.read_json(
                "ip", "-j", "-Numeric", family, kind, "show", *extra
            )
            for family in ("-4", "-6") for kind, extra in (("rule", ()), ("route", ("table", "all")))
        }
    offloads[TUN] = link_features(router, TUN)
    return {"routes": routes, "offloads": offloads}


def validate_setup(router, snapshot):
    routes = snapshot["routes"]
    for family in ("-4", "-6"):
        rule = routes["router"][f"{family}_rule"]
        route = routes["router"][f"{family}_route"]
        if not (any(item.get("fwmark") == "0x2" and str(item.get("table")) == "2024" for item in rule)
                and any(item.get("dev") == TUN and str(item.get("table")) == "2024" for item in route)):
            raise BenchmarkError(f"missing {family} hybrid TUN policy route")
    if router.read_json("ip", "-j", "link", "show", "dev", TUN)[0]["mtu"] != MTU:
        raise BenchmarkError("TUN MTU differs from the veth MTU")


def forwarding_topology(snapshot):
    """Keep all route and rule attributes except fixture-local identities and ownership tags."""
    routes = {}
    for namespace, tables in snapshot["routes"].items():
        routes[namespace] = {}
        for kind, entries in tables.items():
            normalized = []
            for entry in entries:
                row = entry.copy()
                if namespace == "router":
                    table = str(row.get("table"))
                    xudao_route = kind.endswith("_route") and (
                        (table == "2023" and row.get("dev") == "lo")
                        or (table == "2024" and row.get("dev") == TUN)
                    )
                    xudao_rule = kind.endswith("_rule") and (
                        (table == "2023" and row.get("priority") == 100 and row.get("fwmark") == "0x1")
                        or (table == "2024" and row.get("priority") == 110 and row.get("fwmark") == "0x2")
                    )
                    if (xudao_route or xudao_rule) and str(row.get("protocol")) == "242":
                        del row["protocol"]
                    if (kind == "-6_route" and table in ("255", "local")
                            and str(row.get("type")) in ("2", "local")
                            and row.get("dev") in ("bench-dummy", TUN)):
                        destination = ipaddress.IPv6Network(row["dst"])
                        if destination.prefixlen == 128 and destination.subnet_of(LINK_LOCAL):
                            address = str(destination.network_address)
                            row["dst"] = "fe80::/128"
                            if row.get("prefsrc") == address:
                                row["prefsrc"] = "fe80::"
                normalized.append(row)
            if kind.endswith("_route"):
                normalized.sort(key=lambda row: json.dumps(row, sort_keys=True))
            routes[namespace][kind] = normalized
    return {"routes": routes, "offloads": snapshot["offloads"]}


def daemon_ticks(pid):
    # /proc/PID/stat fields 14 and 15 follow the parenthesized comm field,
    # which can itself contain spaces and closing parentheses.
    _, separator, fields = Path(f"/proc/{pid}/stat").read_text().rpartition(") ")
    fields = fields.split()
    if not separator or len(fields) < 13:
        raise BenchmarkError(f"cannot read CPU ticks for daemon PID {pid}")
    return int(fields[11]), int(fields[12])


def daemon_cpu(pid, before, after, ticks_per_second, completed):
    user, system = (end - start for start, end in zip(before, after))
    if min(user, system) < 0:
        raise BenchmarkError("daemon CPU ticks reset during measurement")
    seconds = (user + system) / ticks_per_second
    return {
        "pid": pid,
        "user_ticks": user,
        "system_ticks": system,
        "user_seconds": user / ticks_per_second,
        "system_seconds": system / ticks_per_second,
        "total_seconds": seconds,
        "microseconds_per_completion": seconds * 1e6 / completed,
    }


def parse_cpu_stat(text, cpu):
    """Parse one CPU's /proc/stat counters as named integer ticks."""
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] == f"cpu{cpu}":
            values = [int(value) for value in fields[1:]]
            if len(values) < REQUIRED_STAT_FIELDS:
                raise BenchmarkError(
                    f"/proc/stat CPU {cpu} has {len(values)} columns; "
                    f"at least {REQUIRED_STAT_FIELDS} are required")
            # Older kernels may omit the guest fields; they are not used.
            values += [0] * (len(STAT_FIELDS) - len(values))
            return dict(zip(STAT_FIELDS, values))
    raise BenchmarkError(f"/proc/stat does not report CPU {cpu}")


def cpu_stat(cpu):
    return parse_cpu_stat(Path("/proc/stat").read_text(), cpu)


def busy_ticks(sample):
    """Count CPU work ticks without idle, iowait, steal, or guest double count."""
    return sum(sample[field] for field in BUSY_STAT_FIELDS)


def router_cpu_cost(cpu, before, after, ticks_per_second, completed, size):
    """Charge the whole assigned CPU's busy time to the verified replies."""
    delta = {field: after[field] - before[field] for field in STAT_FIELDS}
    for field in BUSY_STAT_FIELDS:
        if delta[field] < 0:
            raise BenchmarkError(f"router CPU {field} counter reset during measurement")
    if completed <= 0:
        raise BenchmarkError("router CPU cost requires a completed request")
    ticks = busy_ticks(delta)
    seconds = ticks / ticks_per_second
    payload_bits = completed * size * 8
    return {
        "cpu": cpu,
        "busy_ticks": ticks,
        "busy_seconds": seconds,
        "steal_ticks": delta["steal"],
        "tick_seconds": 1 / ticks_per_second,
        "seconds_per_completion": seconds / completed,
        "microseconds_per_completion": seconds * 1e6 / completed,
        "verified_one_way_payload_bits": payload_bits,
        "cpu_seconds_per_gbit": seconds * 1e9 / payload_bits if payload_bits else None,
    }


def run_case(case, args, client, router, daemon, maps, abi, control, stack):
    process = stack.enter_context(child(
        exe_in(client, args.cpus[0], sys.executable, "-B", str(TRAFFIC),
               "client", case.kind, case.host, str(case.port), str(case.size),
               str(args.seconds), str(args.warmup), str(args.pps), str(args.short_requests),
               str(args.drain), str(args.timeout)),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ))
    warm = json.loads(read_line(process, max(args.warmup + args.drain, 8 * args.timeout) + 10))
    if warm["completed"] == 0 or warm["duplicate_replies"]:
        raise BenchmarkError(f"{case.name}: invalid warmup {warm}")
    before = snapshot(router, maps, abi, control)
    cpu_before = daemon_ticks(daemon.pid)
    router_before = cpu_stat(args.cpus[1]) if args.router_cpu else None
    process.stdin.write("measure\n")
    process.stdin.flush()
    result = json.loads(read_line(
        process, max(args.seconds + args.drain, args.short_requests * args.timeout * 2) + 10
    ))
    cpu_after = daemon_ticks(daemon.pid)
    router_after = cpu_stat(args.cpus[1]) if args.router_cpu else None
    if process.wait(5):
        raise BenchmarkError(f"{case.name}: traffic client failed")
    delta = counter_delta(before, snapshot(router, maps, abi, control))
    validate_path(case, abi, result, delta)
    sample = {"case": case.name, "traffic": result, "warmup": warm, "path_delta": delta,
              "daemon_cpu": daemon_cpu(daemon.pid, cpu_before, cpu_after,
                                       args.clock_ticks_per_second, result["completed"])}
    if args.router_cpu:
        sample["router_cpu"] = router_cpu_cost(
            args.cpus[1], router_before, router_after, args.clock_ticks_per_second,
            result["completed"], case.size)
    return sample


def config_for(abi, tail=("MATCH,DIRECT",)):
    enabled = str(bool(abi)).lower()
    rules = "".join(f"  - {rule}\n" for rule in tail)
    return CONFIG + rules + f"""
ebpf:
  enable: {enabled}
  require: {enabled}
  interfaces: [{LAN}]
"""


def ebpf_unavailable(log):
    match = re.search(r"\bebpf\.unavailable\.(kernel|btf|cap|object|unsupported)\b", log)
    if match:
        return EBPF_UNAVAILABLE[match[1]]
    for text, key in (
        ("compiled without the `ebpf` cargo feature", "unsupported"),
        ("no embedded eBPF object", "object"),
        ("CAP_BPF and CAP_NET_ADMIN are required", "cap"),
    ):
        if text in log:
            return EBPF_UNAVAILABLE[key]
    return None


@dataclass
class Fixture:
    router: Netns
    client: Netns
    peer: Netns
    daemon: subprocess.Popen
    config: Path
    log: Path
    control: Path
    offloads: dict


@contextmanager
def fixture(args, mode, binary, abi, config_text, transport_rules=False):
    with tempfile.TemporaryDirectory(prefix="xdbench-") as directory, ExitStack() as stack:
        scratch = Path(directory)
        router, client, peer = (Netns(stack) for _ in range(3))
        private_prerequisites(router)
        offloads = setup_network(router, client, peer, transport_rules)
        control = scratch / "peer.sock"
        options = ("transport-rules",) if transport_rules else ()
        daemon_peer = stack.enter_context(child(
            exe_in(peer, args.cpus[2], sys.executable, "-B", str(TRAFFIC), "peer", str(control),
                   *options),
            stdout=subprocess.PIPE,
        ))
        if read_line(daemon_peer, 8) != str(SOCKS_PORT):
            raise BenchmarkError("benchmark peer did not start on the expected port")

        config = scratch / "xudao.yaml"
        config.write_text(config_text)
        log = scratch / "daemon.log"
        with log.open("w") as output:
            daemon = stack.enter_context(child(
                exe_in(router, args.cpus[1], str(binary), "run", "-f", str(config)),
                stdout=output, stderr=subprocess.STDOUT, grace=10,
            ))
        try:
            try:
                poll_daemon(daemon, log)
            except BenchmarkError:
                missing = ebpf_unavailable(log.read_text()) if abi else None
                if missing:
                    raise Skip(f"{mode}: {missing}") from None
                raise
            if not Path(f"/proc/{daemon.pid}/exe").samefile(binary):
                raise BenchmarkError(f"PID {daemon.pid} is not the selected xudao daemon")
            yield Fixture(router, client, peer, daemon, config, log, control, offloads)
        except (Skip, BenchmarkError, OSError, subprocess.SubprocessError, KeyError, SystemExit):
            print(f"{mode} xudao log:\n{log.read_text()[-8192:]}", file=sys.stderr)
            raise


def benchmark_config(abi, transport_rules):
    if transport_rules:
        return config_for(abi, (f"DST-PORT,{UDP_PORT},DIRECT", "MATCH,DIRECT"))
    return config_for(abi)


def run_trial(args, selected_cases, mode, binary, abi, iteration, reference):
    print(f"iteration {iteration} {mode}", file=sys.stderr, flush=True)
    transport_rules = any(case.transport_rule for case in selected_cases)
    config = benchmark_config(abi, transport_rules)
    with fixture(args, mode, binary, abi, config, transport_rules) as trial:
        setup = setup_snapshot(trial.router, trial.client, trial.peer, trial.offloads)
        emit("topology", mode=mode, iteration=iteration, abi=abi, **setup)
        validate_setup(trial.router, setup)
        maps = scoped_maps(trial.router, abi)
        forwarding = forwarding_topology(setup)
        if reference is not None and forwarding != reference:
            changes = {key: value for key, value in forwarding.items() if value != reference[key]}
            raise BenchmarkError(f"{mode} routes or offloads differ from the first trial: {changes}")
        samples = []
        for case in selected_cases:
            with ExitStack() as sample_stack:
                sample = run_case(case, args, trial.client, trial.router, trial.daemon, maps, abi,
                                  trial.control, sample_stack)
            if trial.daemon.poll() is not None:
                raise BenchmarkError("xudao exited during a trial")
            sample.update(mode=mode, iteration=iteration, abi=abi, ids=maps)
            emit("sample", **sample)
            samples.append(sample)
        return samples, forwarding


def distribution(values):
    finite = [value for value in values if value is not None]
    if not finite:
        return None
    median = statistics.median(finite)
    return {"median": median, "mad": statistics.median(abs(value - median) for value in finite),
            "min": min(finite), "max": max(finite)}


def paired_changes(trials, baseline, metrics):
    changes = {}
    for metric in metrics:
        deltas = []
        for iteration, trial in trials.items():
            original = baseline[iteration][metric]
            observed = trial[metric]
            if observed is not None and original is not None:
                if metric == "loss_percent":
                    deltas.append(observed - original)
                elif original > 0:
                    deltas.append(100 * (observed / original - 1))
        changes[metric] = distribution(deltas)
    return changes


def summarize(samples, modes, selected_cases, router_cpu=False):
    traffic_metrics = ("offered_per_s", "delivered_per_s", "reply_payload_mbit_s", "loss_percent",
                       "latency_p50_us", "latency_p99_us")
    cpu_metrics = ("user_seconds", "system_seconds", "total_seconds", "microseconds_per_completion")
    metrics = [*traffic_metrics, *(f"daemon_cpu_{key}" for key in cpu_metrics)]
    if router_cpu:
        metrics += list(ROUTER_CPU_SUMMARY_METRICS.values())
    for case in selected_cases:
        by_mode = {mode: {} for mode, _, _ in modes}
        for sample in samples:
            if sample["case"] == case.name:
                values = {key: sample["traffic"][key] for key in traffic_metrics}
                values.update({f"daemon_cpu_{key}": sample["daemon_cpu"][key] for key in cpu_metrics})
                if router_cpu:
                    values.update({ROUTER_CPU_SUMMARY_METRICS[key]: sample["router_cpu"][key]
                                   for key in ROUTER_CPU_METRICS})
                by_mode[sample["mode"]][sample["iteration"]] = values
        for mode, _, _ in modes:
            trials = by_mode[mode]
            spread = {metric: distribution([trial[metric] for trial in trials.values()]) for metric in metrics}
            baselines = [] if mode == "hybrid" else ["hybrid"]
            if mode == "candidate":
                baselines.extend(name for name in ("abi1", "abi2") if name in by_mode)
            relative = {name: paired_changes(trials, by_mode[name], metrics) for name in baselines}
            emit("summary", mode=mode, case=case.name, samples=len(trials), metrics=spread,
                 paired_change_by_baseline=relative)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_cpu_list(text):
    try:
        cpus = set()
        for item in text.strip().split(","):
            if not item:
                continue
            if "-" in item:
                first, last = item.split("-", 1)
                cpus.update(range(int(first), int(last) + 1))
            else:
                cpus.add(int(item))
        return cpus
    except ValueError:
        return None


def cpu_topology(affinity):
    cores = {}
    for cpu in affinity:
        topology = CPU_ROOT / f"cpu{cpu}" / "topology"
        try:
            siblings = parse_cpu_list((topology / "thread_siblings_list").read_text())
        except OSError:
            siblings = None
        if siblings:
            cores[cpu] = frozenset(siblings)
            continue
        try:
            package = int((topology / "physical_package_id").read_text())
            core = int((topology / "core_id").read_text())
        except (OSError, ValueError):
            return None
        cores[cpu] = (package, core)
    nodes = {}
    available = set(affinity)
    paths = sorted(NODE_ROOT.glob("node[0-9]*/cpulist"))
    if not paths:
        return cores, {cpu: 0 for cpu in affinity}
    for path in paths:
        try:
            node = int(path.parent.name[4:])
            cpus = parse_cpu_list(path.read_text())
        except (OSError, ValueError):
            return None
        if cpus is None:
            return None
        for cpu in cpus & available:
            nodes[cpu] = node
    if not available.issubset(nodes):
        return None
    return cores, nodes


def choose_router_cpus(affinity, cores, nodes):
    if len(affinity) <= 3:
        return (affinity[:3], False, False,
                "only three or fewer logical CPUs are available")
    by_core = {}
    for cpu in affinity:
        by_core.setdefault(cores[cpu], []).append(cpu)
    representatives = [min(cpus) for cpus in by_core.values()]
    by_node = {}
    for cpu in representatives:
        by_node.setdefault(nodes[cpu], []).append(cpu)
    same_node = [sorted(cpus) for cpus in by_node.values() if len(cpus) >= 3]
    if same_node:
        return max(same_node, key=len)[:3], True, True, None
    if len(representatives) >= 3:
        return (sorted(representatives)[:3], True, False,
                "physical cores span multiple NUMA nodes")
    return (affinity[:3], False, False,
            "fewer than three distinct physical cores are available")


def select_router_cpus(affinity):
    if len(affinity) <= 3:
        return choose_router_cpus(affinity, {}, {})
    topology = cpu_topology(affinity)
    if topology is None:
        return (affinity[:3], False, False, "CPU topology is unavailable")
    return choose_router_cpus(affinity, *topology)


def available(args):
    if not args.run:
        raise Skip("pass --run to opt in to the privileged benchmark")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise Skip("run on Linux with root and network namespace privileges")
    release = platform.release()
    version = re.match(r"(\d+)\.(\d+)", release)
    if version is None or tuple(map(int, version.groups())) < (6, 18):
        raise Skip(f"Linux 6.18 or newer is required, found {release}")
    status = Path("/proc/self/status").read_text()
    capabilities = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", status, re.MULTILINE)
    needed = (1 << 12) | (1 << 21)  # CAP_NET_ADMIN and CAP_SYS_ADMIN for netns creation.
    if capabilities is None or int(capabilities[1], 16) & needed != needed:
        raise Skip("CAP_NET_ADMIN and CAP_SYS_ADMIN are required for private network namespaces")
    for command in TOOLS:
        if shutil.which(command) is None:
            raise Skip(f"{command} is required")
    for path in ("/sys/kernel/btf/vmlinux", "/dev/net/tun"):
        if not os.access(path, os.R_OK):
            raise Skip(f"{path} is required")
    for binary in (args.bin, args.abi1_bin, args.abi2_bin):
        if binary is not None and (not binary.is_file() or not os.access(binary, os.X_OK)):
            raise Skip(f"executable xudao binary required at {binary}")
    available_cpus = sorted(os.sched_getaffinity(0))
    if args.cpus is None:
        if len(available_cpus) < 3:
            raise Skip("three available CPUs are needed for client, router and peer pinning")
        if getattr(args, "router_cpu", False):
            cpus, physical, same_numa, reason = select_router_cpus(available_cpus)
            args.cpus = cpus
            args.cpu_selection = {"source": "auto", "physical_cores": physical,
                                  "same_numa": same_numa}
            if reason:
                args.cpu_selection["reason"] = reason
            if not physical:
                print(f"warning: router CPU auto-selection could not verify independent "
                      f"physical cores because {reason}. Using CPUs {cpus}", file=sys.stderr)
        else:
            args.cpus = available_cpus[:3]
            args.cpu_selection = {"source": "default"}
    else:
        args.cpu_selection = {"source": "explicit"}
    if len(set(args.cpus)) != 3 or not set(args.cpus).issubset(available_cpus):
        raise BenchmarkError(f"--cpus must select three distinct allowed CPUs from {available_cpus}")


def detect_candidate_abi(router):
    # ABI 2 and 3 publish the same state word. Verify both active tries before
    # labeling a binary, including the ABI 2 binaries used by the original CLI.
    try:
        scoped_maps(router, 3)
    except InnerLayoutMismatch:
        scoped_maps(router, 2)
        return 2
    return 3


def benchmark(args, selected_cases):
    available(args)
    if args.candidate_abi is None:
        with fixture(args, "ABI detection", args.bin, 3, config_for(3)) as trial:
            args.candidate_abi = detect_candidate_abi(trial.router)
    args.clock_ticks_per_second = os.sysconf("SC_CLK_TCK")
    modes = [("hybrid", args.bin, 0), ("candidate", args.bin, args.candidate_abi)]
    if args.abi2_bin is not None:
        modes.insert(1, ("abi2", args.abi2_bin, 2))
    if args.abi1_bin is not None:
        modes.insert(1, ("abi1", args.abi1_bin, 1))
    pending = list(PENDING)
    if args.abi1_bin is None:
        pending.insert(0, "comparison with a live ABI 1 binary")
    orders = list(permutations(modes))
    # Adjacent trials reverse direction. A complete three-mode cycle puts each
    # mode in every position twice and exercises all six orders.
    if len(modes) == 3:
        orders = [orders[index] for index in (0, 5, 3, 2, 4, 1)]
    schedule = [(index, order) for index, order in zip(range(1, args.iterations + 1), cycle(orders))]
    candidate_hash = file_hash(args.bin)
    hashes = {mode: candidate_hash if binary == args.bin else file_hash(binary)
              for mode, binary, _ in modes}
    tools = {name: checked(name, flag).strip() for name, flag in (
        ("ip", "-Version"), ("tc", "-Version"), ("nft", "--version"), ("ethtool", "--version"),
        ("bpftool", "version"), ("unshare", "--version"),
    )}
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = re.search(r"^(?:model name|Hardware)\s*:\s*(.+)$", cpuinfo, re.MULTILINE)
    transport_rules = any(case.transport_rule for case in selected_cases)
    router_cpu = {"enabled": args.router_cpu, "cpu": args.cpus[1]}
    if args.router_cpu:
        router_cpu.update(
            source="/proc/stat",
            tick_seconds=1 / args.clock_ticks_per_second,
            accounting="whole assigned CPU including other tasks, interrupts and softirq; "
                       "tick-quantized, not PMU hardware cycles",
        )
    emit("metadata", schema=3, kernel=platform.release(), architecture=platform.machine(),
         cpu_model=model[1] if model else None, python=platform.python_version(),
         cpus=dict(zip(("client", "router", "peer"), args.cpus)), mtu=MTU, tools=tools,
         cpu_selection=args.cpu_selection,
         clock_ticks_per_second=args.clock_ticks_per_second,
         binaries={mode: {"path": str(binary), "sha256": hashes[mode], "abi": abi}
                   for mode, binary, abi in modes},
         xudao_config={mode: benchmark_config(abi, transport_rules) for mode, _, abi in modes},
         tokio_worker_threads=1, cases=[asdict(case) for case in selected_cases],
         settings={name: getattr(args, name) for name in
                   ("seconds", "warmup", "pps", "short_requests", "drain", "timeout")},
         router_cpu=router_cpu,
         trial_order=[[mode for mode, _, _ in order] for _, order in schedule], pending=pending)
    reference = None
    samples = []
    for index, order in schedule:
        for mode, binary, abi in order:
            measured, reference = run_trial(args, selected_cases, mode, binary, abi, index, reference)
            samples.extend(measured)
    summarize(samples, modes, selected_cases, args.router_cpu)
    emit("complete", samples=len(samples), pending=pending)


def smoke_loopback():
    """Exercise the peer and each traffic mode when IPv4 binds are allowed."""
    with tempfile.TemporaryDirectory(prefix="xdbench-smoke-") as directory, ExitStack() as stack:
        control = Path(directory) / "peer.sock"
        mock = stack.enter_context(child(
            [sys.executable, "-B", str(TRAFFIC), "socks", str(control), "127.0.0.1", "0"],
            stdout=subprocess.PIPE,
        ))
        port = int(read_line(mock, 5))
        with socket.create_connection(("127.0.0.1", port), 5) as stream, stream.makefile("rb") as reply:
            stream.sendall(b"\x05\x01\x00")
            if reply.read(2) != b"\x05\x00":
                raise BenchmarkError("smoke SOCKS authentication failed")
            stream.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)
            bound = reply.read(10)
            if len(bound) != 10 or bound[:4] != b"\x05\x00\x00\x01":
                raise BenchmarkError("smoke SOCKS associate failed")
            udp_port = int.from_bytes(bound[-2:], "big")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5)
                packet = b"\0\0\0\x01" + socket.inet_aton(PROXY4) + UDP_PORT.to_bytes(2, "big") + b"smoke"
                udp.sendto(packet, ("127.0.0.1", udp_port))
                if udp.recv(65535) != packet:
                    raise BenchmarkError("smoke SOCKS UDP echo failed")
        socks_hits = peer_snapshot(control)
        if socks_hits != {peer_key("socks_udp", PROXY4, UDP_PORT): 1}:
            raise BenchmarkError(f"smoke SOCKS target evidence mismatch: {socks_hits}")

        server = stack.enter_context(child(
            [sys.executable, "-B", str(TRAFFIC), "loopback-echo"], stdout=subprocess.PIPE,
        ))
        udp_port, tcp_port = map(int, read_line(server, 5).split())
        for kind, port in (("udp", udp_port), ("udp-short", udp_port), ("tcp-short", tcp_port)):
            client = stack.enter_context(child(
                [sys.executable, "-B", str(TRAFFIC), "client", kind, "127.0.0.1",
                 str(port), "64", "0.12", "0.08", "200", "8", "0.05", "0.5"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            ))
            warmup = json.loads(read_line(client, 5))
            client.stdin.write("measure\n")
            client.stdin.flush()
            result = json.loads(read_line(client, 5))
            if (client.wait(5) or warmup["completed"] == 0 or result["completed"] < 8
                    or result["loss_percent"] or result["latency_p99_us"] is None):
                raise BenchmarkError(f"smoke {kind} workload failed: {result}")


def smoke_map_layouts():
    class MockRouter:
        def __init__(self, abi):
            state_size = 16 if abi == 1 else 4
            value_size = {1: 8, 2: 12, 3: 16}[abi]
            self.maps = {
                41: {"name": "XUDAO_STATE", "type": "array", "bytes_key": 4,
                     "bytes_value": state_size, "max_entries": 1},
                42: {"name": "XUDAO_STATS", "type": "percpu_array", "bytes_key": 4,
                     "bytes_value": 8, "max_entries": 16 if abi == 1 else 19},
                43: {"name": "XUDAO_RULES_V4", "type": "array_of_maps",
                     "bytes_key": 4, "bytes_value": 4, "max_entries": 2},
                44: {"name": "XUDAO_RULES_V6", "type": "array_of_maps",
                     "bytes_key": 4, "bytes_value": 4, "max_entries": 2},
                53: {"type": "lpm_trie", "bytes_key": 8, "bytes_value": value_size},
                54: {"type": "lpm_trie", "bytes_key": 20, "bytes_value": value_size},
            }
            self.state = {"abi_version": 1, "enabled": 1, "active_gen": 1} if abi == 1 else 1

        def read_json(self, command, json_flag, object_type, action, *arguments):
            if command == "tc":
                return [{"kind": "bpf", "options": {"prog": {"id": 40}}}]
            if object_type == "prog" and arguments == ("id", "40"):
                return {"name": "xudao_classify", "map_ids": [41, 42, 43, 44]}
            map_id = int(arguments[1])
            if action == "show":
                return {"id": map_id, **self.maps[map_id]}
            if action == "dump" and map_id == 41:
                return [{"formatted": {"value": self.state}}]
            if action == "lookup" and map_id in (43, 44):
                key = bytes.fromhex(" ".join(arguments[4:]))
                if int.from_bytes(key, sys.byteorder) == 1:
                    if map_id == 43:
                        return {"inner_map_id": 53}
                    return {"value": [f"0x{byte:02x}" for byte in (54).to_bytes(4, sys.byteorder)]}
            raise BenchmarkError("smoke used an unexpected BPF map query")

    for abi in (1, 2, 3):
        maps = scoped_maps(MockRouter(abi), abi)
        if (maps["program"], maps["rules_v4"], maps["rules_v6"]) != (40, 53, 54):
            raise BenchmarkError(f"smoke did not resolve the live ABI {abi} inner maps")
    for abi in (2, 3):
        if detect_candidate_abi(MockRouter(abi)) != abi:
            raise BenchmarkError(f"smoke misidentified an ABI {abi} candidate")
    mixed = MockRouter(3)
    mixed.maps[53]["bytes_value"] = 12
    try:
        detect_candidate_abi(mixed)
    except InnerLayoutMismatch:
        pass
    else:
        raise BenchmarkError("smoke accepted inconsistent IPv4 and IPv6 map layouts")
    try:
        scoped_maps(MockRouter(2), 3)
    except BenchmarkError as error:
        if "expected ABI 3" not in str(error):
            raise
    else:
        raise BenchmarkError("smoke accepted the ABI 2 layout as ABI 3")


def smoke():
    class ConnectedDatagrams:
        # Exercise datagram boundaries in sandboxes that permit socketpairs
        # and file I/O but deny the network send and receive syscalls.
        def __init__(self, sock):
            self.fileno = sock.fileno
            self.setblocking = sock.setblocking

        def send(self, payload):
            return os.write(self.fileno(), payload)

        def recv(self, size):
            return os.read(self.fileno(), size)

    sender, echo = socket.socketpair(type=socket.SOCK_DGRAM)
    with sender, echo:
        stop = threading.Event()

        def reflect():
            while not stop.is_set():
                if select.select([echo], [], [], 0.05)[0]:
                    os.write(echo.fileno(), os.read(echo.fileno(), 65535))

        thread = threading.Thread(target=reflect)
        thread.start()
        try:
            result = udp_sustained(ConnectedDatagrams(sender), 64, 0.12, 200, 0.05)
        finally:
            stop.set()
            thread.join()
        if result["completed"] < 8 or result["loss_percent"] or result["latency_p99_us"] is None:
            raise BenchmarkError(f"smoke UDP workload failed: {result}")
    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
    except PermissionError:
        loopback = "skipped: runner denies IPv4 socket binds"
    else:
        smoke_loopback()
        loopback = "passed"
    if distribution([1, 2, 9]) != {"median": 2, "mad": 1, "min": 1, "max": 9}:
        raise BenchmarkError("smoke dispersion mismatch")
    case = Case("smoke", "udp", PROXY4, UDP_PORT, 64, True)
    count = 8
    result = {"sent": count, "completed": count, "duplicate_replies": 0, "late_warmup_replies": 0}
    before = dict.fromkeys((*TC_STATS, *NFT_STATS, "tun_rx", "tun_tx",
                            "tun_rx_dropped", "tun_tx_dropped"), 0)
    after = dict(before, request=count, nft_commit=count, tun_rx=count, tun_tx=count,
                 **{peer_key("socks_udp", PROXY4, UDP_PORT): count})
    validate_path(case, 2, result, counter_delta(before, after))
    after["nft_commit"] = 0
    try:
        validate_path(case, 2, result, counter_delta(before, after))
    except BenchmarkError:
        pass
    else:
        raise BenchmarkError("smoke accepted a TC request without an nftables commit")
    for abi in (0, 1, 2, 3):
        if abi == 3:
            after = dict(before, direct4=count, **{peer_key("wan_tcp", TRANSPORT4, UDP_PORT, CLIENT4): count})
        else:
            after = dict(before, punt_no_rule4=count if abi else 0,
                         **{peer_key("wan_tcp", TRANSPORT4, UDP_PORT, ROUTER_WAN4): count})
        validate_path(PORT_CASE, abi, dict(result, attempted=count), counter_delta(before, after))
    before = dict.fromkeys(STAT_FIELDS, 0) | {"idle": 1000, "iowait": 100,
                                             "guest": 40, "guest_nice": 5, "steal": 10}
    after = dict(before, user=60, system=20, irq=5, softirq=10, idle=900, iowait=80,
                 guest=30, guest_nice=4, steal=15)
    cost = router_cpu_cost(3, before, after, 100, 10, 1000)
    if (cost["busy_ticks"], cost["steal_ticks"], round(cost["busy_seconds"], 6),
            round(cost["cpu_seconds_per_gbit"], 3)) != (95, 5, 0.95, 11875.0):
        raise BenchmarkError(f"smoke router CPU accounting mismatch: {cost}")
    # Unused counters may decrease; only a busy counter decrease is a reset.
    try:
        router_cpu_cost(3, before, dict(after, user=-1), 100, 10, 1000)
    except BenchmarkError:
        pass
    else:
        raise BenchmarkError("smoke accepted reset router CPU counters")
    parsed = parse_cpu_stat("cpu3 1 2 3 4 5 6 7 8\n", 3)
    if (parsed["user"], parsed["steal"], parsed["guest"]) != (1, 8, 0):
        raise BenchmarkError(f"smoke parsed /proc/stat incorrectly: {parsed}")
    try:
        parse_cpu_stat("cpu3 1 2 3 4 5 6 7\n", 3)
    except BenchmarkError:
        pass
    else:
        raise BenchmarkError("smoke accepted a short /proc/stat line")
    for affinity, cores, nodes, physical, same_numa, reason in (
        ([0, 1, 2], {}, {}, False, False, "three or fewer"),
        ([0, 1, 2, 3], {0: 0, 1: 0, 2: 1, 3: 1}, {0: 0, 1: 0, 2: 0, 3: 0},
         False, False, "fewer than three"),
        ([0, 1, 2, 3, 4, 5], {0: 0, 1: 0, 2: 1, 3: 1, 4: 2, 5: 2},
         {0: 0, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0}, True, True, None),
        ([0, 1, 2, 3, 4, 5, 6, 7],
         {0: 0, 1: 0, 2: 1, 3: 1, 4: 2, 5: 2, 6: 3, 7: 3},
         {0: 0, 1: 0, 2: 0, 3: 0, 4: 1, 5: 1, 6: 1, 7: 1},
         True, False, "multiple"),
    ):
        chosen, observed_physical, observed_numa, observed_reason = choose_router_cpus(
            affinity, cores, nodes)
        if (len(chosen) != min(3, len(affinity)) or len(set(chosen)) != len(chosen)
                or observed_physical != physical or observed_numa != same_numa):
            raise BenchmarkError(f"smoke selected invalid router CPUs: {chosen}")
        if physical and len({cores[cpu] for cpu in chosen}) != 3:
            raise BenchmarkError(f"smoke lost a distinct physical core: {chosen}")
        if reason is not None and reason not in (observed_reason or ""):
            raise BenchmarkError(f"smoke router CPU reason mismatch: {observed_reason}")
    affinity = sorted(os.sched_getaffinity(0))
    chosen, _, _, _ = select_router_cpus(affinity)
    if (len(chosen) != min(3, len(affinity)) or len(set(chosen)) != len(chosen)
            or not set(chosen).issubset(affinity)):
        raise BenchmarkError(f"smoke selected invalid CPUs {chosen} from {affinity}")
    smoke_map_layouts()
    emit("smoke", status="passed", loopback=loopback)


def interrupt(signum, _frame):
    # Let all active context managers clean up on SIGINT and SIGTERM.
    raise KeyboardInterrupt(signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--run", action="store_true", help="opt in to the privileged benchmark")
    action.add_argument("--smoke", action="store_true", help="run lightweight unprivileged loopback checks")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/xudao",
                        help="candidate xudao binary, also used with eBPF disabled for hybrid")
    parser.add_argument("--candidate-abi", type=int, choices=(2, 3),
                        help="require this live candidate ABI (default: detect ABI 2 or 3)")
    historical = parser.add_mutually_exclusive_group()
    historical.add_argument("--abi1-bin", type=Path, help="optional historical ABI 1 xudao binary")
    historical.add_argument("--abi2-bin", type=Path, help="optional historical ABI 2 xudao binary")
    parser.add_argument("--cpus", nargs=3, type=int, metavar=("CLIENT", "ROUTER", "PEER"))
    parser.add_argument("--iterations", type=int, default=6, help="number of interleaved repetitions")
    parser.add_argument("--sizes", nargs="+", type=int, default=[64, 512, 1400], metavar="BYTES")
    parser.add_argument("--seconds", type=float, default=2.0, help="measurement window for sustained UDP")
    parser.add_argument("--warmup", type=float, default=0.5, help="warmup window for sustained UDP")
    parser.add_argument("--pps", type=int, default=10000, help="offered packets/s for sustained UDP")
    parser.add_argument("--short-requests", type=int, default=64, help="fresh requests per short workload")
    parser.add_argument("--drain", type=float, default=0.25, help="reply drain seconds for sustained UDP")
    parser.add_argument("--timeout", type=float, default=0.5, help="socket timeout seconds for short requests")
    parser.add_argument("--router-cpu", action="store_true",
                        help="sample the assigned router CPU from /proc/stat during each measurement")
    parser.add_argument("--case", action="append", help="run only this named case, repeat to select more")
    args = parser.parse_args()
    if not (1 <= args.iterations <= 120 and 1 <= args.pps <= 250_000
            and 1 <= args.short_requests <= 1024):
        parser.error("iterations (1–120), pps (1–250000) or short requests (1–1024) out of range")
    for name, limit in (("seconds", 30), ("warmup", 30), ("drain", 5), ("timeout", 5)):
        if not (0.001 <= getattr(args, name) <= limit):
            parser.error(f"--{name} must be between 0.001 and {limit} seconds")
    if (any(not 16 <= size <= 1462 for size in args.sizes)
            or len(set(args.sizes)) != len(args.sizes)):
        parser.error("--sizes requires distinct UDP payload sizes in 16–1462 bytes")
    if args.seconds * args.pps > 1_000_000 or args.warmup * args.pps > 1_000_000:
        parser.error("a sustained phase may offer at most 1,000,000 datagrams")
    selected_cases = list(cases_for(args.sizes))
    if args.case:
        selected_cases.append(PORT_CASE)
        unknown = set(args.case) - {case.name for case in selected_cases}
        if unknown:
            parser.error(f"unknown case(s) {', '.join(sorted(unknown))}")
        selected_cases = [case for case in selected_cases if case.name in args.case]
    args.bin = args.bin.resolve()
    for option in ("abi1_bin", "abi2_bin"):
        binary = getattr(args, option)
        if binary is not None:
            setattr(args, option, binary.resolve())
    binaries = [binary for binary in (args.bin, args.abi1_bin, args.abi2_bin) if binary is not None]
    if len(set(binaries)) != len(binaries):
        parser.error("candidate and historical modes require distinct executable paths")
    if args.abi2_bin is not None or PORT_CASE in selected_cases:
        if args.candidate_abi == 2:
            parser.error(f"--abi2-bin and {PORT_CASE.name} each require an ABI 3 candidate")
        args.candidate_abi = 3
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        if args.smoke:
            smoke()
        else:
            benchmark(args, selected_cases)
    except Skip as error:
        print(f"SKIP: {error}", file=sys.stderr)
        return 77
    except KeyboardInterrupt as error:
        return 128 + error.args[0]
    except (BenchmarkError, OSError, subprocess.SubprocessError, KeyError, ValueError, SystemExit) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
