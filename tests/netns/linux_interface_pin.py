#!/usr/bin/env python3
"""Opt-in Linux 6.18+ outbound interface checks (ADR 0053).

sudo -n unshare -n -- python3 -B tests/netns/linux_interface_pin.py --run --bin /absolute/path/to/xudao

Requires a trusted build, Python 3.12+, iproute2, util-linux, nftables, veth
and TPROXY. The hybrid cases also need /dev/net/tun. All addresses, routes,
firewall rules and sockets live in two disposable network namespaces.
"""

import argparse
import os
import signal
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

sys.dont_write_bytecode = True

from client import (
    MIXED_PORT,
    TCP_ECHO_PORT,
    UDP_ECHO_PORT,
    build_query,
    parse_a,
    socks_connect,
    udp_roundtrip,
)
from ebpf_bench import BenchmarkError, Netns, Skip, interrupt
from ebpf_udp_socket import inside, reload_config, rule_counter, wait_log
from local_tcp_direct import (
    SECURE_PATH,
    binary_prerequisite,
    chain,
    clean_child,
    require,
    roundtrip,
    stop_daemon,
)
from tproxy_dns import read_exact

HERE = Path(__file__).resolve().parent
REMOTE = "192.0.2.80"
LOCAL = "127.0.0.1"
LINK_LOCAL = "169.254.77.2"
DNS = (LOCAL, 11053)
UPSTREAM = 15353
TUN = "pin-tun"


def add_default(router, uplink, metric):
    gateway = f"10.77.{uplink}.2"
    router.run("ip", "route", "add", "default", "via", gateway, "metric", str(metric))


def check_default(router, wan):
    with observe(router, "unbound default", wan, ("udp",)):
        udp_roundtrip(REMOTE, UDP_ECHO_PORT, b"unbound")


def network(router, peer):
    for ns in (router, peer):
        ns.run(
            "sysctl",
            "-qw",
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
        )
        ns.run("ip", "link", "set", "lo", "up")
    peer.run("ip", "addr", "add", f"{REMOTE}/32", "dev", "lo")
    for i, metric in enumerate((100, 200)):
        wan, other = f"wan{i}", f"peer{i}"
        router.run("ip", "link", "add", wan, "type", "veth", "peer", "name", other)
        router.run("ip", "link", "set", other, "netns", str(peer.path))
        for ns, dev, host in ((router, wan, 1), (peer, other, 2)):
            ns.run("ip", "addr", "add", f"10.77.{i}.{host}/30", "dev", dev)
            ns.run("ip", "link", "set", dev, "up")
        add_default(router, i, metric)
    router.run("ip", "addr", "add", "169.254.77.1/30", "dev", "wan1")
    peer.run("ip", "addr", "add", f"{LINK_LOCAL}/30", "dev", "peer1")

    # Observe actual egress after rerouting. Count only opening SYNs so that
    # late ACKs and FINs from a previous generation cannot affect the next one.
    rules = [
        "add table inet pin",
        "add chain inet pin out { type filter hook postrouting priority filter; }",
        "add rule inet pin out tcp flags & syn == 0 return",
        f'add rule inet pin out oifname "{TUN}" meta mark 0x2 return',
    ]
    for wan in ("wan0", "wan1"):
        for proto, port, name in (
            ("tcp", TCP_ECHO_PORT, "tcp"),
            ("udp", UDP_ECHO_PORT, "udp"),
            ("udp", UPSTREAM, "dns"),
            ("tcp", UPSTREAM, "dns-tcp"),
        ):
            for mark in (0, 4):
                rules.append(
                    f'add rule inet pin out ip daddr {REMOTE} oifname "{wan}" '
                    f"{proto} dport {port} meta mark {mark} counter return "
                    f'comment "{wan}/{name}/mark={mark}"'
                )
    rules.append(
        f'add rule inet pin out ip daddr {REMOTE} counter comment "unexpected egress"'
    )
    router.run("nft", "\n".join(rules))


def counters(router):
    return {
        rule["comment"]: rule_counter(rule)["packets"]
        for rule in chain(router, "pin", "out")
        if "comment" in rule
    }


@contextmanager
def observe(router, label, wan, protocols, mark=0):
    before = counters(router)
    yield
    seen = {key for key, value in counters(router).items() if value > before[key]}
    expected = {f"{wan}/{proto}/mark={mark}" for proto in protocols}
    require(
        seen == expected, f"{label}: expected {sorted(expected)}, saw {sorted(seen)}"
    )
    print(f"ok {label}: {sorted(seen)}", flush=True)


def start_peers(stack, directory, router, peer):
    for ns, host, script, args, ready in (
        (router, LOCAL, "echo_servers.py", (), ("TCP echo", "UDP echo")),
        (peer, LINK_LOCAL, "echo_servers.py", (), ("TCP echo", "UDP echo")),
        (peer, REMOTE, "echo_servers.py", (), ("TCP echo", "UDP echo")),
        (router, LOCAL, "mock_dns.py", (str(UPSTREAM),), ("mock DNS listening",)),
        (peer, REMOTE, "mock_dns.py", (str(UPSTREAM),), ("mock DNS listening",)),
        (peer, REMOTE, "mock_dns.py", (str(UPSTREAM), "tcp"), ("mock DNS listening",)),
    ):
        log = directory / f"{host}-{script}-{len(args)}.log"
        with log.open("w") as output:
            child = stack.enter_context(
                clean_child(
                    ns.at(sys.executable, "-B", str(HERE / script), host, *args),
                    stdout=output,
                )
            )
        for message in ready:
            wait_log(child, log, message)


def toml(pin, mode="mixed", port=MIXED_PORT):
    setting = f'interface_name = "{pin}"' if pin else ""
    inbound = f'[inbounds.mixed]\nlisten = "{LOCAL}:{port}"'
    if mode != "mixed":
        inbound = '[inbounds.capture]\nlisten = "0.0.0.0:17893"\ntransparent = true'
    if mode in ("hybrid", "auto"):
        inbound += f'''
[tun]
enable = true
device = "{TUN}"
auto_detect_interface = {str(mode == "auto").lower()}
'''
    return f'''version = 1
[general]
mode = "rule"
{setting}
{inbound}
[ebpf]
enable = false
[dns]
enable = true
listen = "{LOCAL}:{DNS[1]}"
use_system_hosts = false
nameservers = ["udp://{REMOTE}:{UPSTREAM}"]
[[rules]]
type = "match"
target = "DIRECT"
'''


YAML = f"""mode: rule
interface-name: wan1
mixed-port: {MIXED_PORT}
dns:
  enable: true
  listen: {LOCAL}:{DNS[1]}
  use-system-hosts: false
  nameserver: ["tcp://{REMOTE}:{UPSTREAM}"]
  nameserver-policy:
    loopback.test: udp://{LOCAL}:{UPSTREAM}
rules:
  - MATCH,DIRECT
"""


@contextmanager
def running(router, binary, text, suffix="toml"):
    with tempfile.TemporaryDirectory(prefix="xudao-pin-") as tmp:
        config, log = Path(tmp) / f"config.{suffix}", Path(tmp) / "daemon.log"
        config.write_text(text)
        env = dict(
            PATH=SECURE_PATH, HOME=tmp, TMPDIR=tmp, LC_ALL="C", TOKIO_WORKER_THREADS="1"
        )
        with (
            log.open("w") as output,
            clean_child(
                router.at(str(binary), "run", "-f", str(config), "-d", tmp),
                cwd=tmp,
                env=env,
                stdout=output,
                stderr=subprocess.STDOUT,
            ) as daemon,
        ):
            try:
                wait_log(daemon, log, "xudao is running")
                yield daemon, config, log
                require(
                    daemon.poll() is None and stop_daemon(daemon) == 0,
                    "daemon shutdown failed",
                )
            except BaseException:
                print(log.read_text(errors="replace")[-3000:], file=sys.stderr)
                raise


@contextmanager
def association():
    # Advertise the exact client port so the held and fresh flows can coexist.
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        socket.create_connection((LOCAL, MIXED_PORT), 3) as control,
    ):
        udp.settimeout(3)
        udp.bind((LOCAL, 0))
        control.sendall(b"\x05\x01\x00")
        require(read_exact(control, 2) == b"\x05\x00", "SOCKS greeting failed")
        control.sendall(
            b"\x05\x03\x00\x01"
            + socket.inet_aton(LOCAL)
            + udp.getsockname()[1].to_bytes(2, "big")
        )
        reply = read_exact(control, 10)
        require(reply[:4] == b"\x05\x00\x00\x01", f"UDP ASSOCIATE failed: {reply!r}")
        udp.connect((socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big")))
        yield udp


def udp_echo(udp, host, payload=b"pin"):
    packet = (
        b"\x00\x00\x00\x01"
        + socket.inet_aton(host)
        + UDP_ECHO_PORT.to_bytes(2, "big")
        + payload
    )
    udp.send(packet)
    require(udp.recv(4096) == packet, f"SOCKS UDP echo mismatch for {host}")


def mixed_echo(host):
    with socks_connect(host, TCP_ECHO_PORT) as tcp, association() as udp:
        roundtrip(tcp, b"pin")
        udp_echo(udp, host)


def query(label, expected=LOCAL):
    # A distinct name for every stage prevents a cache hit from hiding a stale pin.
    request = build_query(f"{label}.test", 0x1234)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3 if expected else 1)
        client.connect(DNS)
        client.send(request)
        try:
            reply = client.recv(4096)
        except TimeoutError:
            if expected is None:
                return
            raise
        require(reply[:2] == request[:2], "DNS transaction mismatch")
        if expected is None:
            require(reply[3] & 15 == 2, f"expected DNS failure for {label}")
        else:
            require(parse_a(reply) == expected, f"wrong DNS answer for {label}")


def check_mixed(router, label, wan, *, yaml=False):
    with observe(router, label, wan, ("tcp", "udp", "dns-tcp" if yaml else "dns")):
        mixed_echo(REMOTE)
        query(label, "192.0.2.53" if yaml else LOCAL)


def expect_closed(tcp):
    # Both REDIRECT and SOCKS CONNECT can complete before the outbound dial.
    try:
        tcp.sendall(b"must fail")
        require(not tcp.recv(1), "unexpected TCP reply with an unusable pin")
    except (BrokenPipeError, ConnectionResetError):
        pass


def link_loss(router):
    router.run("ip", "link", "del", "wan0")
    check_default(router, "wan1")
    with observe(router, "missing pin", None, ()):
        with socks_connect(REMOTE, TCP_ECHO_PORT) as tcp:
            expect_closed(tcp)
        with association() as udp:
            udp.settimeout(1)
            try:
                udp_echo(udp, REMOTE)
            except TimeoutError:
                pass
            else:
                raise BenchmarkError("UDP leaked after link loss")
        query("lost", None)
    for host in (LOCAL, LINK_LOCAL):
        mixed_echo(host)
    print("ok loopback and link-local with missing pin", flush=True)


def check_reload(router, binary):
    with running(router, binary, toml("wan1")) as server:
        check_mixed(router, "toml", "wan1")
        with socks_connect(REMOTE, TCP_ECHO_PORT) as held, association() as udp:
            roundtrip(held, b"before")
            udp_echo(udp, REMOTE, b"before")
            # Keep the new pin opposed to the kernel default after the switch.
            add_default(router, 1, 50)
            check_default(router, "wan1")
            reload_config(*server, toml("wan0"), accepted=True)
            check_mixed(router, "changed", "wan0")
            # A simultaneous listener change requires restart and rejects both changes.
            reload_config(*server, toml("wan1", port=MIXED_PORT + 1), accepted=False)
            check_mixed(router, "rejected", "wan0")
            with observe(router, "established flows", "wan1", ("udp",)):
                roundtrip(held, b"after")
                udp_echo(udp, REMOTE, b"after")
        link_loss(router)
        reload_config(*server, toml(None), accepted=True)
        check_mixed(router, "removed", "wan1")


def check_capture(router, binary, mode):
    protocols = ("tcp", "dns") if mode == "standalone" else ("tcp", "udp", "dns")
    with running(router, binary, toml("wan1", mode)) as server:
        with observe(router, mode, "wan1", protocols, mark=4):
            with socket.create_connection((REMOTE, TCP_ECHO_PORT), 3) as tcp:
                roundtrip(tcp, b"transparent")
            if "udp" in protocols:
                udp_roundtrip(REMOTE, UDP_ECHO_PORT, b"transparent")
            query(mode)
        if mode == "hybrid":
            socket.if_nametoindex(TUN)
            reload_config(*server, toml(TUN, mode), accepted=True)
            with observe(router, "capture TUN pin", None, ()):
                with socket.create_connection((REMOTE, TCP_ECHO_PORT), 3) as tcp:
                    expect_closed(tcp)
                query("capture-device", None)


def run(binary):
    require(sys.platform == "linux" and os.geteuid() == 0, "run as root on Linux")
    require(
        hasattr(os, "setns") and __debug__, "use Python 3.12+ with assertions enabled"
    )
    require(
        binary is not None and binary.is_absolute(), "--bin must be an absolute path"
    )
    binary_prerequisite("require", binary)
    with (
        tempfile.TemporaryDirectory(prefix="xudao-peers-") as tmp,
        ExitStack() as stack,
    ):
        router, peer = Netns(stack), Netns(stack)
        network(router, peer)
        start_peers(stack, Path(tmp), router, peer)
        with inside(router):
            check_default(router, "wan0")
            with running(router, binary, YAML, "yaml"):
                check_mixed(router, "yaml", "wan1", yaml=True)
                with observe(router, "loopback DNS", None, ()):
                    query("loopback")
            check_capture(router, binary, "standalone")
            if Path("/dev/net/tun").is_char_device():
                for mode in ("hybrid", "auto"):
                    check_capture(router, binary, mode)
            else:
                print("SKIP hybrid cases (/dev/net/tun unavailable)")
            check_reload(router, binary)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--run", action="store_true", help="opt in to the privileged test"
    )
    parser.add_argument(
        "--bin", type=Path, help="absolute path to a trusted xudao executable"
    )
    args = parser.parse_args()
    if not args.run:
        print("SKIP: pass --run to opt in to the privileged test", file=sys.stderr)
        return 77
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupt)
    signal.alarm(90)
    try:
        run(args.bin)
    except (
        BenchmarkError,
        Skip,
        OSError,
        EOFError,
        subprocess.SubprocessError,
        AssertionError,
        KeyboardInterrupt,
    ) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    print("PASS: Linux outbound interface pinning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
