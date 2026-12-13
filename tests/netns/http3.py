#!/usr/bin/env python3
r"""Opt-in HTTP/3 through local UDP sockets and the hybrid TUN across restarts.

Build as an ordinary user, then pass the absolute test executable printed by Cargo:

    CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=2 \
        cargo test --locked --offline -p xudao-proxy --test netns_http3 --no-run
    sudo -n env XUDAO_HTTP3_PEER=/absolute/path/to/netns_http3-HASH \
        python3 -B tests/netns/http3.py --run --bin /absolute/path/to/xudao

Requires trusted binaries, curl with HTTP3 and the prerequisites of
`ebpf_udp_socket.py --profile gso`. Both backends run without a CIDR plan.
Only the fixture's private namespaces carry traffic. The origin and a second
xudao serving SOCKS5 stay up across restarts of the capturing daemon. AUTO
must recover from a silent first SOCKS5 member within one curl request.
AFFINITY must use the first SOCKS5 member while both probes are pending.
"""

import os
import secrets
import subprocess
import sys
import time
from contextlib import contextmanager
from itertools import product
from pathlib import Path

sys.dont_write_bytecode = True

import ebpf_udp_socket as udp
from ebpf_bench import ROUTER_WAN4, counter_delta
from ebpf_bench_traffic import SOCKS_IP, SOCKS_PORT, peer_key
from local_tcp_direct import (
    SECURE_PATH,
    SERVICE_GID,
    SERVICE_UID,
    SETPRIV,
    clean_child,
    link_names,
    require,
)

ENV = dict(PATH=SECURE_PATH, LC_ALL="C")
# udp.policy selects DIRECT by source port. Reuse each client tuple on restart.
PORTS = {"DIRECT": udp.DIRECT_SOURCE, "SOCKS": 21004, "AUTO": 21005, "AFFINITY": 21006}
# Separate captures keep each group cold and avoid two port-less SOCKS
# associations from the same client IP on the working relay.
CASES = {"SOCKS": ("DIRECT", "SOCKS"), "AUTO": ("AUTO",), "AFFINITY": ("AFFINITY",)}
RUNS = tuple(
    (target, mode, phase)
    for target, mode, phase in product(
        CASES, ("no-plan", "hybrid"), ("start", "restart")
    )
    if target != "AFFINITY" or phase == "start"
)
RELAY_PORT = SOCKS_PORT + 1
PROBE_PORT = RELAY_PORT + 1
OUTBOUND = f'''[outbounds.SOCKS]
type = "socks5"
server = "{SOCKS_IP}"
port = {RELAY_PORT}
'''
AUTO = """[proxy-groups.AUTO]
type = "url-test"
proxies = ["RELAY", "SOCKS"]
url = "http://127.0.0.1:1/"
"""
AFFINITY = f'''[outbounds.HY2]
type = "hysteria2"
server = "{SOCKS_IP}"
port = {PROBE_PORT}
password = "unused"
[proxy-groups.AFFINITY]
type = "url-test"
proxies = ["SOCKS", "HY2"]
url = "http://{SOCKS_IP}:{PROBE_PORT}/"
'''
RELAY = f'''version = 1
[inbounds.mixed]
listen = "{SOCKS_IP}:{RELAY_PORT}"
[ebpf]
enable = false
[dns]
enable = false
use_system_hosts = false
[[rules]]
type = "match"
target = "DIRECT"
'''


@contextmanager
def origin(peer, image, directory, host):
    root = directory / f"origin-{host}"
    root.mkdir(mode=0o700)
    os.chown(root, SERVICE_UID, SERVICE_GID)
    env = dict(
        ENV,
        XUDAO_H3_NETNS=str(peer.path.stat().st_ino),
        XUDAO_H3_HOST=host,
        XUDAO_H3_REQUESTS=str(sum(len(CASES[target]) for target, _, _ in RUNS)),
    )
    command = peer.at(
        SETPRIV,
        f"--reuid={SERVICE_UID}",
        f"--regid={SERVICE_GID}",
        "--clear-groups",
        "--inh-caps=-all,+net_bind_service",
        "--ambient-caps=-all,+net_bind_service",
        "--bounding-set=-all,+net_bind_service",
        "--no-new-privs",
        f"/proc/self/fd/{image.fileno()}",
        "--ignored",
        "--exact",
        "http3_origin",
        "--nocapture",
    )
    log = directory / f"origin-{host}.log"
    with (
        log.open("w") as output,
        clean_child(
            command,
            cwd=root,
            env=env,
            pass_fds=(image.fileno(),),
            stdout=output,
            stderr=subprocess.STDOUT,
        ) as server,
    ):
        try:
            udp.wait_log(server, log, "HTTP/3 origin ready")
            yield root / "origin.pem"
            require(server.wait(timeout=5) == 0, "HTTP/3 origin failed")
        except BaseException:
            print(log.read_text(errors="replace"), file=sys.stderr)
            raise


def exchange(router, control, tun, cert, host, gateway, route, label):
    port = PORTS[route]
    address = f"[{host}]" if ":" in host else host
    path = "/" + secrets.token_hex(12)
    before = udp.gso_counters(router, tun, control)
    # AUTO must cross the two-second stall timer. AFFINITY must finish before
    # the five-second health probes can mark either unmeasured leaf dead.
    limit = {"AUTO": 10, "AFFINITY": 3}.get(route, 6)
    start = time.monotonic()
    result = subprocess.run(
        router.at(
            "curl",
            "--disable",
            "--noproxy",
            "*",
            "--http3-only",
            "--silent",
            "--show-error",
            "--max-time",
            str(limit),
            "--cacert",
            cert,
            "--resolve",
            f"origin.test:443:{address}",
            "--local-port",
            str(port),
            "--write-out",
            "\n%{http_version} %{response_code} %{ssl_verify_result} %{local_port}"
            "\ttls=%{time_appconnect}s total=%{time_total}s",
            f"https://origin.test{path}",
        ),
        env=ENV,
        capture_output=True,
        timeout=limit + 2,
    )
    elapsed = time.monotonic() - start
    delta = counter_delta(before, udp.gso_counters(router, tun, control))
    body, _, summary = result.stdout.rpartition(b"\n")
    status, _, timing = summary.partition(b"\t")
    label = f"{label} {route} {address}:443 {timing.decode('ascii', 'replace')} {delta}"
    require(
        result.returncode == 0, f"{label} curl {result.returncode}: {result.stderr}"
    )
    require(
        status == f"3 200 0 {port}".encode(),
        f"{label} unexpected curl result {status!r}",
    )
    silent = delta.get(peer_key("socks_udp", host, 443), 0)
    if route == "AUTO":
        require(silent >= 2, f"{label} missing retries at the silent SOCKS peer")
        require(elapsed >= 2, f"{label} recovered before the QUIC stall deadline")
    else:
        require(silent == 0, f"{label} unexpectedly used the silent SOCKS peer")
    # DIRECT arrives over the veth. A real SOCKS association instead reaches
    # the origin via a local route in the peer namespace.
    source = gateway if route == "DIRECT" else host
    expected = f"{path} {source}\n".encode() * 512
    require(
        body == expected,
        f"{label} unexpected response {len(body)} bytes {body[:100]!r}",
    )
    captured = delta["tun_packets"] if tun else delta["assigned"] + delta["fallback"]
    require(captured > 0, f"{label} missing capture")
    print(
        f"ok {label} verified HTTP/3 200, {len(body)} bytes, origin saw {source}",
        flush=True,
    )


@contextmanager
def running(namespace, binary, directory, name, policy, *, bpf):
    start = time.monotonic()
    with udp.service(namespace, binary, directory, name, policy, bpf=bpf) as server:
        daemon, _, log = server
        udp.wait_log(daemon, log, "xudao is running")
        print(f"ok {name} ready in {time.monotonic() - start:.3f}s", flush=True)
        yield daemon, log
        require(daemon.poll() is None, f"{name} exited before SIGTERM")
        daemon.terminate()
        require(daemon.wait(timeout=8) == 0, f"{name} shutdown failed")


def exercise(fixture, binary, host, gateway, cert):
    router, _, _, control, tun, _ = fixture
    links = link_names(router)
    for target, mode, phase in RUNS:
        sockets = mode == "no-plan"
        policy = udp.policy(
            tun, required=sockets, udp_socket=sockets, target=target, block_quic=False
        )
        policy += OUTBOUND
        if target == "AUTO":
            policy += AUTO
        elif target == "AFFINITY":
            policy += AFFINITY
        capture_tun = None if sockets else tun
        label = f"{'socket' if sockets else 'TUN'}-{phase}"
        name = f"{host}-{target}-{label}"
        with running(router, binary, control.parent, name, policy, bpf=True) as server:
            udp.check_topology(router, links, tun, mode)
            daemon, log = server
            if target == "AUTO":
                # Native TOML probes eagerly. Wait for both failures so neither
                # member has a latency advantage or a probe still in flight.
                failure = "health check failed"
                udp.wait_log(daemon, log, failure)
                offset = log.read_text(errors="replace").index(failure) + len(failure)
                udp.wait_log(daemon, log, failure, offset)
            for route in CASES[target]:
                exchange(
                    router, control, capture_tun, cert, host, gateway, route, label
                )
            if target == "AFFINITY":
                events = log.read_text(errors="replace")
                require("health check failed" not in events, f"{name} lost cold state")
                flows = [
                    line for line in events.splitlines() if "opening UDP flow" in line
                ]
                require(
                    flows and all("outbound=SOCKS" in line for line in flows),
                    f"{name} expected only SOCKS5 admissions, got {flows}",
                )
        udp.check_topology(router, links, tun, "off")


def run(args):
    executable = Path(os.environ.get("XUDAO_HTTP3_PEER", ""))
    require(
        executable.is_absolute()
        and executable.is_file()
        and os.access(executable, os.X_OK),
        "set XUDAO_HTTP3_PEER to the absolute path of the trusted test executable",
    )
    with executable.open("rb") as image, udp.socket_fixture(args, "xdh3") as fixture:
        router, _, peer, control, _, has_tun = fixture
        require(has_tun, "HTTP/3 requires an already available TUN")
        require(
            "HTTP3" in router.run("curl", "--disable", "--version").split(),
            "curl needs HTTP3",
        )
        relay_dir = control.parent / "relay"
        relay_dir.mkdir()
        relay_dir.chmod(0o755)
        # The fixture's RELAY counts each inner UDP destination and echoes from
        # an ephemeral port. Silence only its replies on the private peer link.
        peer.run(
            "nft",
            "add table inet http3; "
            "add chain inet http3 output { type filter hook output priority filter; }; "
            f"add rule inet http3 output ip saddr {SOCKS_IP} ip daddr {ROUTER_WAN4} "
            f"udp sport != {RELAY_PORT} drop; "
            # Native TOML has no max-failed-times. Keep the SOCKS TCP probe and
            # the Hysteria2 handshake pending on the same private peer port.
            "add chain inet http3 input { type filter hook input priority filter; }; "
            f"add rule inet http3 input ip daddr {SOCKS_IP} tcp dport {PROBE_PORT} drop; "
            f"add rule inet http3 input ip daddr {SOCKS_IP} udp dport {PROBE_PORT} drop",
        )
        with running(peer, args.bin, relay_dir, "socks", RELAY, bpf=False):
            for _, host, _, _, gateway in udp.FAMILIES:
                with origin(peer, image, control.parent, host) as cert:
                    exercise(fixture, args.bin, host, gateway, cert)
    return "dual-stack DIRECT, SOCKS5 and cold url-test HTTP/3 across socket and TUN restarts"


if __name__ == "__main__":
    sys.exit(udp.socket_main(__doc__, run, timeout=150, profiles=("no-plan",)))
