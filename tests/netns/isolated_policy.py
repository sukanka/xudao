#!/usr/bin/env python3
"""Rootless Linux 6.18+ policy test (ADR 0064), with isolated_exec prerequisites.

XUDAO_BIN=target/debug/xudao python3 -B tests/netns/isolated_policy.py
"""

import io
import os
import select
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

SCRIPT = Path(__file__).resolve()
sys.path.insert(0, str(SCRIPT.parent))  # The host and child use Python -I.
import isolated_exec as base
from isolated_exec import DNS, TCP, UDP

LOOP = "127.0.0.1"
# Opposite /25s in the same /24, then the other /24 in that /23.
REFUSED = ("10.0.0.200", 18081)
PEER = ("10.0.0.8", 18080)
OTHER = ("10.0.1.8", 18080)
HEALTH = (OTHER[0], 18082)
FLOWS = [
    ("Primary", TCP, REFUSED),
    ("Backup", TCP, PEER),
    ("Primary", UDP, PEER),
    ("Primary", TCP, OTHER),
    ("Primary", TCP, OTHER),  # A successful sample must not trigger exploration.
    ("Primary", UDP, DNS),
    ("Primary", TCP, DNS),
]


def write_profile(proxies):
    nodes = "\n".join(
        f"  - {{name: {name}, type: socks5, server: {LOOP}, "
        f"port: {sock.getsockname()[1]}, udp: true}}"
        for name, sock in proxies.items()
    )
    Path("mihomo.yaml").write_text(f"""mixed-port: 17890
mode: direct
rules: ['MATCH,DIRECT']
proxies:
{nodes}
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [Foreign, Premium, Backup, Primary]
    url: http://{HEALTH[0]}:{HEALTH[1]}/generate_204
    lazy: false
    interval: 1
""")


def write_policy(budget):
    Path("policy.toml").write_text(f"""version = 1
include = "mihomo.yaml"

[policy.work]
allowed_paths = ["Auto"]
objective = "lowest-cost"
required_region = "JP"
max_cost = {budget}
regions = {{ Outside = "JP", Foreign = "US", Premium = "JP", Backup = "JP", Primary = "JP" }}
costs = {{ Outside = 0, Foreign = 0, Premium = 6, Backup = 4, Primary = 2 }}
allow_direct = false
""")


def command(*program):
    drop = ["--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"]
    cli = [os.environ["XUDAO_BIN"], "exec", "-f", "policy.toml", "--policy", "work"]
    return ["setpriv", *drop, "--", *cli, "--dns", DNS[0], "--", *program]


def probe(*host):
    assert all(a != b for a, b in zip(base.namespaces(), host, strict=True))
    base.check_resolver()
    for _, kind, dst in FLOWS:
        if dst != REFUSED:
            base.exchange(kind, dst, True)
            continue
        # Wait for EOF or reset before starting a new flow. A timeout is a failure.
        try:
            with socket.create_connection(dst, timeout=4) as client:
                client.sendall(base.frame(b"do not replay"))
                assert not client.recv(1), "failed flow received data"
        except ConnectionError:
            pass


def expect_only(watched, expected=None):
    ready = select.select(watched, [], [], 5 if expected else 0)[0]
    assert ready == ([expected] if expected else []), (
        watched.get(expected),
        [watched[sock] for sock in ready],
    )


def serve(stack, proxies, watched):
    relay = base.listen(stack, UDP, (LOOP, 0))
    watched[relay] = "SOCKS UDP relay"
    success = (
        b"\x05\0\0\x01"
        + socket.inet_aton(LOOP)
        + relay.getsockname()[1].to_bytes(2, "big")
    )
    for name, kind, dst in FLOWS:
        listener = proxies[name]
        expect_only(watched, listener)
        conn = stack.enter_context(listener.accept()[0])
        conn.settimeout(4)
        with conn.makefile("rb") as stream:
            assert stream.read(3) == b"\x05\x01\0"
            conn.sendall(b"\x05\0")
            request = stream.read(3), base.target(stream)
            if kind == UDP:
                assert request == (b"\x05\x03\0", ("0.0.0.0", 0)), request
                conn.sendall(success)
                expect_only(watched, relay)
                packet, peer = relay.recvfrom(65535)
                data = io.BytesIO(packet)
                assert data.read(3) == bytes(3) and base.target(data) == dst, packet
                header, body = packet[: data.tell()], data.read()
                relay.sendto(header + (base.answer(body) if dst == DNS else body), peer)
                continue  # Keep the ASSOCIATE control socket open.
            assert request == (b"\x05\x01\0", dst), request
            if dst == REFUSED:
                conn.sendall(b"\x05\x05\0\x01" + bytes(6))  # SOCKS connection refused.
            else:
                conn.sendall(success)
                body = stream.read(int.from_bytes(stream.read(2), "big"))
                conn.sendall(base.frame(base.answer(body) if dst == DNS else body))
            conn.close()


def host(*outer):
    assert os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")]
    assert all(a != b for a, b in zip(base.namespaces(), outer, strict=True))
    assert " shared:" not in Path("/proc/self/mountinfo").read_text()
    Path("run/user").mkdir(parents=True)
    Path("etc").mkdir()
    Path("etc/hosts").touch()
    base.bind_fixture("run")
    base.bind_fixture("etc")
    base.publish_resolver(LOOP, base.NSS)
    base.ip("link", "set", "lo", "up")
    for addr, _ in (REFUSED, PEER, OTHER, DNS):
        base.ip("address", "add", addr + "/32", "dev", "lo")
    before = base.host_state()
    with ExitStack() as stack:
        names = ("Outside", "Foreign", "Premium", "Backup", "Primary")
        proxies = {name: base.listen(stack, TCP, (LOOP, 0)) for name in names}
        write_profile(proxies)
        watched = {sock: name for name, sock in proxies.items()}
        for dst in (REFUSED, PEER, OTHER, DNS, HEALTH, (LOOP, 53)):
            for kind in (TCP, UDP):
                watched[base.listen(stack, kind, dst)] = (kind, dst)

        # Only the unlisted and wrong-region nodes are cheap enough. Even the
        # first dial or a child launch would violate preflight filtering.
        write_policy(1)
        marker = command(sys.executable, "-IBc", "open('launched', 'x').close()")
        result = subprocess.run(marker, timeout=5, capture_output=True)
        expect_only(watched)
        assert result.returncode > 0 and not Path("launched").exists(), result

        write_policy(4)
        child = command(sys.executable, "-IB", SCRIPT, "probe", *base.namespaces())
        with subprocess.Popen(child) as proc:
            try:
                serve(stack, proxies, watched)
                assert proc.wait(timeout=5) == 0, proc.returncode
            finally:
                if proc.poll() is None:
                    proc.kill()
        expect_only(watched)
        assert base.host_state() == before, "host network changed"
    print("ok: isolated policy, eligibility and per-prefix TCP failure")


def main():
    if not __debug__ or not os.geteuid():
        raise SystemExit("Run as an ordinary user with Python assertions enabled")
    if sys.argv[1:2] == ["probe"]:
        return probe(*sys.argv[2:])
    if sys.argv[1:2] == ["host"]:
        return host(*sys.argv[2:])
    binary = Path(
        os.environ.get("XUDAO_BIN", SCRIPT.parents[2] / "target/debug/xudao")
    ).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"Build xudao or set XUDAO_BIN (missing executable: {binary})")
    with tempfile.TemporaryDirectory(prefix="xudao-policy-", dir="/tmp") as tmp:
        env = dict(
            PATH="/usr/sbin:/usr/bin:/sbin:/bin",
            HOME=tmp,
            LC_ALL="C",
            XUDAO_BIN=str(binary),
            RES_OPTIONS="timeout:1 attempts:1",
        )
        isolate = ["--user", "--map-current-user", "--net", "--mount", "--keep-caps"]
        reap = ["--pid", "--fork", "--kill-child", "--mount-proc"]
        runner = [sys.executable, "-IB", SCRIPT, "host", *base.namespaces()]
        subprocess.run(
            ["unshare", *isolate, "--propagation", "private", *reap, "--", *runner],
            cwd=tmp,
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=35,
            check=True,
        )


if __name__ == "__main__":
    sys.exit(main())
