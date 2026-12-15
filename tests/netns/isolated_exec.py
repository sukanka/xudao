#!/usr/bin/env python3
"""Rootless Linux 6.18+ exec test (ADR 0062). Run from a trusted checkout with

    XUDAO_BIN=target/debug/xudao python3 -B tests/netns/isolated_exec.py

Requires unprivileged user namespaces, util-linux, iproute2 and /dev/net/tun.
The CLI's entire host network is a disposable loopback-only namespace.
"""

import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from ipaddress import ip_address
from pathlib import Path

SCRIPT = Path(__file__).resolve()
TCP, UDP = socket.SOCK_STREAM, socket.SOCK_DGRAM
PROXY = ("127.0.0.1", 11080)
V4, V6 = ("203.0.113.8", 18080), ("2001:db8::8", 18081)
DNS = ("192.0.2.53", 53)
NSS = "passwd: files\nhosts: resolve\ngroup: files\n"
CASES = [(kind, dst) for dst in (V4, V6, DNS) for kind in (TCP, UDP)]
QUESTION = b"\x05xudao\x04test\0\0\x01\0\x01"
QUERY = b"\x12\x34\x01\0\0\x01" + bytes(6) + QUESTION
CONFIG = f"""mixed-port: 17890
rules: ['MATCH,DIRECT']
proxies:
  - {{name: Decoy, type: socks5, server: {V4[0]}, port: {V4[1]}, udp: true}}
  - {{name: Exit, type: socks5, server: {PROXY[0]}, port: {PROXY[1]}, udp: true}}
proxy-groups:
  - {{name: Japan, type: select, proxies: [DIRECT, Inner], default-selected: Inner}}
  - {{name: Inner, type: select, proxies: [Decoy, Exit], default-selected: Exit}}
  - {{name: Auto, type: url-test, proxies: [Exit], url: http://{V4[0]}:{V4[1]}/}}
  - {{name: Backup, type: fallback, proxies: [Exit], url: http://{V4[0]}:{V4[1]}/}}
  - {{name: Balance, type: load-balance, proxies: [Exit], url: http://{V4[0]}:{V4[1]}/}}
"""


def ip(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args], timeout=3) or b"[]")


def namespaces():
    return [os.readlink(f"/proc/self/ns/{ns}") for ns in ("user", "mnt", "net")]


def wait_for(condition, description, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError(description)
        time.sleep(0.03)


def frame(data):
    return len(data).to_bytes(2, "big") + data


def answer(query):
    # One IN A question. Omit any EDNS options supplied by libc.
    question = query[12 : 12 + len(QUESTION)]
    assert question.lower() == QUESTION, query
    return (
        query[:2]
        + b"\x81\x80\0\x01\0\x01"
        + bytes(4)
        + question
        + b"\xc0\x0c\0\x01\0\x01"
        + bytes(4)
        + frame(socket.inet_aton(V4[0]))
    )


def exchange(kind, dst, online):
    if (kind, dst) == (UDP, DNS):
        try:
            rows = socket.getaddrinfo("xudao.test.", None, socket.AF_INET, TCP)
        except socket.gaierror:
            if online:
                raise
            return
        assert online and {row[4][0] for row in rows} == {V4[0]}, rows
        return
    payload = QUERY if dst == DNS else f"echo {dst}".encode()
    family = socket.AF_INET6 if dst == V6 else socket.AF_INET
    with socket.socket(family, kind) as client:
        client.settimeout(4 if online else 0.6)
        try:
            client.connect(dst)
            if kind == TCP:
                client.sendall(frame(payload))
                with client.makefile("rb") as stream:
                    reply = stream.read(int.from_bytes(stream.read(2), "big"))
            else:
                client.sendall(payload)
                reply = client.recv(4096)
        except OSError:
            if online:
                raise
            return
        if online:
            assert reply == (answer(payload) if dst == DNS else payload), (dst, reply)
        else:
            assert not reply, ("unexpected reply after failure", dst, reply)


def check_resolver():
    for path in ("/etc", "/run"):
        assert os.statvfs(path).f_flag & os.ST_RDONLY, path
    assert Path("/etc/resolv.conf").read_text() == f"nameserver {DNS[0]}\n"
    assert Path("/etc/nsswitch.conf").read_text() == NSS.replace("resolve", "files dns")
    assert Path("/run/user").samefile("run/user")
    assert Path("/var/run").samefile("/run") and not Path("/run/nscd").exists()


def probe(loss, uid, *host):
    assert os.getuid() == os.geteuid() == int(uid) != 0
    assert all(a != b for a, b in zip(namespaces(), host, strict=True))
    assert not any(fd.is_socket() for fd in Path("/proc/self/fd").iterdir())
    status = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
    )
    assert int(status["NoNewPrivs"]) == 1
    assert not any(int(status[k], 16) for k in ("CapInh", "CapEff", "CapPrm", "CapAmb"))
    links = {row["ifname"]: row for row in ip("-d", "address")}
    assert set(links) == {"lo", "xudao0"}, links
    assert all("UP" in link["flags"] for link in links.values()), links
    tun = links["xudao0"]
    info = tun["linkinfo"]["info_data"]
    assert tun["mtu"] == 1500 and info["type"] == "tun" and not info["persist"], tun
    addresses = {(a["local"], a["prefixlen"]) for a in tun["addr_info"]}
    assert {("192.0.2.1", 32), ("fd00::1", 128)} <= addresses, addresses
    for family in ("-4", "-6"):
        routes = ip(family, "route", "show", "default")
        assert [r.get("dev") for r in routes] == ["xudao0"], routes
    check_resolver()
    for kind, dst in CASES:
        exchange(kind, dst, True)
    Path(f"{loss}.ready").touch()
    wait_for(Path(f"{loss}.go").exists, "failure injection")
    check_resolver()
    if loss == "supervisor":
        wait_for(lambda: socket.if_nameindex() == [(1, "lo")], "TUN removal")
        for family in ("-4", "-6"):
            assert not ip(family, "route", "show", "default")
    for kind, dst in CASES:
        exchange(kind, dst, False)
    Path(f"{loss}.done").touch()
    return 37


def listen(stack, kind, dst):
    family = socket.AF_INET6 if dst == V6 else socket.AF_INET
    sock = stack.enter_context(socket.socket(family, kind))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(dst)
    if kind == TCP:
        sock.listen()
    return sock


def target(stream):
    size = {b"\x01": 4, b"\x04": 16}[stream.read(1)]
    return str(ip_address(stream.read(size))), int.from_bytes(stream.read(2), "big")


def serve(stack, tcp, proc, ready):
    # Sequential probes can share one relay. Keep ASSOCIATE control sockets open.
    udp = listen(stack, UDP, (PROXY[0], 0))
    relay = socket.inet_aton(PROXY[0]) + udp.getsockname()[1].to_bytes(2, "big")
    seen = []
    deadline = time.monotonic() + 15
    while not ready.exists():
        assert proc.poll() is None, (
            f"exec exited before probes completed: {proc.returncode}"
        )
        if time.monotonic() >= deadline:
            raise TimeoutError(f"SOCKS requests so far: {seen}")
        for sock in select.select([tcp, udp], [], [], 0.05)[0]:
            if sock is udp:
                packet, peer = udp.recvfrom(65535)
                stream = io.BytesIO(packet)
                assert stream.read(3) == bytes(3)
                dst = target(stream)
                seen.append((UDP, dst))
                header = packet[: stream.tell()]
                body = stream.read()
                udp.sendto(header + (answer(body) if dst == DNS else body), peer)
                continue
            conn = stack.enter_context(tcp.accept()[0])
            conn.settimeout(4)
            with conn.makefile("rb") as stream:
                assert stream.read(3) == b"\x05\x01\0"
                conn.sendall(b"\x05\0")
                version, cmd, reserved = stream.read(3)
                assert (version, reserved) == (5, 0) and cmd in (1, 3)
                dst = target(stream)
                conn.sendall(b"\x05\0\0\x01" + relay)
                if cmd == 1:
                    seen.append((TCP, dst))
                    body = stream.read(int.from_bytes(stream.read(2), "big"))
                    conn.sendall(frame(answer(body) if dst == DNS else body))
                    conn.close()
    assert seen == CASES, seen


def host_state():
    return (
        socket.if_nameindex(),
        [
            ip(family, *args)
            for family in ("-4", "-6")
            for args in (("route", "show", "table", "all"), ("rule", "show"))
        ],
    )


def command(proxy, *args):
    drop = ["--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"]
    cli = [os.environ["XUDAO_BIN"], "exec", "-f", "file.yaml", "--proxy", proxy]
    return ["setpriv", *drop, "--", *cli, "--dns", DNS[0], "--", *args]


def bind_fixture(name):
    subprocess.run(["mount", "-n", "--bind", name, f"/{name}"], check=True, timeout=3)
    assert Path(name).samefile(f"/{name}")


def publish_resolver(server, nss):
    # Write only in the test directory, never through the absolute mount points.
    staged = Path("etc/new")
    staged.write_text(f"nameserver {server}\n")
    staged.replace("etc/resolv.conf")
    staged.write_text(nss)
    staged.replace("etc/nsswitch.conf")


def check_rejections(sock):
    marker = [sys.executable, "-IBc", "open('launched', 'x').close()"]
    invalid = ("Auto", "Backup", "Balance", "DIRECT", "REJECT", "Missing")
    for name in (*invalid, "Japan"):
        stdin = sock if name == "Japan" else None
        result = subprocess.run(
            command(name, *marker), stdin=stdin, timeout=5, capture_output=True
        )
        assert result.returncode > 0 and not Path("launched").exists(), result
        if stdin is not None:
            assert b"socket-backed stdio" in result.stderr, result


def exercise(loss, before, inherited):
    with ExitStack() as stack:
        tcp = listen(stack, TCP, PROXY)
        child = [sys.executable, "-IB", SCRIPT, "probe", loss, str(os.getuid())]
        cmd = command("Japan", *child, *namespaces())
        proc = subprocess.Popen(cmd, pass_fds=(inherited,))
        try:
            serve(stack, tcp, proc, Path(f"{loss}.ready"))
            assert host_state() == before, "host network changed during exec"
            publish_resolver("127.0.0.2", "hosts: files\n")
            Path("run/nscd").mkdir()
            if loss == "proxy":
                stack.close()
            else:
                proc.kill()
                assert proc.wait(timeout=3) == -signal.SIGKILL
            # The orphan must run fresh probes after SIGKILL, even with no stdio.
            Path(f"{loss}.go").touch()
            if loss == "proxy":
                assert proc.wait(timeout=15) == 37, proc.returncode
            wait_for(Path(f"{loss}.done").exists, f"child after {loss} loss", 15)
            Path("run/nscd").rmdir()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)


def host(*outer):
    assert os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")]
    assert all(a != b for a, b in zip(namespaces(), outer, strict=True))
    assert " shared:" not in Path("/proc/self/mountinfo").read_text()
    Path("run/user").mkdir(parents=True)
    Path("etc").mkdir()
    Path("etc/hosts").touch()
    bind_fixture("run")
    bind_fixture("etc")
    ip("link", "set", "lo", "up")
    for addr, _ in (V4, V6, DNS):
        ip("address", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")
    before = host_state()
    with ExitStack() as stack:
        # Never accept or drain these sockets. Even a failed direct attempt queues here.
        traps = [listen(stack, kind, dst) for kind, dst in CASES]
        for loss, mode in (("proxy", "direct"), ("supervisor", "rule")):
            publish_resolver("127.0.0.1", NSS)
            Path("file.yaml").write_text(f"mode: {mode}\n" + CONFIG)
            if loss == "proxy":
                check_rejections(traps[-1])
            else:
                # Exercise the staging fallback for an inherited /etc submount too.
                bind_fixture("etc/hosts")
            try:
                exercise(loss, before, traps[-1].fileno())
            finally:
                leaks = select.select(traps, [], [], 0)[0]
                assert not leaks, [(s.type, s.getsockname()) for s in leaks]
                assert host_state() == before, "host network changed after exec"
            print(f"ok: isolated exec, {loss} loss", flush=True)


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
    # Killing unshare also kills namespace PID 1 and all remaining descendants.
    with tempfile.TemporaryDirectory(prefix="xudao-exec-", dir="/tmp") as tmp:
        env = dict(
            PATH="/usr/sbin:/usr/bin:/sbin:/bin",
            HOME=tmp,
            LC_ALL="C",
            XUDAO_BIN=str(binary),
            RES_OPTIONS="timeout:1 attempts:1",
        )
        isolate = ["--user", "--map-current-user", "--net", "--mount", "--keep-caps"]
        reap = ["--pid", "--fork", "--kill-child", "--mount-proc"]
        runner = [sys.executable, "-IB", SCRIPT, "host", *namespaces()]
        subprocess.run(
            ["unshare", *isolate, "--propagation", "private", *reap, "--", *runner],
            cwd=tmp,
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=85,
            check=True,
        )


if __name__ == "__main__":
    sys.exit(main())
