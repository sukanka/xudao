#!/usr/bin/env python3
"""Test Linux TCP capture families and DNS redirects in private namespaces."""

import contextlib
import errno
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

TARGETS = ("198.51.100.2", "2001:db8::2")
UPSTREAMS = ("198.51.100.3", "2001:db8::3")
DIRECT = "192.0.2.10"
REDIRECTED = "192.0.2.20"
TPROXY_PORT = 17893
ECHO_PORT = 19090
PROXY_LINK_LOCAL = "fe80::11"
PEER_LINK_LOCAL = "fe80::12"


def read_frame(connection):
    size = struct.unpack("!H", read_exact(connection, 2))[0]
    return read_exact(connection, size)


def read_exact(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError("short DNS TCP message")
        data.extend(chunk)
    return bytes(data)


def answer(request, ip):
    header = request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return header + request[12:] + record


def frame(message):
    return struct.pack("!H", len(message)) + message


def serve():
    def echo(listener):
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(4)
                conn.sendall(read_exact(conn, 4))
                conn.recv(1)  # Keep the connection live for the metadata check.

    def tcp(listener, ip):
        while True:
            conn, _ = listener.accept()
            print("tcp", listener.getsockname()[0], flush=True)
            with conn:
                conn.settimeout(2)
                conn.sendall(frame(answer(read_frame(conn), ip)))

    def udp(listener, ip):
        while True:
            request, peer = listener.recvfrom(4096)
            print("udp", listener.getsockname()[0], flush=True)
            listener.sendto(answer(request, ip), peer)

    for addresses, ip in ((TARGETS, DIRECT), (UPSTREAMS, REDIRECTED)):
        for family, address in zip((socket.AF_INET, socket.AF_INET6), addresses):
            if addresses == TARGETS:
                listener = socket.create_server((address, ECHO_PORT), family=family)
                threading.Thread(target=echo, args=(listener,), daemon=True).start()
            for kind, handler in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
                listener = socket.socket(family, kind)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((address, 53))
                if kind == socket.SOCK_STREAM:
                    listener.listen()
                threading.Thread(target=handler, args=(listener, ip), daemon=True).start()
    print("ready", flush=True)
    signal.pause()


def client(*, drop_ipv6=False):
    # A new name for each query forces both TCP and UDP to use the resolver.
    for family, target in zip((socket.AF_INET, socket.AF_INET6), TARGETS):
        for protocol, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
            for mark in (0, 4):
                with socket.socket(family, kind) as conn:
                    blocked = drop_ipv6 and family == socket.AF_INET6 and not mark
                    conn.settimeout(1 if blocked else 4)
                    if mark:
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
                    name = f"{protocol}-{mark}-{family}".encode()
                    request = struct.pack("!6H", 0x3210, 0x0100, 1, 0, 0, 0)
                    request += bytes([len(name)]) + name + b"\x04test\x00\x00\x01\x00\x01"
                    context = f"{protocol.upper()} {target}:53 mark={mark}"
                    try:
                        conn.connect((target, 53))
                        if protocol == "tcp":
                            conn.sendall(frame(request))
                            response = read_frame(conn)
                        else:
                            conn.sendall(request)
                            response = conn.recv(4096)
                    except OSError as error:
                        # OUTPUT drops can fail the send immediately or leave it unanswered.
                        if blocked and (
                            error.errno == errno.EPERM
                            or isinstance(error, TimeoutError)
                        ):
                            continue
                        raise RuntimeError(f"{context}: {error}") from error
                    assert not blocked, f"{context}: expected a drop, got {response!r}"
                    want = DIRECT if mark else REDIRECTED
                    assert (
                        response[:2] == request[:2] and response[6:8] == b"\x00\x01"
                    ), context
                    actual = socket.inet_ntoa(response[-4:])
                    assert actual == want, f"{context}: expected {want}, got {actual}"


def scoped_client(port):
    interface = socket.if_nametoindex("dns-s")
    for client_ip, client_scope, server_ip, server_scope in (
        (PEER_LINK_LOCAL, interface, PROXY_LINK_LOCAL, interface),
        (PEER_LINK_LOCAL, interface, "2001:db8::1", 0),
        (TARGETS[1], 0, PROXY_LINK_LOCAL, interface),
    ):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as conn:
            conn.settimeout(2)
            conn.bind((client_ip, 0, 0, client_scope))
            request = struct.pack("!6H", 0x4321, 0x0100, 1, 0, 0, 0)
            request += b"\x06scoped\x04test\x00\x00\x01\x00\x01"
            server = (server_ip, port, 0, server_scope)
            conn.sendto(request, server)
            try:
                response, source = conn.recvfrom(4096)
            except OSError as error:
                raise RuntimeError(f"UDP {client_ip} to {server}: {error}") from error
            assert (source[0], source[1], source[3]) == (server_ip, port, server_scope), source
            assert response[:2] == request[:2] and response[6:8] == b"\x00\x01", response
            assert socket.inet_ntoa(response[-4:]) == REDIRECTED, response


def tcp_client(families):
    from ebpf_dashboard import request

    for version, address in zip("46", TARGETS):
        for mark in (0, 4):
            family = socket.AF_INET if version == "4" else socket.AF_INET6
            with socket.socket(family, socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                if mark:
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
                conn.connect((address, ECHO_PORT))
                conn.sendall(b"test")
                assert read_exact(conn, 4) == b"test"
                rows = request("GET", "/connections", 200)["connections"]
                matches = [
                    meta for row in rows
                    if (meta := row["metadata"])["network"] == "tcp"
                    and (meta["sourceIP"], int(meta["sourcePort"])) == conn.getsockname()[:2]
                ]
                if mark or version not in families:
                    assert not matches, (address, mark, matches)
                else:
                    (meta,) = matches
                    assert meta["type"] == "Redir", meta
                    assert (meta["destinationIP"], int(meta["destinationPort"])) == (address, ECHO_PORT), meta


def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def netns(ns, *args):
    return ("ip", "netns", "exec", ns, *args)


@contextlib.contextmanager
def process(args, log):
    with log.open("w") as output, subprocess.Popen(args, stdout=output, stderr=output) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def wait_ready(child, log, text):
    for _ in range(100):
        if child.poll() is not None:
            break
        if text in log.read_text():
            return
        time.sleep(0.05)
    raise RuntimeError(f"startup failed: {log.read_text()[-3000:]}")


def check_cleanup(ns, dns_port):
    listing = run(*netns(ns, "env", "LC_ALL=C", "nft", "list", "table", "inet", "xudao"), check=False)
    assert listing.returncode and "No such file or directory" in listing.stderr, listing
    for family in ("-4", "-6"):
        rules = run(*netns(ns, "ip", family, "rule", "show")).stdout
        for table in ("2023", "2024"):
            assert f"lookup {table}" not in rules, rules
            route = run(*netns(ns, "env", "LC_ALL=C", "ip", family, "route", "show", "table", table), check=False)
            assert not route.stdout, route.stdout
            assert route.returncode == 0 or "FIB table does not exist" in route.stderr, route
    for port in (dns_port, TPROXY_PORT):
        sockets = run(*netns(ns, "ss", "-H", "-ltun", f"sport = :{port}")).stdout
        assert not sockets, sockets


def write_config(temp, listen, upstream, tproxy_host="0.0.0.0"):
    # Only the echo port is allowed so a generic redirect cannot mask a DNS miss.
    config = temp / "tproxy.toml"
    config.write_text(f'''version = 1

[[rules]]
type = "dst-port"
value = {ECHO_PORT}
target = "DIRECT"

[[rules]]
type = "match"
target = "reject"

[inbounds.tproxy]
listen = "{tproxy_host}:{TPROXY_PORT}"
transparent = true

[tun]
enable = false

[dns]
enable = true
listen = "{listen}"
nameservers = ["{upstream}:53"]
''')
    return config


def test_tcp_families(ns, binary, temp, upstream):
    for host, only_v6, families in (
        ("[::1]", 0, "6"),
        ("[::]", 1, "6"),
        ("[::]", 0, "46"),
        ("[::ffff:127.0.0.1]", 0, "4"),
        ("127.0.0.1", 0, "4"),
        ("0.0.0.0", 1, "46"),
    ):
        run(*netns(ns, "sysctl", "-qw", f"net.ipv6.bindv6only={only_v6}"))
        config = write_config(temp, "127.0.0.1:11053", upstream, tproxy_host=host)
        with config.open("a") as output:
            output.write('\n[api]\nlisten = "127.0.0.1:11090"\nsecret = "provider-test"\n')
        log = temp / "xudao.log"
        with process(netns(ns, binary, "run", "-f", str(config)), log) as child:
            wait_ready(child, log, "xudao is running")
            pre = run(*netns(ns, "nft", "list", "chain", "inet", "xudao", "prerouting")).stdout
            for version, proto in (("4", "ip"), ("6", "ip6")):
                assert (f"tproxy {proto} to :{TPROXY_PORT}" in pre) == (version in families), pre
                rules = run(*netns(ns, "ip", f"-{version}", "rule", "show")).stdout
                assert ("lookup 2023" in rules) == (version in families), rules
            for args in (("tcp-client", families), ("client",)):
                result = run(*netns(ns, sys.executable, "-B", __file__, *args), check=False)
                assert result.returncode == 0, result.stderr + log.read_text()[-3000:]
            child.terminate()
            assert child.wait(timeout=5) == 0, log.read_text()[-3000:]
        check_cleanup(ns, 11053)
        covered = "/".join(f"IPv{version}" for version in families)
        print(f"TCP {host} bindv6only={only_v6} captured {covered}: passed", flush=True)


def test_case(ns, peer, binary, temp, listen, only_v6, siblings, upstream):
    run(*netns(ns, "sysctl", "-qw", f"net.ipv6.bindv6only={only_v6}"))
    config = write_config(temp, listen, upstream)
    log = temp / "xudao.log"
    with process(netns(ns, binary, "run", "-f", str(config)), log) as child:
        wait_ready(child, log, "xudao is running")
        dns_line = next(line for line in log.read_text().splitlines() if "inbound=dns " in line)
        dns_port = int(dns_line.rsplit(":", 1)[1])
        assert dns_port != 0, dns_line
        # REDIRECT alone cannot tell a loopback sibling from a new wildcard.
        sockets = run(*netns(ns, "ss", "-H", "-ltun", f"sport = :{dns_port}")).stdout
        bound = {(row[0], row[4]) for row in map(str.split, sockets.splitlines())}
        for address in siblings:
            for protocol in ("tcp", "udp"):
                assert (protocol, f"{address}:{dns_port}") in bound, (listen, sockets)
        rules = run(*netns(ns, "nft", "list", "table", "inet", "xudao")).stdout
        assert "output_udp" not in rules, rules
        client_run = run(*netns(ns, sys.executable, __file__, "client"), check=False)
        assert client_run.returncode == 0, client_run.stderr + log.read_text()[-3000:]
        if listen == "[::]:0" and only_v6:
            scoped = run(*netns(peer, sys.executable, __file__, "scoped-client", str(dns_port)), check=False)
            assert scoped.returncode == 0, scoped.stderr + log.read_text()[-3000:]
        child.terminate()
        assert child.wait(timeout=5) == 0, log.read_text()[-3000:]
    check_cleanup(ns, dns_port)
    print(f"{listen} bindv6only={only_v6}: passed", flush=True)


def expect_dns_failure(ns, binary, temp, config):
    log = temp / "xudao.log"
    with process(netns(ns, binary, "run", "-f", str(config)), log) as child:
        try:
            status = child.wait(timeout=5)
        except subprocess.TimeoutExpired as error:
            raise AssertionError(
                f"DNS capture did not fail closed: {log.read_text()[-3000:]}"
            ) from error
    output = log.read_text()
    assert status > 0 and "xudao is running" not in output, output
    assert "dns" in output.partition("failed to start listeners")[2].lower(), output


def test_unavailable(ns, binary, temp, peer_log):
    port = 11053
    upstream = f"udp://{UPSTREAMS[0]}"
    config = write_config(temp, f"127.0.0.1:{port}", upstream)
    mock = Path(__file__).with_name("mock_dns.py")
    for protocol in ("udp", "tcp"):
        log = temp / "blocker.log"
        args = netns(ns, sys.executable, str(mock), "::1", str(port), protocol)
        with process(args, log) as blocker:
            wait_ready(blocker, log, "mock DNS listening")
            expect_dns_failure(ns, binary, temp, config)
            assert blocker.poll() is None, log.read_text()
        check_cleanup(ns, port)
        print(f"occupied {protocol} sibling on [::1]:{port}: failed closed", flush=True)

    # The peer remains reachable over IPv6, but a wildcard bind no longer
    # guarantees ::1 delivery. Avoid needing an unrelated IPv6 TPROXY route.
    run(*netns(ns, "sysctl", "-qw", "net.ipv6.conf.lo.disable_ipv6=1"))
    config = write_config(temp, f"[::]:{port}", upstream, tproxy_host="127.0.0.1")
    log = temp / "xudao.log"
    with process(netns(ns, binary, "run", "-f", str(config)), log) as child:
        wait_ready(child, log, "xudao is running")
        rules = run(
            *netns(ns, "nft", "list", "chain", "inet", "xudao", "output_nat")
        ).stdout
        for protocol in ("udp", "tcp"):
            assert f"meta nfproto ipv6 {protocol} dport 53 drop" in rules, rules

        # Only the marked control for each transport may reach the IPv6 peer.
        with peer_log.open() as events:
            events.seek(0, os.SEEK_END)
            result = run(
                *netns(ns, sys.executable, __file__, "client-drop-v6"), check=False
            )
            assert result.returncode == 0, result.stderr + log.read_text()[-3000:]
            received = events.read().splitlines()
        for protocol in ("udp", "tcp"):
            assert received.count(f"{protocol} {TARGETS[1]}") == 1, received
        child.terminate()
        assert child.wait(timeout=5) == 0, log.read_text()[-3000:]
    check_cleanup(ns, port)
    print(
        "IPv6 loopback unavailable: IPv6 dropped, IPv4 redirected, marks bypassed",
        flush=True,
    )


def main():
    root = Path(__file__).resolve().parents[2]
    if os.geteuid() != 0:
        raise SystemExit("run with sudo: network namespaces and nftables require root")
    binary = Path(os.environ.get("XUDAO_BIN", root / "target/debug/xudao")).resolve(strict=True)
    proxy, peer = (f"xudao-dns-{os.getpid()}-{suffix}" for suffix in ("p", "s"))
    namespaces = []
    try:
        for ns in (proxy, peer):
            run("ip", "netns", "add", ns)
            namespaces.append(ns)
            run(*netns(ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0"))
            run(*netns(ns, "ip", "link", "set", "lo", "up"))
        run(*netns(proxy, "ip", "link", "add", "dns-p", "type", "veth", "peer", "name", "dns-s", "netns", peer))
        for ns, dev, v4, v6 in (
            (proxy, "dns-p", "198.51.100.1", "2001:db8::1"),
            (peer, "dns-s", TARGETS[0], TARGETS[1]),
            (peer, "dns-s", UPSTREAMS[0], UPSTREAMS[1]),
        ):
            run(*netns(ns, "ip", "addr", "add", f"{v4}/24", "dev", dev))
            run(*netns(ns, "ip", "-6", "addr", "add", f"{v6}/64", "dev", dev, "nodad"))
            run(*netns(ns, "ip", "link", "set", dev, "up"))
        for ns, dev, address in (
            (proxy, "dns-p", PROXY_LINK_LOCAL),
            (peer, "dns-s", PEER_LINK_LOCAL),
        ):
            run(*netns(ns, "ip", "-6", "addr", "add", f"{address}/64", "dev", dev, "nodad"))
        with tempfile.TemporaryDirectory(prefix="xudao-tproxy-dns-") as directory:
            temp = Path(directory)
            log = temp / "peer.log"
            with process(netns(peer, sys.executable, __file__, "serve"), log) as child:
                wait_ready(child, log, "ready")
                udp4, udp6 = f"udp://{UPSTREAMS[0]}", f"udp://[{UPSTREAMS[1]}]"
                v4, v6 = "127.0.0.1", "[::1]"
                test_tcp_families(proxy, binary, temp, udp4)
                for listen, only_v6, siblings, upstream in (
                    ("127.0.0.1:0", 0, (v6,), udp4),
                    ("0.0.0.0:0", 0, (v6,), udp4),
                    ("[::ffff:127.0.0.1]:0", 0, (v6,), udp4),
                    ("[::1]:0", 0, (v4,), f"tcp://[{UPSTREAMS[1]}]"),
                    ("[::]:0", 1, (v4,), udp6),
                    ("[::]:0", 0, (), udp6),
                    ("198.51.100.1:0", 0, (v4, v6), udp4),
                    ("[2001:db8::1]:0", 0, (v4, v6), udp6),
                ):
                    test_case(
                        proxy, peer, binary, temp, listen, only_v6, siblings, upstream
                    )
                test_unavailable(proxy, binary, temp, log)
    except subprocess.CalledProcessError as error:
        raise RuntimeError(error.stderr) from error
    finally:
        for ns in reversed(namespaces):
            run("ip", "netns", "del", ns)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        serve()
    elif sys.argv[1:] == ["client"]:
        client()
    elif sys.argv[1:2] == ["tcp-client"]:
        tcp_client(sys.argv[2])
    elif sys.argv[1:] == ["client-drop-v6"]:
        client(drop_ipv6=True)
    elif sys.argv[1:2] == ["scoped-client"]:
        scoped_client(int(sys.argv[2]))
    else:
        main()
