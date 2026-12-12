#!/usr/bin/env python3
"""Opt-in Linux 6.18+ TCP admission E2E (ADR 0051).

sudo -n python3 -B tests/netns/linux_admission.py --run --bin /absolute/path/to/xudao

Use the trusted embedded build and prerequisites of ebpf_udp_socket.py.
Three private namespaces, two proxy permits and one excess client at a time.
"""

import argparse
import select
import signal
import socket
import sys
import time
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path

sys.dont_write_bytecode = True

import ebpf_tcp_socket as tcp
import ebpf_udp_socket as udp
from client import MIXED_PORT, socks_connect
from ebpf_bench import ROUTER_WAN4, interrupt
from ebpf_bench_traffic import DIRECT4, PROXY4, TCP_PORT, peer_key, peer_snapshot
from ebpf_dashboard import request
from linux_capacity import Failure, check
from local_tcp_direct import PRLIMIT, link_names, roundtrip, verify_service_process

MIXED = ("127.0.0.1", MIXED_PORT)
TARGET = (PROXY4, TCP_PORT)
SOFT_NOFILE = 259


def policy(tun, limit=2, target="RELAY"):
    # Give mixed and captured streams the same route to the private echo peer.
    base = udp.policy(tun, tcp_socket=True).partition("[[rules]]")[0]
    base = base.replace("[general]", f"[general]\nmax_tcp_connections = {limit}", 1)
    return (
        base
        + f'''[inbounds.mixed]
listen = "127.0.0.1:{MIXED_PORT}"

[api]
listen = "127.0.0.1:11090"
secret = "provider-test"

[[rules]]
type = "match"
target = "{target}"
'''
    )


class Admission:
    def __init__(self, limit=2):
        self.expected = dict(
            limit=limit,
            active=0,
            accepted=0,
            rejected=0,
            handshakeTimeouts=0,
            emfile=0,
            enfile=0,
        )

    def expect(self, active, *, pending=0, accepted=0, rejected=0, timeouts=0):
        # Pending handshakes own permits but have no connection-tracker row.
        self.expected["active"] = active
        self.expected["accepted"] += accepted
        self.expected["rejected"] += rejected
        self.expected["handshakeTimeouts"] += timeouts
        deadline = time.monotonic() + 2
        while True:
            snapshot = request("GET", "/connections", 200)
            stats = snapshot.get("tcpAdmission", {})
            actual = {key: stats.get(key) for key in self.expected}
            check(
                all(type(n) is int for n in actual.values()),
                "invalid tcpAdmission fields",
            )
            tracked = len(snapshot["connections"])
            if actual == self.expected and tracked == active - pending:
                return
            if time.monotonic() >= deadline:
                raise Failure(
                    f"expected {self.expected} with {active - pending} tracked, "
                    f"got {actual} with {tracked} tracked"
                )
            time.sleep(0.05)


def closed(stream, timeout):
    check(timeout > 0, "missed close deadline")
    stream.settimeout(timeout)
    try:
        check(not stream.recv(1), "unexpected data before close")
    except ConnectionResetError:
        pass  # Dropping a socket with unread input can send RST instead of FIN.


def reject(address):
    with socket.create_connection(address, 2) as stream:
        closed(stream, 1)


def expired(start, *streams):
    # Bound both ends of the window, including when two handshakes run together.
    early = start + 9.5 - time.monotonic()
    check(
        early > 0 and not select.select(streams, [], [], early)[0],
        "early handshake close",
    )
    for stream in streams:
        closed(stream, start + 12 - time.monotonic())


def trickle(counts):
    with (
        socket.create_connection(MIXED, 2) as http,
        socket.create_connection(MIXED, 2) as socks,
        socks.makefile("rb") as reply,
    ):
        start = time.monotonic()
        counts.expect(2, accepted=2, pending=2)
        # A fresh ten seconds after the first peek or method selection is too late.
        time.sleep(3)
        http.sendall(b"CONNECT ")
        socks.sendall(b"\x05\x01\x00")
        check(reply.read(2) == b"\x05\x00", "SOCKS negotiation failed")
        time.sleep(3)
        http.sendall(f"{PROXY4}:{TCP_PORT} HTTP/1.1\r\n".encode())
        socks.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(PROXY4))
        expired(start, http, socks)
        counts.expect(0, timeouts=2)


def exercise(args, router, client, control, tun, server):
    traffic = tcp.Traffic(router, control, "admission", combined=False)
    counts = Admission()
    counts.expect(0)
    args.stage = "partial HTTP and SOCKS5"
    trickle(counts)
    with ExitStack() as held:
        args.stage = "first byte and idle relay"
        with socks_connect(*TARGET) as mixed:
            roundtrip(mixed, b"before idle")
            with socket.create_connection(MIXED, 2) as silent:
                start = time.monotonic()
                counts.expect(2, accepted=2, pending=1)
                reject(MIXED)
                counts.expect(2, pending=1, rejected=1)
                expired(start, silent)
                counts.expect(1, timeouts=1)
            time.sleep(max(0, start + 10.25 - time.monotonic()))
            roundtrip(mixed, b"after idle")

            args.stage = "forwarded TCP and independent services"
            with udp.inside(client):
                forwarded = traffic.tcp(PROXY4, "forwarded", hold=held)
            counts.expect(2, accepted=1)
            with closing(HTTPConnection("127.0.0.1", 11090, timeout=2)) as api:
                api.request("GET", "/connections")
                check(
                    api.getresponse().status == 401, "unauthenticated controller access"
                )
            traffic.dns(DIRECT4)
            udp.Traffic(router, control, args.profile).dns(DIRECT4, forwarded=False)
            counts.expect(2)

            args.stage = "rule reload at capacity"
            udp.reload_config(*server, policy(tun, target="DIRECT"), True)
            reject(TARGET)
            counts.expect(2, rejected=1)
            roundtrip(forwarded, b"after rule reload")
            tcp.finish(mixed)
        counts.expect(1)

        args.stage = "private TCP socket and restart-only reload"
        local = traffic.tcp(PROXY4, "assigned", source=ROUTER_WAN4, hold=held)
        counts.expect(2, accepted=1)
        udp.reload_config(*server, policy(tun, limit=3, target="REJECT"), False)
        reject(MIXED)
        counts.expect(2, rejected=1)
        roundtrip(local, b"after rejected reload")
        tcp.finish(forwarded)
        counts.expect(1)

        args.stage = "reuse after close"
        with socks_connect(*TARGET) as replacement:
            roundtrip(replacement, b"still DIRECT")
            counts.expect(2, accepted=1)
            with udp.inside(client):
                reject(TARGET)
            counts.expect(2, rejected=1)
            tcp.finish(replacement)
        counts.expect(1)
        tcp.finish(local)
    counts.expect(0)
    # Both pre-reload streams used RELAY. Only the new local and mixed streams
    # should reach the DIRECT peer, even after the rejected policy change.
    check(
        peer_snapshot(control)
        == {
            peer_key("socks_tcp", *TARGET): 2,
            peer_key("wan_tcp", *TARGET, ROUTER_WAN4): 2,
        },
        "unexpected peer deliveries across reloads",
    )


def run(args):
    with udp.socket_fixture(args, "xdad") as fixture:
        router, client, _, control, tun, _ = fixture
        links = link_names(router)
        tcp.install_witness(router, "admission")

        class LowNofile:
            # Apply the soft limit only to the second service, before exec.
            def at(self, *command):
                return router.at(PRLIMIT, f"--nofile={SOFT_NOFILE}:", "--", *command)

        for name, launcher, limit in (
            ("shared", router, 2),
            ("clamp", LowNofile(), 65536),
        ):
            args.stage = f"{name} startup"
            state = control.parent / name
            with udp.service(
                launcher, args.bin, control.parent, name, policy(tun, limit), bpf=True
            ) as server:
                daemon, config, log = server
                udp.wait_log(daemon, log, "xudao is running")
                layout = dict(config=config, state=state, home=state, tmp=state)
                check(
                    verify_service_process(daemon.pid, args.bin, layout),
                    "wrong service profile",
                )
                udp.check_topology(router, links, tun, args.profile, tcp_socket=True)
                with udp.inside(router):
                    if name == "shared":
                        exercise(args, router, client, control, tun, server)
                    else:
                        Admission(SOFT_NOFILE // 4).expect(0)
                args.stage = f"{name} shutdown"
                tcp.stop(daemon)
            udp.check_topology(router, links, tun, "off")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--run", action="store_true", help="opt in to privileged testing"
    )
    parser.add_argument(
        "--bin", type=Path, help="absolute path to a trusted xudao binary"
    )
    parser.set_defaults(profile="no-plan", stage="private fixture")
    args = parser.parse_args()
    if not args.run:
        print("SKIP: pass --run to opt in", file=sys.stderr)
        return 77
    if not args.bin or not args.bin.is_absolute() or not args.bin.is_file():
        parser.error("--bin must be an absolute path to a trusted xudao binary")
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupt)
    signal.alarm(75)
    try:
        # Shared helpers can include daemon logs and response bodies on failure.
        with redirect_stdout(None), redirect_stderr(None):
            run(args)
    except (Exception, KeyboardInterrupt) as error:
        reason = str(error) if isinstance(error, Failure) else type(error).__name__
        print(f"FAIL {args.stage}: {reason}", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    print("PASS: shared TCP admission, handshake deadlines, reload, DNS/API and NOFILE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
