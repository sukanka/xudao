#!/usr/bin/env python3
r"""Opt-in Linux 6.18+ transparent UDP pressure and continuity check (ADR 0054).

sudo -n python3 -B tests/netns/linux_udp_capacity.py --run --bin /absolute/path/to/xudao \
    --clients 64 --payload-size 1200 --profile both

Use the trusted build and private namespace prerequisites of ebpf_udp_socket.py.
Add --allow-large above 256 clients. Only --baseline permits missing udpQueues.
One JSON record per profile separates numbered echo bursts from deliberately
unanswered traffic. At 1200 bytes with >=128 clients, fill the shared ingress
budget. Smaller cases fill per-flow slots. No throughput or RTT pass threshold.
"""

import argparse
import os
import resource
import signal
import socket
import sys
import time
from collections import Counter
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from dataclasses import dataclass
from http.client import HTTPConnection
from itertools import batched
from pathlib import Path
from selectors import EVENT_READ, DefaultSelector

sys.dont_write_bytecode = True

import ebpf_udp_socket as udp
from client_forwarded import query
from ebpf_bench import counter_delta, daemon_cpu, daemon_ticks, emit, interrupt
from ebpf_bench_traffic import (
    DIRECT4,
    DIRECT6,
    HEADER,
    SOCKS_IP,
    UDP_PORT,
    peer_key,
    peer_snapshot,
    report,
)
from ebpf_dashboard import request
from ebpf_tcp_socket import INBOUND_PORT, stop
from linux_capacity import Failure, check, sample
from local_tcp_direct import chain, link_names, verify_service_process

LIMITS = {"ingress": 32 << 20, "replies": 16 << 20}
HOLD_PORT = 11081
BURST = 4
FLOW_SLOTS = 256


def policy(tun, sockets, reloaded=False):
    text = udp.policy(tun, required=sockets, udp_socket=sockets)
    base, _, _ = text.partition("[[rules]]")
    probe, normal = ("DIRECT", "DIRECT") if reloaded else ("HOLD", "RELAY")
    return (
        base
        + f'''[api]
listen = "127.0.0.1:11090"
secret = "provider-test"

[outbounds.HOLD]
type = "socks5"
server = "{SOCKS_IP}"
port = {HOLD_PORT}

[[rules]]
type = "ip-cidr"
value = "{DIRECT4}/32"
target = "{probe}"
[[rules]]
type = "ip-cidr"
value = "{DIRECT6}/128"
target = "{probe}"
[[rules]]
type = "match"
target = "{normal}"
'''
    )


@dataclass
class Flow:
    number: int
    sock: socket.socket
    source: tuple
    target: tuple

    def send(self, sequence, size):
        packet = HEADER.pack(self.number, sequence).ljust(size, b"\0")
        check(self.sock.sendto(packet, self.target) == size, "short UDP send")
        return packet


def echo(flows, first, size, pid):
    # Keep at most 32 datagrams outstanding, even at 4096 live source ports.
    latencies = []
    with DefaultSelector() as replies:
        for flow in flows:
            replies.register(flow.sock, EVENT_READ, flow.target)
        ticks = daemon_ticks(pid)
        start = time.monotonic_ns()
        for batch in batched(flows, 8):
            pending = {}
            for flow in batch:
                for seq in range(first, first + BURST):
                    sent = time.monotonic_ns()
                    packet = flow.send(seq, size)
                    pending[flow.sock, packet] = sent
            while pending:
                ready = replies.select(3)
                check(ready, f"missing {len(pending)} UDP echoes in batch")
                for key, _ in ready:
                    data, sender = key.fileobj.recvfrom(size + 1)
                    sent = pending.pop((key.fileobj, data), None)
                    check(sender[:2] == key.data, "wrong UDP reply source")
                    check(sent is not None, "wrong or duplicate UDP payload/sequence")
                    latencies.append(time.monotonic_ns() - sent)
        elapsed = time.monotonic_ns() - start
        check(not replies.select(0), "unexpected trailing UDP reply")
    count = len(flows) * BURST
    result = report(count, count, latencies, size, elapsed)
    result["cpu"] = daemon_cpu(
        pid, ticks, daemon_ticks(pid), os.sysconf("SC_CLK_TCK"), count
    )
    return result


def pressure(listener, held, flows, depth, size):
    # Each accepted greeting proves the daemon has pinned a snapshot. Withhold
    # method selection until after reload, then close to cancel all pending dials.
    for flow in flows:
        flow.send(0, size)
        conn, _ = listener.accept()
        held.enter_context(conn)
        conn.settimeout(3)
        with conn.makefile("rb") as greeting:
            check(greeting.read(3) == b"\x05\x01\x00", "unexpected SOCKS greeting")
    for seq in range(1, depth):
        for flow in flows:
            flow.send(seq, size)
        time.sleep(0.001)  # Pace the finite burst independently of daemon speed.


def validate_queues(queues, previous, allowed):
    def counter(group, key):
        value = group.get(key)
        check(type(value) is int and value >= 0, f"invalid udpQueues {key}")
        return value

    check(isinstance(queues, dict), "invalid udpQueues")
    for name, limit in LIMITS.items():
        stats = queues.get(name)
        check(isinstance(stats, dict), f"missing udpQueues {name}")
        check(counter(stats, "limitBytes") == limit, f"wrong {name} limit")
        peak = counter(stats, "peakBytes")
        check(counter(stats, "chargedBytes") <= peak <= limit, f"{name} outside budget")
        for key in ("peakBytes", "byteDrops"):
            check(
                counter(stats, key) >= previous.get(name, {}).get(key, 0),
                f"{name} {key} reset",
            )
    for key in ("flowDrops", "ingressSlotDrops", "writerSlotDrops"):
        check(counter(queues, key) >= previous.get(key, 0), f"{key} reset")
    check(
        queues["flowDrops"]
        == queues["writerSlotDrops"]
        == queues["replies"]["byteDrops"]
        == 0,
        "unexpected flow or reply drops",
    )
    if allowed != "bytes":
        check(queues["ingress"]["byteDrops"] == 0, "unexpected ingress byte drops")
    if allowed != "slots":
        check(queues["ingressSlotDrops"] == 0, "unexpected ingress slot drops")


def snapshot(result, count, pressure=None):
    deadline = time.monotonic() + 4
    while True:
        data = request("GET", "/connections", 200)
        rows = data["connections"]
        settled = len(rows) == count
        if "udpQueues" not in data:
            check(
                result["baseline"] and not result.get("udpQueues"), "missing udpQueues"
            )
            result["udpQueues"] = None
        else:
            queues = data["udpQueues"]
            previous = result.get("udpQueues") or {}
            validate_queues(queues, previous, result.get("pressure", {}).get("kind"))
            result["udpQueues"] = queues
            ingress = queues["ingress"]
            charged = ingress["chargedBytes"]
            settled &= queues["replies"]["chargedBytes"] == 0
            if pressure and previous:
                check(
                    charged >= previous["ingress"]["chargedBytes"],
                    "lost held ingress charge",
                )
            if pressure == "bytes":
                settled &= (
                    charged + result["payload_size"] > LIMITS["ingress"]
                    and ingress["byteDrops"] > 0
                )
            elif pressure == "slots":
                settled &= (
                    charged >= FLOW_SLOTS * result["payload_size"]
                    and queues["ingressSlotDrops"] > 0
                )
            else:
                settled &= charged == 0
        if settled:
            return rows
        check(
            time.monotonic() < deadline,
            f"expected {count} flows and {pressure or 'drained'} queues, got {len(rows)} flows",
        )
        time.sleep(0.05)


def verify(rows, live, extra=(), route=None):
    expected = {(f.source, f.target): "RELAY" for f in live}
    expected.update({(f.source, f.target): route for f in extra})
    ids = {}
    for row in rows:
        meta = row["metadata"]
        source = meta["sourceIP"], int(meta["sourcePort"])
        target = meta["destinationIP"], int(meta["destinationPort"])
        check(
            meta["network"] == "udp"
            and meta["type"] == "Tun"
            and meta["inboundName"] == "capture"
            and meta["inboundPort"] == INBOUND_PORT
            and expected.pop((source, target), None) == row["chains"][0],
            "wrong or duplicate captured UDP tuple or route",
        )
        if row["chains"][0] == "RELAY":
            ids[source] = row["id"]
    check(not expected, "missing captured UDP tuple")
    return ids


def exercise(args, server, control, listener, reload_text, result):
    pid = server[0].pid
    size, count = args.payload_size, args.clients
    # 128 * 240 * 1200 exceeds 32 MiB without filling any 256-slot channel.
    # Even the largest slot case stays below 19 MiB of queued payload.
    if size == 1200 and count >= 128:
        kind, width, depth = "bytes", 128, 240
    else:
        kind, width, depth = "slots", min(count, 64), FLOW_SLOTS + 32
    with ExitStack() as clients:
        live, extra = [], []
        expected = Counter()
        for i in range(count):
            proxy, direct, _, _, gateway = udp.FAMILIES[i % 2]
            sock = clients.enter_context(udp.udp_socket(proxy))
            source = gateway, sock.getsockname()[1]
            live.append(Flow(i, sock, source, (proxy, UDP_PORT)))
            expected[peer_key("socks_udp", proxy, UDP_PORT)] += 2 * BURST
            if i < width:
                extra.append(Flow(count + i, sock, source, (direct, UDP_PORT)))
                expected[peer_key("wan_udp", direct, UDP_PORT, gateway)] += BURST

        result["stage"] = "open"
        result["before"] = echo(live, 0, size, pid)
        ids = verify(snapshot(result, count), live)
        sample(pid, result, "active")
        with ExitStack() as held:
            result["stage"] = "pressure"
            result["pressure"] = dict(kind=kind, flows=width, offered=width * depth)
            pressure(listener, held, extra, depth, size)
            rows = snapshot(result, count + width, kind)
            check(
                verify(rows, live, extra, "HOLD") == ids, "flow replaced under pressure"
            )
            sample(pid, result, "pressure")
            result["stage"] = "reload"
            udp.reload_config(*server, reload_text, True)
            rows = snapshot(result, count + width, kind)
            check(verify(rows, live, extra, "HOLD") == ids, "flow replaced on reload")
            if queues := result["udpQueues"]:
                result["pressure"]["chargedBytes"] = queues["ingress"]["chargedBytes"]

        result["stage"] = "recovery"
        verify(snapshot(result, count), live)
        result["after"] = echo(live, BURST, size, pid)
        result["reuse"] = echo(extra, depth, size, pid)
        rows = snapshot(result, count + width)
        check(
            verify(rows, live, extra, "DIRECT") == ids, "old UDP flow lost continuity"
        )
        check(peer_snapshot(control) == expected, "wrong SOCKS or DIRECT deliveries")
        result["stage"] = "close"
        request("DELETE", "/connections", 204)
        snapshot(result, 0)
        if queues := result["udpQueues"]:
            check(
                all(queues[k]["peakBytes"] >= size for k in LIMITS),
                "missing UDP queue peaks",
            )
        sample(pid, result, "recovered")


def run(args, profile, result):
    sockets = profile == "socket"
    mode = "no-plan" if sockets else "hybrid"
    with udp.socket_fixture(args, "xduc") as fixture, ExitStack() as stack:
        router, client, peer, control, tun, has_tun = fixture
        check(sockets or has_tun, "hybrid needs an already available TUN")
        links = link_names(router)
        with udp.inside(peer):
            listener = stack.enter_context(socket.socket())
            listener.bind((SOCKS_IP, HOLD_PORT))
            listener.listen(8)
            listener.settimeout(3)
        if not sockets:
            router.run(
                "nft",
                f"""add table inet capacity
add chain inet capacity observe {{ type filter hook output priority 10; }}
add rule inet capacity observe meta mark 0x2 udp dport {UDP_PORT} counter""",
            )

        def paths():
            if sockets:
                return udp.path_counts(router)
            (rule,) = chain(router, "capacity", "observe")
            return {"tun": udp.rule_counter(rule)["packets"]}

        result["stage"] = "startup"
        with udp.service(
            router, args.bin, control.parent, profile, policy(tun, sockets), bpf=True
        ) as server:
            daemon, config, log = server
            udp.wait_log(daemon, log, "xudao is running")
            state = control.parent / profile
            layout = dict(config=config, state=state, home=state, tmp=state)
            check(
                verify_service_process(daemon.pid, args.bin, layout),
                "wrong service profile",
            )
            programs = udp.check_topology(router, links, tun, mode)
            with udp.inside(router):
                with closing(HTTPConnection("127.0.0.1", 11090, timeout=3)) as api:
                    api.request("GET", "/connections")
                    check(
                        api.getresponse().status == 401,
                        "unauthenticated controller access",
                    )
                snapshot(result, 0)
                sample(daemon.pid, result, "idle")
                result["stage"] = "forwarded DNS"
                with udp.inside(client):
                    check(
                        query("socket.test", 0x4567, (DIRECT4, 53)) == "192.0.2.53",
                        "wrong forwarded DNS answer",
                    )
                before = paths()
                exercise(
                    args,
                    server,
                    control,
                    listener,
                    policy(tun, sockets, reloaded=True),
                    result,
                )
            result["stage"] = "paths"
            packets = counter_delta(before, paths())
            result["packets"] = packets
            offered = result["pressure"]["offered"] + sum(
                result[k]["sent"] for k in ("before", "after", "reuse")
            )
            check(
                {k: v for k, v in packets.items() if v}
                == {"assigned" if sockets else "tun": offered},
                "wrong UDP capture counters",
            )
            check(
                udp.check_topology(router, links, tun, mode) == programs,
                "TCX link changed",
            )
            result["stage"] = "cleanup"
            stop(daemon)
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
        "--bin", type=Path, help="absolute path to a trusted Linux xudao build"
    )
    parser.add_argument(
        "--profile", choices=("socket", "hybrid", "both"), default="both"
    )
    parser.add_argument("--clients", type=int, default=64)
    parser.add_argument("--payload-size", type=int, choices=(64, 1200), default=1200)
    parser.add_argument(
        "--allow-large", action="store_true", help="allow 257..4096 clients"
    )
    parser.add_argument(
        "--baseline", action="store_true", help="permit a build without udpQueues"
    )
    args = parser.parse_args()
    if not args.run:
        print("SKIP: pass --run to opt in", file=sys.stderr)
        return 77
    if not 1 <= args.clients <= 4096 or (args.clients > 256 and not args.allow_large):
        parser.error("--clients requires 1..4096 and --allow-large above 256")
    if not args.bin or not args.bin.is_absolute() or not args.bin.is_file():
        parser.error("--bin must be an absolute path to a trusted xudao binary")
    if sys.platform != "linux" or os.geteuid() or not hasattr(os, "setns"):
        parser.error("requires Linux, root and Python 3.12+")
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if limit != resource.RLIM_INFINITY and limit < args.clients * 2 + 192:
        parser.error("insufficient file descriptor limit, reduce --clients")
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, interrupt)
    for profile in ("socket", "hybrid") if args.profile == "both" else (args.profile,):
        result = dict(
            profile=profile,
            clients=args.clients,
            payload_size=args.payload_size,
            baseline=args.baseline,
            stage="setup",
        )
        signal.alarm(60)
        try:
            # Shared helpers can print logs and controller response bodies on failure.
            with redirect_stdout(None), redirect_stderr(None):
                run(args, profile, result)
            result["stage"] = "pass"
        except (Exception, KeyboardInterrupt) as error:
            result["error"] = (
                str(error) if isinstance(error, Failure) else type(error).__name__
            )
        finally:
            signal.alarm(0)
        emit("linux_udp_capacity", **result)
        if "error" in result:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
