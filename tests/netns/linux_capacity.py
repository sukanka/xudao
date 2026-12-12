#!/usr/bin/env python3
"""Opt-in Linux 6.18+ TCP capacity check in disposable network namespaces.

sudo -n python3 -B tests/netns/linux_capacity.py --run --bin /absolute/path/to/xudao

Use a trusted embedded build and the prerequisites of ebpf_udp_socket.py.
The hybrid profile also needs an already available TUN. Both use the same
single-worker service and private SOCKS/echo peer. No host or URL arguments.

Each client exchanges one 16-byte frame per second. At halfway, recycle two
small batches around a SOCKS-to-DIRECT reload, keeping the other streams live.
One JSON result per profile reports client-side connect, first echo (includes
proxy setup) and steady echo RTT in microseconds. Each verified first echo
counts as a successful socket, including replacements. FD peaks are sampled,
RSS peaks use VmHWM. Recovery is measured three seconds after close.

Add --profile socket --seconds 3600 for an hour. Both profiles share a 3600 s
hold budget, plus at most 60 s overhead per profile. Stop at the first failure.
"""

import argparse
import asyncio
import os
import resource
import signal
import subprocess
import sys
import time
from collections import Counter
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import dataclass
from itertools import batched
from pathlib import Path

sys.dont_write_bytecode = True

import ebpf_tcp_socket as tcp
import ebpf_udp_socket as udp
from ebpf_bench import counter_delta, emit, interrupt
from ebpf_bench_traffic import (
    HEADER,
    PROXY4,
    PROXY6,
    TCP_PORT,
    UDP_PORT,
    peer_key,
    peer_snapshot,
)
from ebpf_dashboard import request
from local_tcp_direct import link_names, verify_service_process


class Failure(Exception):
    """A fixed diagnostic safe to include in a result."""


def check(condition, message):
    if not condition:
        raise Failure(message)


class Timings(Counter):
    """Round up to eight significant bits to bound memory even for an hour of echoes."""

    def record(self, start):
        us = (time.monotonic_ns() - start + 999) // 1000
        width = 1 << max(0, us.bit_length() - 8)
        self[(us + width - 1) // width * width] += 1

    def summary(self):
        count = self.total()
        result = {"count": count}
        seen = 0
        for us, frequency in sorted(self.items()):
            seen += frequency
            for p in (50, 95):
                if seen * 100 >= count * p:
                    result.setdefault(f"p{p}_us", us)
        return result


@dataclass
class Stream:
    number: int
    route: str | None
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    async def echo(self, sequence, timings=None):
        """The final untimed frame must survive a write-side half-close."""
        frame = HEADER.pack(self.number, sequence)
        async with asyncio.timeout(4):
            start = time.monotonic_ns()
            self.writer.write(frame)
            if timings is None:
                self.writer.write_eof()
            await self.writer.drain()
            reply = await self.reader.readexactly(len(frame))
            check(reply == frame, "TCP payload or sequence mismatch")
            if timings is None:
                check(not await self.reader.read(1), "unexpected trailing TCP data")
                self.writer.close()
                await self.writer.wait_closed()
            else:
                timings.record(start)


async def connect(number, route, stack, result):
    target = ((PROXY4, PROXY6)[number % 2], TCP_PORT)
    async with asyncio.timeout(4):
        start = time.monotonic_ns()
        reader, writer = await asyncio.open_connection(*target, limit=1024)
        stack.callback(writer.close)
        result["connect"].record(start)
    check(writer.get_extra_info("peername")[:2] == target, "wrong TCP peer")
    stream = Stream(number, route, reader, writer)
    await stream.echo(0, result["first_echo"])
    return stream


def verify_active(streams, first_new, expected, control):
    rows = request("GET", "/connections", 200)["connections"]
    check(len(rows) == len(streams), "unexpected active flow count")
    clients = {
        (
            s.writer.get_extra_info("sockname")[:2],
            s.writer.get_extra_info("peername")[:2],
        ): s
        for s in streams
    }
    for row in rows:
        meta = row["metadata"]
        source = (meta["sourceIP"], int(meta["sourcePort"]))
        target = (meta["destinationIP"], int(meta["destinationPort"]))
        stream = clients.pop((source, target), None)
        check(
            stream
            and meta["network"] == "tcp"
            and meta["type"] == "Redir"
            and meta["inboundName"] == "capture"
            and meta["inboundPort"] == tcp.INBOUND_PORT,
            "wrong or duplicate captured TCP tuple",
        )
        # Only the batch racing SIGHUP may use either generation.
        route = row["chains"][0]
        check(
            route in ("RELAY", "DIRECT") and stream.route in (None, route),
            "wrong route",
        )
        if stream.number >= first_new:
            key = (
                peer_key("socks_tcp", *target)
                if route == "RELAY"
                else peer_key("wan_tcp", *target, source[0])
            )
            expected[key] += 1
    check(peer_snapshot(control) == expected, "unexpected echo peer deliveries")
    return len(rows)


def sample(pid, result, label=None):
    proc = Path(f"/proc/{pid}")
    memory = {
        line.split(":")[0]: int(line.split()[1])
        for line in (proc / "status").read_text().splitlines()
        if line.startswith(("VmRSS:", "VmHWM:"))
    }
    fds = sum(1 for _ in (proc / "fd").iterdir())
    rss = result.setdefault("rss_kib", {})
    files = result.setdefault("sampled_fds", {})
    rss["peak"] = memory["VmHWM"]
    files["peak"] = max(files.get("peak", 0), fds)
    if label:
        rss[label], files[label] = memory["VmRSS"], fds


def policy(tun, sockets, target):
    return (
        udp.policy(
            tun, required=sockets, target=target, tcp_socket=sockets, udp_socket=sockets
        )
        + '\n[api]\nlisten = "127.0.0.1:11090"\n'
    )


async def exercise(args, server, control, reload_text, verify_paths, result):
    daemon, config, log = server
    streams = []
    expected = Counter(peer_snapshot(control))
    with ExitStack() as stack:

        async def open_batch(start, size, route):
            batch = (
                connect(i, route, stack, result) for i in range(start, start + size)
            )
            streams.extend(await asyncio.gather(*batch))

        async def close_batch(size):
            await asyncio.gather(*(s.echo(args.seconds + 1) for s in streams[-size:]))
            del streams[-size:]
            result["closed"] += size

        result["stage"] = "open"
        for start in range(0, args.clients, args.burst):
            await open_batch(start, min(args.burst, args.clients - start), "RELAY")
            await asyncio.sleep(0.01)
        result["active_before_reload"] = verify_active(streams, 0, expected, control)
        verify_paths()
        sample(daemon.pid, result)
        size = min(args.burst, max(1, args.clients // 16))
        start = time.monotonic()
        for second in range(args.seconds):
            if second == args.seconds // 2:
                result["stage"] = "reload"
                await close_batch(2 * size)
                # Start one batch immediately after SIGHUP, the next only after
                # acknowledgment. A blocking reload_config would miss the race.
                staged = config.with_suffix(".next")
                staged.write_text(reload_text)
                staged.chmod(0o644)
                staged.replace(config)
                offset = len(log.read_text(errors="replace"))
                daemon.send_signal(signal.SIGHUP)
                await open_batch(args.clients, size, None)
                udp.wait_log(daemon, log, "configuration reloaded", offset)
                await open_batch(args.clients + size, size, "DIRECT")
                result["active_after_reload"] = verify_active(
                    streams, args.clients, expected, control
                )
                result["opens_per_reload_batch"] = size
                verify_paths()
            result["stage"] = "hold"
            check(daemon.poll() is None, "daemon exited during hold")
            check(log.stat().st_size < 8 * 1024 * 1024, "daemon log limit exceeded")
            tick = time.monotonic()
            for i, batch in enumerate(batched(streams, 64), 1):
                await asyncio.gather(
                    *(s.echo(second + 1, result["echo"]) for s in batch)
                )
                due = tick + min(i * 64 / args.clients, 1)
                await asyncio.sleep(max(0, due - time.monotonic()))
            sample(daemon.pid, result)
        result["held_s"] = round(time.monotonic() - start, 3)
        result["stage"] = "close"
        while streams:
            await close_batch(min(len(streams), 64))
        deliveries = peer_snapshot(control)
        check(deliveries == expected, "unexpected late peer delivery")
        totals = Counter()
        for key, count in deliveries.items():
            totals[key.split()[0]] += count
        result["peer_deliveries"] = dict(totals)
        await asyncio.sleep(3)
        result["active_recovered"] = len(
            request("GET", "/connections", 200)["connections"]
        )
        check(result["active_recovered"] == 0, "flows survived close")
        sample(daemon.pid, result, "recovered")


def counters(router, sockets):
    counts = {
        r["comment"]: udp.rule_counter(r)["packets"]
        for r in tcp.rules(router, "capacity")
    }
    if sockets:
        rules = tcp.rules(router, "xudao")
        for proto in ("tcp", "udp"):
            for path, value in udp.socket_counts(rules, proto).items():
                counts[f"{proto}_{path}"] = value
    return counts


def run(args, profile, result):
    sockets = profile == "socket"
    mode = "no-plan" if sockets else "hybrid"
    with udp.socket_fixture(args, "xdcp") as fixture:
        router, _, _, control, tun, has_tun = fixture
        check(sockets or has_tun, "hybrid needs an already available TUN")
        links = link_names(router)
        # Passive witnesses after OUTPUT selection, including the hybrid paths
        # which have no socket counters of their own.
        router.run(
            "nft",
            f'''add table inet capacity
add chain inet capacity observe {{ type filter hook output priority 10; }}
add rule inet capacity observe ct status dnat tcp dport {tcp.INBOUND_PORT} tcp flags & (syn | ack) == syn counter comment "tcp_redirect"
add rule inet capacity observe meta mark 0x2 udp dport {UDP_PORT} counter comment "udp_tun"''',
        )
        result["stage"] = "service"
        text = policy(tun, sockets, "RELAY")
        with udp.service(
            router, args.bin, control.parent, profile, text, bpf=True
        ) as server:
            daemon, config, log = server
            udp.wait_log(daemon, log, "xudao is running")
            state = control.parent / profile
            layout = dict(config=config, state=state, home=state, tmp=state)
            check(
                verify_service_process(daemon.pid, args.bin, layout),
                "service verification failed",
            )
            programs = udp.check_topology(router, links, tun, mode, tcp_socket=sockets)
            before = counters(router, sockets)

            def verify_paths():
                paths = counter_delta(before, counters(router, sockets))
                result["packets"] = paths
                count = result["first_echo"].total()
                expected = dict(tcp_redirect=count, udp_tun=1)
                if sockets:
                    # ACK/data counts vary. Each SYN must be assigned with no
                    # fallback, REDIRECT or drops, even during reload.
                    established = paths["tcp_established"]
                    check(established >= count, "missing established TCP packets")
                    expected = dict(
                        tcp_assigned=count, tcp_established=established, udp_assigned=1
                    )
                observed = {key: value for key, value in paths.items() if value}
                check(observed == expected, "unexpected delivery counters")

            with udp.inside(router):
                sample(daemon.pid, result, "idle")
                result["stage"] = "udp"
                with udp.udp_socket(PROXY4) as client:
                    udp.Traffic(router, control, mode).udp(
                        client, PROXY4, UDP_PORT, "capacity"
                    )
                # Release only this probe instead of waiting for the UDP idle timer.
                (probe,) = request("GET", "/connections", 200)["connections"]
                check(
                    probe["metadata"]["network"] == "udp", "missing captured UDP probe"
                )
                request("DELETE", f"/connections/{probe['id']}", 204)
                reload_text = policy(tun, sockets, "DIRECT")
                asyncio.run(
                    exercise(args, server, control, reload_text, verify_paths, result)
                )
            result["stage"] = "paths"
            verify_paths()
            current = udp.check_topology(router, links, tun, mode, tcp_socket=sockets)
            check(current == programs, "TCX links changed across reload")
            result["stage"] = "cleanup"
            tcp.stop(daemon)
        udp.check_topology(router, links, tun, "off")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--run", action="store_true", help="opt in to private privileged testing"
    )
    parser.add_argument(
        "--bin", type=Path, help="absolute path to a trusted Linux xudao build"
    )
    parser.add_argument(
        "--profile", choices=("both", "socket", "hybrid"), default="both"
    )
    parser.add_argument(
        "--clients", type=int, default=128, help="4..2048 concurrent TCP clients (128)"
    )
    parser.add_argument(
        "--allow-large", action="store_true", help="allow more than 256 TCP clients"
    )
    parser.add_argument(
        "--burst", type=int, default=16, help="1..32 pending opens per batch (16)"
    )
    parser.add_argument(
        "--seconds", type=int, default=12, help="hold seconds per profile (12)"
    )
    args = parser.parse_args()
    if not args.run:
        print("SKIP: pass --run to opt in", file=sys.stderr)
        return 77
    profiles = ("socket", "hybrid") if args.profile == "both" else (args.profile,)
    if not 4 <= args.clients <= 2048 or (args.clients > 256 and not args.allow_large):
        parser.error("--clients requires 4..2048 and --allow-large above 256")
    if not 1 <= args.burst <= 32 or not 2 <= args.seconds <= 3600 // len(profiles):
        parser.error(
            "use --burst 1..32 and --seconds >=2, at most 3600 s across profiles"
        )
    if not args.bin or not args.bin.is_absolute() or not args.bin.is_file():
        parser.error("--bin must be an absolute path to a trusted xudao binary")
    if sys.platform != "linux" or os.geteuid() or not hasattr(os, "setns"):
        parser.error("requires Linux, root and Python 3.12+")
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    if limit != resource.RLIM_INFINITY and limit < args.clients * 2 + 64:
        parser.error("insufficient file descriptor limit, reduce --clients")
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, interrupt)

    def expired(*_):
        raise TimeoutError()

    signal.signal(signal.SIGALRM, expired)
    for profile in profiles:
        result = dict(
            profile=profile,
            clients=args.clients,
            burst=args.burst,
            seconds=args.seconds,
            stage="setup",
            closed=0,
            timeouts=0,
            connect=Timings(),
            first_echo=Timings(),
            echo=Timings(),
        )
        signal.alarm(args.seconds + 60)
        try:
            # The helpers normally print diagnostics including daemon logs on failure.
            with redirect_stdout(None), redirect_stderr(None):
                run(args, profile, result)
            result["stage"] = "pass"
        except (Exception, KeyboardInterrupt) as error:
            result["timeouts"] = int(
                isinstance(error, (TimeoutError, subprocess.TimeoutExpired))
            )
            result["error"] = (
                str(error) if isinstance(error, Failure) else type(error).__name__
            )
        finally:
            signal.alarm(0)
        result["successful_sockets"] = result["first_echo"].total()
        for key in ("connect", "first_echo", "echo"):
            result[key] = result[key].summary()
        emit("linux_capacity", **result)
        if "error" in result:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
