#!/usr/bin/env python3
"""Opt-in Linux 6.18+ E2E for local TCP socket delivery (ADR 0049).

sudo -n python3 -B tests/netns/ebpf_tcp_socket.py --run --bin /absolute/path/to/xudao

The default profile requires an available TUN for UDP and no compiled plan.
Add --profile combined for local TCP DIRECT, UDP sockets and TCP TCX link loss.
Use a trusted embedded build and the prerequisites of ebpf_udp_socket.py.
All IP traffic and firewall changes stay in its three disposable namespaces.
"""

import re
import select
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager

sys.dont_write_bytecode = True

import ebpf_udp_socket as udp
from client import build_query, parse_a
from ebpf_bench import TRAFFIC, BenchmarkError, counter_delta, one_record, read_line
from ebpf_bench_traffic import (
    DIRECT6,
    PROXY4,
    SOCKS_PORT,
    TCP_PORT,
    UDP_PORT,
    peer_key,
    peer_snapshot,
)
from ebpf_dashboard import request
from local_tcp_direct import (
    chain,
    clean_child,
    link_names,
    local_counter,
    require,
    roundtrip,
    table_names,
    verify_service_process,
)

STARTED = "eBPF TCP socket datapath started"
FALLBACK = "ebpf.tcp_socket.fallback"
INBOUND_PORT = 17893
OUTPUT_BLOCK, INPUT_RETRY = 21101, 21102


def policy(tun, combined, *, required=True, enabled=True, target="RELAY"):
    # The controller is private to the router. Use the existing dashboard client
    # to inspect the accepted tuple and ingress type while each stream is live.
    return (
        udp.policy(
            tun,
            required=required,
            target=target,
            local_tcp=combined,
            udp_socket=combined,
            tcp_socket=enabled,
        )
        + """
[api]
listen = "127.0.0.1:11090"
secret = "provider-test"
"""
    )


def rules(router, table):
    listing = router.read_json("nft", "-j", "list", "table", "inet", table)
    return [item["rule"] for item in listing["nftables"] if "rule" in item]


def install_witness(router, table):
    # Observe SYNs after route OUTPUT and after prerouting. The test drops a
    # single SYN at INPUT until the client has proved that it is still pending.
    syn = "tcp flags & (syn | ack) == syn"
    router.run(
        "nft",
        f"""add table inet {table}
add chain inet {table} later_out {{ type filter hook output priority 10; }}
add rule inet {table} later_out ct direction original ct mark 0x40 meta mark 0x41 {syn} counter comment "request"
add rule inet {table} later_out ct direction reply meta mark 0x41 counter comment "reflected"
add rule inet {table} later_out ct status dnat tcp dport {INBOUND_PORT} {syn} counter comment "redirect"
add rule inet {table} later_out meta mark 0x4 tcp dport {{ {SOCKS_PORT}, {TCP_PORT} }} {syn} counter comment "outbound"
add rule inet {table} later_out tcp sport {OUTPUT_BLOCK} meta mark 0x41 {syn} counter drop comment "blocked"
add chain inet {table} later_in {{ type filter hook input priority 10; }}
add rule inet {table} later_in iifname "lo" meta mark 0x1 {syn} counter comment "input"
add chain inet {table} retry {{ type filter hook input priority 11; }}
add rule inet {table} retry iifname "lo" tcp sport {INPUT_RETRY} meta mark 0x1 {syn} counter drop""",
    )


def metadata(router, client, ingress):
    source, target = client.getsockname()[:2], client.getpeername()[:2]
    with udp.inside(router):
        connections = request("GET", "/connections", 200)["connections"]
    matches = [
        meta
        for row in connections
        if (meta := row["metadata"])["network"] == "tcp"
        and (meta["sourceIP"], int(meta["sourcePort"])) == source
    ]
    if ingress is None:
        require(not matches, f"bypassed TCP reached userspace: {matches}")
        return
    meta = one_record(matches)
    require(
        (meta["destinationIP"], int(meta["destinationPort"])) == target
        and meta["type"] == ingress
        and meta["inboundName"] == "capture"
        and meta["inboundPort"] == INBOUND_PORT,
        f"expected {ingress} {source} -> {target} on capture:{INBOUND_PORT}, got {meta}",
    )


def finish(client):
    # Half-close before reading. One extra byte distinguishes EOF from a
    # duplicate or trailing response without an unbounded read.
    payload = b"last bytes before half-close"
    client.sendall(payload)
    client.shutdown(socket.SHUT_WR)
    with client.makefile("rb") as stream:
        require(stream.read(len(payload) + 1) == payload, "wrong final echo or EOF")


class Traffic:
    def __init__(self, router, control, witness, combined, *, active=True):
        self.router = router
        self.control = control
        self.witness = witness
        self.combined = combined
        self.active = active

    def snapshot(self):
        entries = rules(self.router, "xudao")
        if self.active:
            counts = udp.socket_counts(entries, "tcp")
        else:
            require(
                not any(
                    r.get("comment", "").startswith("xudao tcp socket ")
                    for r in entries
                ),
                "TCP socket rules survived fallback",
            )
            counts = {}
        if self.combined:
            counts["local_tcp_direct"] = local_counter(self.router)
        for rule in rules(self.router, self.witness):
            if "comment" in rule:
                counts[rule["comment"]] = one_record(
                    [
                        part["counter"]["packets"]
                        for part in rule["expr"]
                        if "counter" in part
                    ]
                )
        return {**counts, **peer_snapshot(self.control)}

    @contextmanager
    def observe(self, label, path=None, peer=None):
        before = self.snapshot()
        try:
            yield
        except OSError as error:
            diff = counter_delta(before, self.snapshot())
            raise BenchmarkError(f"{label}: {error}, deltas {diff}") from error
        diff = counter_delta(before, self.snapshot())
        expected = {peer: 1} if peer else {}
        if path in ("assigned", "fallback", "retry", "held"):
            # ACK, data and FIN counts vary with segmentation and delayed ACKs.
            require(diff["established"] > 0, f"{label}: missing TPROXY data {diff}")
            expected["established"] = diff["established"]
            if path == "retry":
                expected.update(request=2, input=2, assigned=2)
            elif path != "held":
                expected.update(request=1, input=1)
                expected[path] = 1
        elif path == "blocked":
            expected.update(request=1, blocked=1)
        elif path in ("redirect", "local_tcp_direct"):
            expected[path] = 1
        if peer and path not in ("local_tcp_direct", "excluded"):
            expected["outbound"] = 1
        actual = {key: value for key, value in diff.items() if value}
        require(actual == expected, f"{label}: observed {actual}, expected {expected}")
        print(f"ok {label} {actual}", flush=True)

    def block_output(self):
        with self.observe("later OUTPUT drop", "blocked"), socket.socket() as client:
            client.bind(("0.0.0.0", OUTPUT_BLOCK))
            client.settimeout(0.3)
            try:
                client.connect((PROXY4, TCP_PORT))
            except (TimeoutError, PermissionError):
                return
            raise BenchmarkError("later OUTPUT filter did not block the SYN")

    def retry(self, client, target):
        client.bind(("0.0.0.0", INPUT_RETRY))
        client.settimeout(0.3)
        try:
            client.connect(target)
        except TimeoutError:
            pass
        else:
            raise BenchmarkError("later INPUT filter did not block the first SYN")
        (rule,) = chain(self.router, self.witness, "retry")
        require(
            any(expr.get("counter", {}).get("packets") == 1 for expr in rule["expr"]),
            f"expected one assigned SYN at the INPUT drop: {rule}",
        )
        self.router.run("nft", "flush", "chain", "inet", self.witness, "retry")
        client.settimeout(4)
        require(select.select([], [client], [], 4)[1], "no handshake after SYN retry")

    def tcp(
        self,
        host,
        path,
        *,
        port=TCP_PORT,
        source=None,
        bind=0,
        mark=0,
        ip_options=False,
        hold=None,
    ):
        target = (host, port)
        peer = peer_key("wan_tcp" if source else "socks_tcp", *target, source)
        label = f"{path} {peer} mark={mark:#x}"
        if ip_options:
            label += " IP_OPTIONS"
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with self.observe(label, path, peer), ExitStack() as temporary:
            client = (hold or temporary).enter_context(socket.socket(family))
            client.settimeout(4)
            if family == socket.AF_INET6:
                client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if bind:
                client.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", bind))
            if mark:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            if ip_options:
                client.setsockopt(
                    socket.IPPROTO_IP, socket.IP_OPTIONS, bytes.fromhex("01010100")
                )
            if path == "retry":
                self.retry(client, target)
            else:
                client.connect(target)
            # Write immediately, before inspecting any counters or metadata.
            # The held streams also cover payloads larger than one read buffer.
            payload = label.encode()
            if hold is not None:
                payload += bytes(range(256)) * 32
            roundtrip(client, payload)
            require(client.getpeername()[:2] == target, f"{label}: wrong TCP peer")
            require(
                client.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == mark,
                "SO_MARK changed",
            )
            ingress = "TProxy" if path == "forwarded" else "Redir"
            if path in ("local_tcp_direct", "excluded"):
                ingress = None
            metadata(self.router, client, ingress)
            if hold is not None:
                return client
            finish(client)

    def dns(self, host):
        query = build_query("socket.test", 0x4567)
        with (
            self.observe(f"TCP DNS {host}"),
            socket.create_connection((host, 53), 3) as client,
        ):
            client.sendall(len(query).to_bytes(2, "big") + query)
            with client.makefile("rb") as stream:
                length = int.from_bytes(stream.read(2), "big")
                response = stream.read(length)
            require(
                len(response) == length
                and response[:2] == query[:2]
                and parse_a(response) == "192.0.2.53",
                f"wrong TCP DNS answer from {host}: {response!r}",
            )


def exercise(traffic, client, dns, tun, daemon, config, log):
    combined = traffic.combined
    mode = "combined" if combined else "hybrid"
    datagrams = udp.Traffic(traffic.router, traffic.control, mode)
    with udp.inside(traffic.router), ExitStack() as stack:
        for proxy, direct, excluded, _, gateway in udp.FAMILIES:
            traffic.dns(direct)
            traffic.tcp(excluded, "excluded", source=gateway)
            traffic.tcp(proxy, "redirect", mark=0x80)
            with udp.inside(client):
                traffic.tcp(proxy, "forwarded")
            if combined:
                traffic.tcp(direct, "local_tcp_direct", source=gateway)
            with udp.udp_socket(proxy) as sock:
                datagrams.udp(sock, proxy, UDP_PORT, f"{mode} UDP {proxy}")
                if combined:
                    datagrams.udp(
                        sock, direct, UDP_PORT, f"DIRECT UDP {direct}", source=gateway
                    )
        # The IPv6 peer logs before replying with the same A record as hosts.
        require(
            not select.select([dns.stdout], [], [], 0)[0],
            "IPv6 TCP DNS reached the peer",
        )
        # IHL > 5 fails socket selection in OUTPUT, before the TCX hook.
        traffic.tcp(PROXY4, "redirect", ip_options=True)
        traffic.block_output()
        held = []
        for proxy, direct, _, _, gateway in udp.FAMILIES:
            stream = traffic.tcp(proxy, "assigned", hold=stack)
            held.append((stream, proxy, gateway))
            if not combined:
                traffic.tcp(direct, "assigned", source=gateway, bind=udp.DIRECT_SOURCE)
            # TCX finds the wildcard listener at this port and defers to TPROXY.
            traffic.tcp(proxy, "fallback", port=INBOUND_PORT)
        traffic.tcp(PROXY4, "retry")

        # With UDP sockets enabled the only topology change is tcp_socket.
        # Otherwise disabling the last scope also requires clearing require.
        changed = policy(tun, combined, target="DIRECT")
        restart = policy(
            tun, combined, enabled=False, required=combined, target="REJECT"
        )
        for text, accepted in ((changed, True), (restart, False)):
            udp.reload_config(daemon, config, log, text, accepted)
            phase = "reload" if accepted else "rejected reload"
            for stream, proxy, gateway in held:
                with traffic.observe(f"held {proxy} after {phase}", "held"):
                    roundtrip(stream, phase.encode())
                    metadata(traffic.router, stream, "Redir")
                    if not accepted:
                        finish(stream)
                traffic.tcp(proxy, "assigned", source=gateway)


def failure_cases(args, traffic, tun, links):
    router, directory = traffic.router, traffic.control.parent
    combined = traffic.combined
    if combined:
        # A foreign conntrack mark writer conflicts with TCP selection. UDP
        # requests use a packet mark and local DIRECT has no mark dependency.
        router.run(
            "nft",
            f"add rule inet {traffic.witness} later_out tcp sport 21103 ct mark set 0x40",
        )
    # In the TUN profile remove CAP_BPF, keeping the other service capabilities.
    for required in (True, False):
        name = "required-failure" if required else "optional-fallback"
        text = policy(tun, combined, required=required)
        with udp.service(router, args.bin, directory, name, text, bpf=combined) as (
            daemon,
            _,
            log,
        ):
            if required:
                require(
                    daemon.wait(timeout=8) > 0, "required TCP socket startup succeeded"
                )
                require(
                    "xudao is running" not in log.read_text(),
                    "required failure reached readiness",
                )
            else:
                udp.wait_log(daemon, log, "xudao is running")
                require(FALLBACK in log.read_text(), "missing TCP fallback diagnosis")
                mode = "combined" if combined else "hybrid"
                udp.check_topology(router, links, tun, mode)
                datagrams = udp.Traffic(router, traffic.control, mode)
                with udp.inside(router):
                    for proxy, direct, _, _, gateway in udp.FAMILIES:
                        traffic.tcp(proxy, "redirect")
                        if combined:
                            traffic.tcp(direct, "local_tcp_direct", source=gateway)
                        with udp.udp_socket(proxy) as sock:
                            datagrams.udp(
                                sock, proxy, UDP_PORT, f"fallback UDP {proxy}"
                            )
                stop(daemon)
            reason = log.read_text()
            if not combined:
                require(
                    "ebpf.unavailable.cap" in reason or "CAP_BPF" in reason,
                    "missing BPF capability diagnosis",
                )
            require(STARTED not in reason, "unexpected TCP socket activation")
        udp.check_topology(router, links, tun, "off")
        require(
            traffic.witness in table_names(router),
            f"{name} removed foreign firewall state",
        )
        print(f"ok {name} cleanup", flush=True)


def stop(daemon):
    require(daemon.poll() is None, "daemon exited before SIGTERM")
    daemon.terminate()
    require(daemon.wait(timeout=8) == 0, "SIGTERM shutdown failed")


def run(args):
    combined = args.profile == "combined"
    with udp.socket_fixture(args, "xdts") as fixture, ExitStack() as stack:
        router, client, peer, control, tun, has_tun = fixture
        require(
            combined or has_tun,
            "TUN must be built in or already loaded for the no-plan profile",
        )
        dns = stack.enter_context(
            clean_child(
                peer.at(
                    sys.executable,
                    "-B",
                    str(TRAFFIC.with_name("mock_dns.py")),
                    DIRECT6,
                    "53",
                    "tcp",
                ),
                stdout=subprocess.PIPE,
            )
        )
        require(
            "mock DNS listening" in read_line(dns, 5), "private TCP DNS peer failed"
        )
        links = link_names(router)
        witness = "witness_" + tun
        install_witness(router, witness)
        mode = "combined" if combined else "hybrid"
        with udp.service(
            router,
            args.bin,
            control.parent,
            args.profile,
            policy(tun, combined),
            bpf=True,
        ) as server:
            daemon, config, log = server
            udp.wait_log(daemon, log, "xudao is running")
            ready = time.monotonic()
            require(STARTED in log.read_text(), "TCP socket datapath did not start")
            state = control.parent / args.profile
            layout = dict(config=config, state=state, home=state, tmp=state)
            require(
                verify_service_process(daemon.pid, args.bin, layout),
                "service verification failed",
            )
            programs = udp.check_topology(router, links, tun, mode, tcp_socket=True)
            traffic = Traffic(router, control, witness, combined)
            status = dict(
                pid=daemon.pid, tun=None if combined else tun, tcp_socket=True
            )
            udp.check_status(router, args.bin, mode, **status)
            exercise(traffic, client, dns, tun, *server)
            udp.check_status(router, args.bin, mode, exercised=True, **status)
            if combined:
                # A pre-existing health failure must not pass the link-loss test.
                time.sleep(max(0, ready + 11 - time.monotonic()))
                require(
                    daemon.poll() is None,
                    "combined capture failed its first health check",
                )
            current = udp.check_topology(router, links, tun, mode, tcp_socket=True)
            for name, link in programs.items():
                require(
                    current[name]["link_id"] == link["link_id"],
                    f"reload replaced {name}",
                )
            if combined:
                offset = len(log.read_text())
                udp.detach_owned_link(router, daemon, current["xudao_tcp_sock"])
                require(
                    daemon.wait(timeout=16) > 0,
                    "TCP TCX loss did not fail the health check",
                )
                diagnosis = log.read_text()[offset:]
                require(
                    "lost datapath delivery prerequisites" in diagnosis
                    and re.search(r"\bE_TCP_SOCKET_LINK\b", diagnosis),
                    "missing E_TCP_SOCKET_LINK diagnosis",
                )
                print(
                    "ok owned TCP TCX link loss detected (E_TCP_SOCKET_LINK)",
                    flush=True,
                )
            else:
                stop(daemon)
        udp.check_topology(router, links, tun, "off")
        require(
            witness in table_names(router),
            "shutdown removed the foreign firewall table",
        )
        fallback = Traffic(router, control, witness, combined, active=False)
        failure_cases(args, fallback, tun, links)
    return (
        f"dual-stack TCP socket delivery, reload, failure and cleanup ({args.profile})"
    )


if __name__ == "__main__":
    sys.exit(udp.socket_main(__doc__, run))
