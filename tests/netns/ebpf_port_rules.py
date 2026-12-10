#!/usr/bin/env python3
"""Opt-in differential network-namespace test for forwarded IPv4 transport rules."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True

from ebpf_bench import (
    BenchmarkError, CLIENT4, CLIENT6, LAN, ROOT, ROUTER_WAN4, ROUTER_WAN6, Skip, TC_STATS, TUN,
    WAN, available,
    child, config_for, counter_delta, exe_in, fixture, forwarding_topology, ingress_program_ids,
    interrupt, publication, read_line, scoped_maps, setup_snapshot, snapshot, validate_setup,
)
from ebpf_bench_traffic import (
    DIRECT4, OPTIONS_PROBES, PROXY4, TRANSPORT4, TRANSPORT6, TCP_PORT, UDP_PORT, peer_key,
)
from ebpf_client import tcp_roundtrip
from ebpf_nfqueue import DIRECT, QUEUE, RELEASE

HELPER = Path(__file__).resolve()
QUEUE_HELPER = HELPER.with_name("ebpf_nfqueue.py")
STALE_SOURCE_PORT = 19011
WITNESS = "port_rules_witness"
SENTINEL = "port_rules_sentinel"
HOLD = "port_rules_hold"
REASM_STATS = ("ReasmReqds", "ReasmOKs", "ReasmFails", "ReasmTimeout")
REPLY_DROP = "port_rules_reply_drop"
TIMEOUT = 5
ETH_P_ALL = 0x0003


def require(condition, message):
    if not condition:
        raise BenchmarkError(message)


def echo_client(kind, host, port, source_port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    transport = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, transport) as client:
        client.settimeout(15 if source_port else TIMEOUT)
        if source_port:
            client.bind((CLIENT4, source_port))
        client.connect((host, port))
        client.settimeout(TIMEOUT)
        for line in sys.stdin.buffer:
            payload = line.rstrip(b"\n")
            if kind == "tcp":
                tcp_roundtrip(client, payload)
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
            elif kind == "udp-options":
                options = bytes.fromhex("01010100") if payload == OPTIONS_PROBES[0] else b""
                client.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, options)
                require(client.send(payload) == len(payload), "incomplete UDP options probe")
                require(not select.select([client], [], [], 0.05)[0], "options probe got a reply")
            else:
                require(client.send(payload) == len(payload), "incomplete UDP send")
                reply, peer = client.recvfrom(65535)
                require(reply == payload and peer[:2] == (host, port), "wrong UDP echo or reply tuple")
                require(not select.select([client], [], [], 0.05)[0], "extra UDP reply")
            print(payload.decode(), flush=True)


def send_fragment(packet_id, fragment):
    # Only one part of each datagram is sent. Distinct IDs prevent reassembly
    # between the first-fragment and noninitial-fragment probes.
    data = (struct.pack("!HHHH", 19012, UDP_PORT, 48, 0) + b"first---"
            if fragment == 0x2000 else b"noninitial------")
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), packet_id, fragment, 64,
        socket.IPPROTO_UDP, 0, socket.inet_aton(CLIENT4), socket.inet_aton(TRANSPORT4),
    )
    packet = header + data
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as sender:
        require(sender.sendto(packet, (TRANSPORT4, 0)) == len(packet), "incomplete fragment send")


def observe_fragment(packet_id, fragment):
    src_dst = socket.inet_aton(CLIENT4) + socket.inet_aton(TRANSPORT4)
    with ExitStack() as stack:
        interfaces = {}
        for interface in (LAN, WAN):
            # Outgoing frames on the router WAN link require an all-protocol
            # packet tap. Filter IPv4 and the probe identifiers below.
            capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                        socket.htons(ETH_P_ALL)))
            capture.bind((interface, 0))
            interfaces[capture] = interface
        counts = dict.fromkeys(interfaces.values(), 0)
        print("ready", flush=True)
        deadline = time.monotonic() + 2
        while (remaining := deadline - time.monotonic()) > 0:
            for capture in select.select(list(interfaces), [], [], remaining)[0]:
                frame = capture.recv(65535)
                if (len(frame) >= 34 and frame[12:14] == b"\x08\x00"
                        and frame[23] == socket.IPPROTO_UDP and frame[26:34] == src_dst
                        and struct.unpack_from("!H", frame, 18)[0] == packet_id):
                    if interfaces[capture] == LAN:
                        require(struct.unpack_from("!H", frame, 20)[0] == fragment,
                                "observed LAN packet had the wrong fragment flags or offset")
                    counts[interfaces[capture]] += 1
        print(json.dumps(counts), flush=True)


def counter_rule(router, table, chain, comment):
    entries = router.read_json("nft", "-a", "-j", "list", "chain", "inet", table, chain)
    rules = [entry["rule"] for entry in entries["nftables"]
             if entry.get("rule", {}).get("comment") == comment]
    require(len(rules) == 1, f"expected one nftables witness rule for {comment}")
    counters = [part["counter"]["packets"] for part in rules[0]["expr"] if "counter" in part]
    require(len(counters) == 1, f"expected one nftables counter for {comment}")
    return rules[0]["handle"], counters[0]


def install_witness(router):
    # The reservation forbids mark expressions in foreign tables. Place the
    # observer in the private daemon's table, at a later hook than admission.
    router.run("nft", f"add table inet {SENTINEL}; "
               f"add chain inet xudao {WITNESS} {{ type filter hook forward priority filter; }}; "
               f'add rule inet xudao {WITNESS} iifname "{LAN}" ct direction original '
               'ct mark & 0x8 == 0x8 counter comment "marked forward"')


def read_path(trial, maps, abi, generation):
    counters = snapshot(trial.router, maps, abi, trial.control, generation)
    _, counters["marked_forward"] = counter_rule(trial.router, "xudao", WITNESS, "marked forward")
    return counters


def validate_echo(name, delta, kind, path, tc, peer, continuation):
    expected_peer = {} if peer is None else {peer: 1}
    actual_peer = {key: value for key, value in delta.items()
                   if key.startswith(("wan_", "socks_")) and value}
    require(actual_peer == expected_peer, f"{name}: peer evidence {actual_peer}, want {expected_peer}")
    counts = {key: delta[key] for key in TC_STATS if delta[key]}
    require(set(counts) == ({tc} if tc else set()), f"{name}: TC decisions {counts}, want {tc}")
    if kind == "udp" and tc:
        require(counts[tc] == 1, f"{name}: expected exactly one UDP packet at TC")
    want_commit = int(tc == "request")
    require(delta["nft_commit"] == want_commit and delta["nft_fallthrough"] == 0,
            f"{name}: incorrect nftables request counters {delta}")
    want_tun = int(kind == "udp" and path in ("proxy", "relay"))
    require(delta["tun_tx"] == delta["tun_rx"] == want_tun
            and delta["tun_tx_dropped"] == delta["tun_rx_dropped"] == 0,
            f"{name}: incorrect TUN counters {delta}")
    marked = delta["marked_forward"]
    if path == "kernel" and kind == "tcp":
        require(marked >= (1 if continuation else 2), f"{name}: TCP lacks DIRECT conntrack evidence")
    else:
        require(marked == int(path == "kernel"), f"{name}: incorrect DIRECT conntrack evidence {delta}")


def start_echo(args, stack, trial, kind, host, port, source_port=0):
    return stack.enter_context(child(
        exe_in(trial.client, args.cpus[0], sys.executable, "-B", str(HELPER), "echo-client",
               kind, host, str(port), str(source_port)),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ))


def finish_exchange(trial, maps, abi, generation, before, process, continuation,
                    name, kind, host, port, path, tc):
    process.stdin.write(name + "\n")
    process.stdin.flush()
    require(read_line(process, TIMEOUT + 1) == name, f"{name}: incorrect client echo")
    delta = counter_delta(before, read_path(trial, maps, abi, generation))
    forwarded = path in ("kernel", "native")
    source = (CLIENT6 if forwarded else ROUTER_WAN6) if ":" in host else (
        CLIENT4 if forwarded else ROUTER_WAN4
    )
    peer = None
    if not (continuation and kind == "tcp"):
        peer = (peer_key(f"socks_{kind}", host, port) if path == "proxy"
                else peer_key(f"wan_{kind}", host, port, source))
    validate_echo(name, delta, kind, path, tc if abi else None, peer, continuation)
    print(f"ok {name} {path}", flush=True)


def exchange(args, stack, trial, maps, abi, generation, name, kind, host, port, path, tc,
             *, process=None, source_port=0):
    before = read_path(trial, maps, abi, generation)
    continuation = process is not None
    if not continuation:
        process = start_echo(args, stack, trial, kind, host, port, source_port)
    finish_exchange(trial, maps, abi, generation, before, process, continuation,
                    name, kind, host, port, path, tc)
    return process


def reassembly_stats(router):
    names, counts = (line.split()[1:] for line in router.run("cat", "/proc/net/snmp").splitlines()
                     if line.startswith("Ip: "))
    values = dict(zip(names, map(int, counts), strict=True))
    return {key: values[key] for key in REASM_STATS}


def fragments(args, trial, maps, abi):
    trial.router.run("sysctl", "-qw", "net.ipv4.ipfrag_time=1")
    for packet_id, fragment in ((38001, 0x2000), (38002, 2)):
        before = read_path(trial, maps, abi, 1)
        reasm_before = reassembly_stats(trial.router)
        with child(
            exe_in(trial.router, args.cpus[1], sys.executable, "-B", str(HELPER),
                   "observe-fragment", str(packet_id), str(fragment)),
            stdout=subprocess.PIPE,
        ) as observer:
            require(read_line(observer, TIMEOUT) == "ready", "fragment observer failed to start")
            trial.client.run(sys.executable, "-B", str(HELPER), "send-fragment", str(packet_id),
                             str(fragment))
            observed = json.loads(read_line(observer, TIMEOUT))
            require(observer.wait(TIMEOUT) == 0 and observed == {LAN: 1, WAN: 0},
                    f"fragment {fragment:#x}: incorrect wire observations {observed}")
            delta = counter_delta(before, read_path(trial, maps, abi, 1))
            expected = {"punt_fragment": 1} if abi else {}
            require({key: value for key, value in delta.items() if value} == expected,
                    f"fragment {fragment:#x}: unexpected path evidence {delta}")
            reasm = counter_delta(reasm_before, reassembly_stats(trial.router))
            require(reasm == dict(zip(REASM_STATS, (1, 0, 1, 1), strict=True)),
                    f"fragment {fragment:#x}: unexpected reassembly counters {reasm}")
        print(f"ok fragment {fragment:#x} observed at LAN and expired in reassembly", flush=True)


@contextmanager
def drop_probe_replies(peer):
    peer.run("nft", f"add table inet {REPLY_DROP}; "
             f"add chain inet {REPLY_DROP} output {{ type filter hook output priority filter; }}; "
             f"add rule inet {REPLY_DROP} output ip saddr {TRANSPORT4} "
             f"ip daddr {{ {CLIENT4}, {ROUTER_WAN4} }} udp sport {UDP_PORT} "
             'counter drop comment "options probe reply"')
    try:
        yield
    finally:
        peer.run("nft", "delete", "table", "inet", REPLY_DROP)


def udp_options_cases(args, trial, maps, abi):
    total = read_path(trial, maps, abi, 1)
    before = total
    wan = peer_key("wan_udp", TRANSPORT4, UDP_PORT, ROUTER_WAN4)
    peer_port = None
    with ExitStack() as stack, drop_probe_replies(trial.peer):
        client = start_echo(args, stack, trial, "udp-options", TRANSPORT4, UDP_PORT)
        for sequence, probe in enumerate(OPTIONS_PROBES, 1):
            name = probe.decode()
            client.stdin.write(name + "\n")
            client.stdin.flush()
            require(read_line(client, TIMEOUT + 1) == name, f"{name}: client did not send")
            deadline = time.monotonic() + TIMEOUT
            while True:
                after = read_path(trial, maps, abi, 1)
                observed = any(value > before.get(key, 0) for key, value in after.items()
                               if key.startswith("udp_options"))
                if observed or time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            delta = counter_delta(before, after)
            wanted = {"tun_tx": 1, wan: 1}
            if abi:
                wanted["punt_rule"] = 1
            payloads = {key: delta.pop(key) for key in list(delta) if key.startswith("udp_options")}
            payloads = {key: value for key, value in payloads.items() if value}
            require(len(payloads) == 1 and next(iter(payloads.values())) == 1,
                    f"{name}: incorrect WAN payload observations {payloads}")
            key = next(iter(payloads))
            observed_port = int(key.rsplit(" ", 1)[1])
            require(key == peer_key("udp_options", name, observed_port)
                    and peer_port in (None, observed_port), f"{name}: wrong WAN payload or relay port")
            peer_port = observed_port
            require({key: value for key, value in delta.items() if value} == wanted,
                    f"{name}: unexpected path evidence {delta}, want {wanted}")
            _, dropped = counter_rule(trial.peer, REPLY_DROP, "output", "options probe reply")
            require(dropped == sequence, f"{name}: expected {sequence} suppressed replies, got {dropped}")
            before = after
        final = read_path(trial, maps, abi, 1)
        require(final == before and final[wan] == total.get(wan, 0) + 2,
                "same-socket UDP options probe had extra traffic")
    print("ok same UDP relay socket with IPv4 options and then without", flush=True)


def policy(abi, *rules):
    return config_for(abi, (*rules, "MATCH,BENCH-SOCKS"))


def reload_port(trial, maps, abi):
    initial_log = len(trial.log.read_text())
    next_config = trial.config.with_suffix(".next")
    next_config.write_text(policy(abi, f"DST-PORT,{TCP_PORT},DIRECT"))
    next_config.replace(trial.config)
    trial.daemon.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 10
    while trial.daemon.poll() is None and time.monotonic() < deadline:
        if ("configuration reloaded" in trial.log.read_text()[initial_log:]
                and (not abi or publication(trial.router, maps, abi) == 2)):
            replacement = scoped_maps(trial.router, abi, generation=2)
            if abi:
                require(replacement["program"] == maps["program"]
                        and replacement["rules_v4"] != maps["rules_v4"],
                        "reload did not update the active trie under the same program")
            return replacement
        time.sleep(0.05)
    raise BenchmarkError("reload did not publish the new policy in the running daemon")


@contextmanager
def hold_rules(router):
    router.run("nft", f"add chain inet xudao {HOLD}; "
               f"add rule inet xudao {HOLD} meta mark {RELEASE:#x} ct direction original ct state new "
               "ct status & (confirmed | dnat | snat) == 0 counter "
               f'meta mark set {DIRECT:#x} return comment "repeat queued SYN"; '
               f"add rule inet xudao {HOLD} meta mark {DIRECT:#x} counter "
               f'queue num {QUEUE} comment "hold marked SYN"; '
               f"add rule inet xudao {HOLD} drop; "
               "insert rule inet xudao direct "
               f'iifname "{LAN}" ip saddr {CLIENT4} ip daddr {TRANSPORT4} '
               f"tcp sport {STALE_SOURCE_PORT} tcp dport {UDP_PORT} "
               f'tcp flags & (fin | syn | rst | ack) == syn counter jump {HOLD} comment "hold tuple"')
    jump, _ = counter_rule(router, "xudao", "direct", "hold tuple")
    try:
        yield
    finally:
        router.run("nft", f"delete rule inet xudao direct handle {jump}; "
                   f"flush chain inet xudao {HOLD}; delete chain inet xudao {HOLD}")


def reload_with_held_syn(args, stack, trial, maps, abi):
    router = trial.router
    with hold_rules(router), child(
        exe_in(router, args.cpus[1], sys.executable, "-B", str(QUEUE_HELPER)),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as queue:
        require(read_line(queue, TIMEOUT) == "ready", "NFQUEUE did not become ready")
        initial = read_path(trial, maps, abi, 1)
        client = start_echo(args, stack, trial, "tcp", TRANSPORT4, UDP_PORT, STALE_SOURCE_PORT)
        packet = json.loads(read_line(queue, TIMEOUT))
        expected = {"mark": DIRECT, "src": CLIENT4, "dst": TRANSPORT4,
                    "sport": STALE_SOURCE_PORT, "dport": UDP_PORT}
        require(packet == dict(expected, id=packet["id"]), f"unexpected queued SYN {packet}")
        held = counter_delta(initial, read_path(trial, maps, abi, 1))
        require(held.pop("direct4") > 0 and not any(held.values()),
                f"held SYN lacked isolated TC DIRECT evidence: {held}")
        print(f"ok old-generation SYN {packet['id']} held with skb mark {packet['mark']:#x}",
              flush=True)

        current = reload_port(trial, maps, abi)
        # Remove the queue rule before NF_REPEAT. The remaining rule strips
        # the release tag before admission. Every other SYN for this tuple,
        # including a retransmission, hits the final drop.
        handle, count = counter_rule(router, "xudao", HOLD, "hold marked SYN")
        require(count >= 1, "nftables did not observe the queued SYN")
        router.run("nft", "delete", "rule", "inet", "xudao", HOLD, "handle", str(handle))
        before = read_path(trial, current, abi, 2)
        require(all(before.get(key, 0) == initial.get(key, 0) for key in before.keys() | initial.keys()
                    if key.startswith(("wan_", "socks_", "tun_", "marked_forward"))),
                "held SYN took a delivery path before release")
        queue.stdin.write("repeat\n")
        queue.stdin.flush()
        require(read_line(queue, TIMEOUT) == "repeated" and queue.wait(TIMEOUT) == 0,
                "NFQUEUE did not repeat the held SYN")
        finish_exchange(trial, current, abi, 2, before, client, False,
                        "old-port-queued-tcp", "tcp", TRANSPORT4, UDP_PORT, "proxy", "punt_rule")
        _, repeated = counter_rule(router, "xudao", HOLD, "repeat queued SYN")
        require(repeated == 1, f"expected one repeat at the admission gate, observed {repeated}")
    return current


def port_cases(args, stack, trial, maps, abi):
    direct = "kernel" if abi else "relay"

    def check(*case, **options):
        return exchange(args, stack, trial, maps, abi, 1, *case, **options)

    old_tcp = check("port-tcp", "tcp", TRANSPORT4, UDP_PORT, direct, "direct4")
    old_udp = check("port-udp", "udp", TRANSPORT4, UDP_PORT, "relay", "punt_rule")
    check("other-port", "tcp", TRANSPORT4, TCP_PORT, "proxy", "punt_rule")
    old_prefix_udp = check("earlier-direct-prefix", "udp", DIRECT4, UDP_PORT, direct, "direct4")
    check("earlier-proxy-prefix-udp", "udp", PROXY4, UDP_PORT, "proxy", "request")
    check("earlier-proxy-prefix-tcp", "tcp", PROXY4, UDP_PORT, "proxy", "punt_proxy_ineligible")
    check("ipv6-transport-fallback", "udp", TRANSPORT6, UDP_PORT, "relay", "punt_no_rule6")
    udp_options_cases(args, trial, maps, abi)
    fragments(args, trial, maps, abi)

    current = reload_with_held_syn(args, stack, trial, maps, abi) if abi else reload_port(trial, maps, abi)

    def after_reload(*case, **options):
        return exchange(args, stack, trial, current, abi, 2, *case, **options)

    after_reload("held-tcp", "tcp", TRANSPORT4, UDP_PORT, direct, "punt_rule", process=old_tcp)
    after_reload("held-relayed-udp", "udp", TRANSPORT4, UDP_PORT, "relay", "punt_rule", process=old_udp)
    after_reload("held-prefix-udp", "udp", DIRECT4, UDP_PORT, direct, "direct4", process=old_prefix_udp)
    if not abi:
        after_reload("old-port-new-tcp", "tcp", TRANSPORT4, UDP_PORT, "proxy", "punt_rule",
                     source_port=STALE_SOURCE_PORT)
    after_reload("new-port-tcp", "tcp", TRANSPORT4, TCP_PORT, direct, "direct4")
    after_reload("new-port-udp", "udp", TRANSPORT4, TCP_PORT, "relay", "punt_rule")
    after_reload("new-prefix-udp-suppressed", "udp", DIRECT4, UDP_PORT, "relay", "direct4")


def udp_network_cases(args, stack, trial, maps, abi):
    direct = "kernel" if abi else "relay"
    for case in (
        ("network-udp", "udp", TRANSPORT4, UDP_PORT, "relay", "punt_no_rule4"),
        ("same-port-tcp", "tcp", TRANSPORT4, UDP_PORT, "relay", "punt_no_rule4"),
        ("earlier-direct-prefix-udp-network", "udp", DIRECT4, UDP_PORT, direct, "direct4"),
        ("earlier-proxy-prefix-udp-network", "udp", PROXY4, UDP_PORT, "proxy", "request"),
        ("reserved-quic", "udp", TRANSPORT4, 443, "relay", "punt_quic"),
        ("native-ipv6-dns", "udp", TRANSPORT6, 53, "native", "punt_dns"),
    ):
        exchange(args, stack, trial, maps, abi, 1, *case)


def tcp_network_cases(args, stack, trial, maps, abi):
    direct = "kernel" if abi else "relay"
    exchange(args, stack, trial, maps, abi, 1,
             "network-tcp", "tcp", TRANSPORT4, UDP_PORT, direct, "direct4")
    exchange(args, stack, trial, maps, abi, 1,
             "same-port-udp", "udp", TRANSPORT4, UDP_PORT, "proxy", "punt_rule")


def barrier_cases(args, stack, trial, maps, abi):
    for case in (
        ("earlier-transport-proxy", "udp", TRANSPORT4, TCP_PORT, "proxy", "punt_no_rule4"),
        ("later-transport-direct", "udp", TRANSPORT4, UDP_PORT, "relay", "punt_no_rule4"),
    ):
        exchange(args, stack, trial, maps, abi, 1, *case)


def validate_cleanup(trial):
    trial.daemon.send_signal(signal.SIGTERM)
    require(trial.daemon.wait(10) == 0, "daemon failed graceful shutdown")
    router = trial.router
    require(not ingress_program_ids(router.read_json("tc", "-j", "filter", "show", "dev", LAN,
                                                    "ingress")), "LAN ingress classifier survived")
    tables = router.read_json("nft", "-j", "list", "tables")["nftables"]
    names = {entry["table"]["name"] for entry in tables if "table" in entry}
    require(SENTINEL in names and "xudao" not in names, f"incorrect nftables cleanup {names}")
    require(all(link["ifname"] != TUN for link in router.read_json("ip", "-j", "link", "show")),
            "TUN survived shutdown")
    for family in ("-4", "-6"):
        for kind, extra in (("rule", ()), ("route", ("table", "all"))):
            entries = router.read_json("ip", "-j", "-Numeric", family, kind, "show", *extra)
            require(all(str(entry.get("table")) not in ("2023", "2024") for entry in entries),
                    f"{family} xudao {kind} survived shutdown")


def run(args):
    available(args)
    profiles = (
        ("destination port", port_cases, (f"DST-PORT,{UDP_PORT},DIRECT",)),
        ("UDP network", udp_network_cases, ("NETWORK,UDP,DIRECT", "NETWORK,TCP,DIRECT")),
        ("TCP network", tcp_network_cases, ("NETWORK,TCP,DIRECT",)),
        ("earlier transport rule", barrier_cases,
         (f"DST-PORT,{TCP_PORT},BENCH-SOCKS", "NETWORK,UDP,DIRECT")),
    )
    for name, cases, rules in profiles:
        reference = None
        for mode, abi in (("hybrid", 0), ("abi3", 3)):
            print(f"{name} {mode}", flush=True)
            with fixture(args, mode, args.bin, abi, policy(abi, *rules), transport_rules=True) as trial:
                install_witness(trial.router)
                setup = setup_snapshot(trial.router, trial.client, trial.peer, trial.offloads)
                validate_setup(trial.router, setup)
                topology = forwarding_topology(setup)
                require(reference is None or topology == reference, "hybrid and ABI 3 topology differs")
                reference = topology
                maps = scoped_maps(trial.router, abi)
                with ExitStack() as stack:
                    cases(args, stack, trial, maps, abi)
                validate_cleanup(trial)
    print("PASS: hybrid and ABI 3 transport-rule differential checks", flush=True)


def main():
    # The parent launches these helpers only through a private namespace descriptor.
    command = sys.argv[1:2]
    if command == ["echo-client"]:
        _, _, kind, host, port, source_port = sys.argv
        echo_client(kind, host, int(port), int(source_port))
        return 0
    if command in (["send-fragment"], ["observe-fragment"]):
        packet_id, fragment = map(int, sys.argv[2:])
        helper = send_fragment if command == ["send-fragment"] else observe_fragment
        helper(packet_id, fragment)
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="opt in to the privileged test")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/xudao")
    parser.add_argument("--cpus", nargs=3, type=int, metavar=("CLIENT", "ROUTER", "PEER"))
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    args.abi1_bin = None
    args.abi2_bin = None
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        run(args)
    except Skip as error:
        print(f"SKIP: {error}", file=sys.stderr)
        return 77
    except KeyboardInterrupt as error:
        return 128 + error.args[0]
    except (BenchmarkError, OSError, subprocess.SubprocessError, KeyError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
