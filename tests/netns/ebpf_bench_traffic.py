"""Traffic and peer helpers for the opt-in Linux eBPF benchmark."""

import asyncio
from collections import Counter
from contextlib import ExitStack
import ipaddress
import json
import math
import selectors
import socket
import struct
import sys
import time

DIRECT4 = "198.51.100.2"
DIRECT6 = "2001:db8:2::2"
PROXY4 = "203.0.113.2"
PROXY6 = "2001:db8:3::2"
TRANSPORT4 = "192.0.2.2"
TRANSPORT6 = "2001:db8:4::2"
SOCKS_IP = "10.98.0.2"
SOCKS_PORT = 11080
UDP_PORT = 19001
TCP_PORT = 19000
OPTIONS_PROBES = (b"transport-options-first", b"transport-options-second")
HEADER = struct.Struct("!QQ")
NSEC = 1_000_000_000


def peer_key(kind, host, port, source=None):
    return " ".join(map(str, (kind, host, port) if source is None else (kind, host, port, source)))


async def socks_address(reader, family):
    width = {1: 4, 4: 16}[family]
    host = str(ipaddress.ip_address(await reader.readexactly(width)))
    (port,) = struct.unpack("!H", await reader.readexactly(2))
    return host, port


class EchoDatagrams(asyncio.DatagramProtocol):
    def __init__(self, counter, host=None, port=None):
        self.counter = counter
        self.host = host
        self.port = port

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if self.host is None:
            if data[:3] != b"\0\0\0" or len(data) < 4:
                return
            width = {1: 4, 4: 16}.get(data[3])
            if width is None or len(data) < 6 + width:
                return
            host = str(ipaddress.ip_address(data[4 : 4 + width]))
            (port,) = struct.unpack_from("!H", data, 4 + width)
            key = peer_key("socks_udp", host, port)
        else:
            key = peer_key("wan_udp", self.host, self.port, peer[0])
            if self.host == TRANSPORT4 and data in OPTIONS_PROBES:
                self.counter[peer_key("udp_options", data.decode(), peer[1])] += 1
        self.counter[key] += 1
        self.transport.sendto(data, peer)


async def echo_stream(reader, writer):
    while data := await reader.read(16384):
        writer.write(data)
        await writer.drain()


async def run_peer(control_path, socks_ip, socks_port, wan, transport_rules=False):
    """Echo SOCKS payloads and count target tuples without per-packet logging."""
    counter = Counter()
    loop = asyncio.get_running_loop()
    relay, _ = await loop.create_datagram_endpoint(
        lambda: EchoDatagrams(counter), local_addr=(socks_ip, 0)
    )
    relay_address = socket.inet_aton(socks_ip) + struct.pack(
        "!H", relay.get_extra_info("sockname")[1]
    )

    async def socks(reader, writer):
        try:
            version, methods = await reader.readexactly(2)
            if version != 5 or 0 not in await reader.readexactly(methods):
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            version, command, _, family = await reader.readexactly(4)
            if version != 5:
                return
            host, port = await socks_address(reader, family)
            if command == 1:
                counter[peer_key("socks_tcp", host, port)] += 1
                writer.write(b"\x05\x00\x00\x01" + b"\0" * 6)
                await writer.drain()
                await echo_stream(reader, writer)
            elif command == 3:
                # The relay is shared by the mock's associations. Count the
                # inner target from each UDP header, not the ASSOCIATE request.
                writer.write(b"\x05\x00\x00\x01" + relay_address)
                await writer.drain()
                await reader.read()
        except (asyncio.IncompleteReadError, ConnectionError, KeyError):
            pass
        finally:
            writer.close()

    async def snapshot(_reader, writer):
        try:
            writer.write(json.dumps(counter).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()

    def wan_stream(host, port):
        async def handle(reader, writer):
            try:
                source = writer.get_extra_info("peername")[0]
                counter[peer_key("wan_tcp", host, port, source)] += 1
                await echo_stream(reader, writer)
            except ConnectionError:
                pass
            finally:
                writer.close()
        return handle

    with ExitStack() as stack:
        stack.callback(relay.close)

        async def listen(coroutine):
            server = await coroutine
            stack.callback(server.close)
            return server

        server = await listen(asyncio.start_server(socks, socks_ip, socks_port))
        await listen(asyncio.start_unix_server(snapshot, path=control_path))
        if wan:
            hosts = (DIRECT4, PROXY4, DIRECT6, PROXY6)
            if transport_rules:
                hosts += (TRANSPORT4, TRANSPORT6)
            for host in hosts:
                tcp_ports = (TCP_PORT, UDP_PORT) if transport_rules else (TCP_PORT,)
                for port in tcp_ports:
                    await listen(asyncio.start_server(wan_stream(host, port), host, port))
                udp_ports = (UDP_PORT,)
                if host in (PROXY4, TRANSPORT4):
                    udp_ports += (443,)
                if host == TRANSPORT4:
                    udp_ports += (TCP_PORT,)
                elif host == TRANSPORT6:
                    udp_ports += (53,)
                for port in udp_ports:
                    transport, _ = await loop.create_datagram_endpoint(
                        lambda: EchoDatagrams(counter, host, port), local_addr=(host, port)
                    )
                    stack.callback(transport.close)
        print(server.sockets[0].getsockname()[1], flush=True)
        await asyncio.Future()


async def loopback_echo():
    async def tcp(reader, writer):
        try:
            await echo_stream(reader, writer)
        finally:
            writer.close()

    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(
        lambda: EchoDatagrams(Counter(), "127.0.0.1", 0), local_addr=("127.0.0.1", 0)
    )
    try:
        async with await asyncio.start_server(tcp, "127.0.0.1", 0) as server:
            print(udp.get_extra_info("sockname")[1], server.sockets[0].getsockname()[1], flush=True)
            await server.serve_forever()
    finally:
        udp.close()


def peer_snapshot(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(path))
        with client.makefile() as stream:
            return json.load(stream)


def percentile(sorted_values, fraction):
    if sorted_values:
        return round(sorted_values[math.ceil(len(sorted_values) * fraction) - 1] / 1e3, 3)
    return None


def report(attempted, sent, latencies, size, elapsed_ns, duplicates=0, late=0):
    completed = len(latencies)
    latencies.sort()
    elapsed = elapsed_ns / NSEC
    return {
        "attempted": attempted,
        "sent": sent,
        "completed": completed,
        "send_failures": attempted - sent,
        "unanswered": sent - completed,
        "duplicate_replies": duplicates,
        "late_warmup_replies": late,
        "loss_percent": 100 * (attempted - completed) / attempted if attempted else None,
        "elapsed_s": elapsed,
        "offered_per_s": attempted / elapsed,
        "delivered_per_s": completed / elapsed,
        "reply_payload_mbit_s": completed * size * 8 / elapsed / 1e6,
        "latency_p50_us": percentile(latencies, 0.50),
        "latency_p99_us": percentile(latencies, 0.99),
    }


def udp_socket(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    client = socket.socket(family, socket.SOCK_DGRAM)
    try:
        for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            client.setsockopt(socket.SOL_SOCKET, option, 1 << 20)
        client.connect((host, port))
        return client
    except OSError:
        client.close()
        raise


def udp_sustained(client, size, duration, rate, drain):
    """Pace a single connected UDP flow and verify every distinct echoed request."""
    client.setblocking(False)
    padding = bytes(size - HEADER.size)
    sent_at = []
    received = bytearray()
    latencies = []
    duplicates = late = failures = 0
    with selectors.DefaultSelector() as selector:
        selector.register(client, selectors.EVENT_READ)
        start = time.monotonic_ns()
        end = start + round(duration * NSEC)
        deadline = end + round(drain * NSEC)
        offered = 0
        while (now := time.monotonic_ns()) < deadline:
            next_send = start + offered * NSEC // rate
            if now < end and now >= next_send:
                # Limit each batch so the receive queue is serviced under load.
                for _ in range(16):
                    next_send = start + offered * NSEC // rate
                    now = time.monotonic_ns()
                    if now >= end or now < next_send:
                        break
                    packet = HEADER.pack(start, offered) + padding
                    try:
                        client.send(packet)
                        sent_at.append(now)
                    except (BlockingIOError, ConnectionRefusedError):
                        sent_at.append(0)
                        failures += 1
                    received.append(0)
                    offered += 1
            wait_until = min(end, start + offered * NSEC // rate) if now < end else deadline
            if selector.select(max(0, wait_until - time.monotonic_ns()) / NSEC):
                for _ in range(64):
                    try:
                        data = client.recv(65535)
                    except (BlockingIOError, ConnectionRefusedError):
                        break
                    received_ns = time.monotonic_ns()
                    if len(data) != size or data[HEADER.size:] != padding:
                        raise RuntimeError("UDP echo payload mismatch")
                    tag, sequence = HEADER.unpack_from(data)
                    if tag < start and tag != 0:
                        late += 1
                        continue
                    if tag != start or sequence >= offered or sent_at[sequence] == 0:
                        raise RuntimeError("UDP echo sequence mismatch")
                    if received[sequence]:
                        duplicates += 1
                    else:
                        received[sequence] = 1
                        latencies.append(received_ns - sent_at[sequence])
    return report(offered, offered - failures, latencies, size, end - start, duplicates, late)


def short_requests(kind, host, port, size, count, timeout, sockets):
    """Issue one request on each fresh UDP or TCP source tuple."""
    start = time.monotonic_ns()
    padding = bytes(size - HEADER.size)
    sent = 0
    latencies = []
    for sequence in range(count):
        packet = HEADER.pack(start, sequence) + padding
        request_at = time.monotonic_ns()
        try:
            if kind == "udp-short":
                # Keep the sockets open through both phases so their ports
                # cannot be recycled and turn a short flow into a warm flow.
                client = sockets.enter_context(udp_socket(host, port))
                client.settimeout(timeout)
                client.send(packet)
                sent += 1
                reply = client.recv(65535)
            else:
                with socket.create_connection((host, port), timeout) as client:
                    client.sendall(packet)
                    sent += 1
                    reply = bytearray()
                    while len(reply) < size:
                        chunk = client.recv(size - len(reply))
                        if not chunk:
                            break
                        reply.extend(chunk)
            if reply != packet:
                raise RuntimeError(f"{kind} echo payload mismatch")
            latencies.append(time.monotonic_ns() - request_at)
        except (TimeoutError, ConnectionRefusedError, ConnectionResetError):
            continue
    return report(count, sent, latencies, size, time.monotonic_ns() - start)


def run_client(kind, host, port, size, duration, warmup, rate, count, drain, timeout):
    with ExitStack() as sockets:
        if kind == "udp":
            client = sockets.enter_context(udp_socket(host, port))
            buffers = {
                "receive": client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                "send": client.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
            }
            warm = udp_sustained(client, size, warmup, rate, drain)
            warm["socket_buffers_bytes"] = buffers
        else:
            warm = short_requests(kind, host, port, size, min(count, 8), timeout, sockets)
        print(json.dumps(warm), flush=True)
        if not warm["completed"]:
            raise RuntimeError("warmup got no valid replies")
        if sys.stdin.readline().strip() != "measure":
            raise RuntimeError("measurement handshake closed")
        if kind == "udp":
            measured = udp_sustained(client, size, duration, rate, drain)
            measured["socket_buffers_bytes"] = buffers
        else:
            measured = short_requests(kind, host, port, size, count, timeout, sockets)
        print(json.dumps(measured), flush=True)


if __name__ == "__main__":
    command, *arguments = sys.argv[1:]
    if command == "socks":
        control, host, port = arguments
        asyncio.run(run_peer(control, host, int(port), wan=False))
    elif command == "peer":
        control, *options = arguments
        asyncio.run(run_peer(control, SOCKS_IP, SOCKS_PORT, wan=True,
                             transport_rules=options == ["transport-rules"]))
    elif command == "loopback-echo":
        asyncio.run(loopback_echo())
    elif command == "client":
        kind, host, port, size, duration, warmup, rate, count, drain, timeout = arguments
        run_client(kind, host, int(port), int(size), float(duration), float(warmup),
                   int(rate), int(count), float(drain), float(timeout))
    else:
        raise SystemExit(f"unknown helper command {command}")
