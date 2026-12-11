import socket
import struct
import sys

DNS_TARGET = ("8.8.8.8", 53)
V4_DNS_TARGET = ("198.51.100.2", 53)
V6_DNS_TARGET = ("2001:db8:2::2", 53)
UDP_ECHO_PORT = 19001
TCP_ECHO_PORT = 19003
V4_TCP_TARGET = ("198.51.100.2", TCP_ECHO_PORT)
V6_TCP_TARGET = ("2001:db8:2::2", TCP_ECHO_PORT)


def skip_name(message, offset):
    while True:
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1


def parse_a(message):
    question_count, answer_count = struct.unpack("!HH", message[4:8])
    offset = 12
    for _ in range(question_count):
        offset = skip_name(message, offset) + 4
    for _ in range(answer_count):
        offset = skip_name(message, offset)
        record_type, _class, _ttl, length = struct.unpack(
            "!HHIH", message[offset : offset + 10]
        )
        offset += 10
        data = message[offset : offset + length]
        offset += length
        if record_type == 1 and length == 4:
            return socket.inet_ntoa(data)
    raise AssertionError("DNS response has no A record")


def build_query(name, identifier):
    labels = (
        b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
        + b"\x00"
    )
    request = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + labels
    return request + struct.pack("!HH", 1, 1)


def query(name, identifier, target=DNS_TARGET):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(build_query(name, identifier), target)
        response, peer = client.recvfrom(4096)
        assert peer == target, f"unexpected DNS reply source {peer}"
    return parse_a(response)


def query_v6_bypass(name, identifier):
    client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(build_query(name, identifier), V6_DNS_TARGET)
    response, peer = client.recvfrom(4096)
    assert peer[:2] == V6_DNS_TARGET, f"unexpected DNS reply source {peer}"
    return parse_a(response)


def tcp_dns_roundtrip(target, requests):
    frames = []
    for name, identifier, _expected in requests:
        message = build_query(name, identifier)
        frames.append(struct.pack("!H", len(message)) + message)

    with socket.create_connection(target, 5) as connection:
        assert connection.getpeername()[:2] == target, connection.getpeername()
        # Split the first length prefix and pipeline the remaining frames.
        connection.sendall(frames[0][:1])
        connection.sendall(frames[0][1:] + b"".join(frames[1:]))
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile("rb") as replies:
            for name, identifier, expected in requests:
                prefix = replies.read(2)
                assert len(prefix) == 2, f"missing TCP DNS length for {name} via {target}"
                length = struct.unpack("!H", prefix)[0]
                response = replies.read(length)
                assert len(response) == length, response
                assert struct.unpack("!H", response[:2])[0] == identifier, response
                answer = parse_a(response)
                assert answer.startswith(expected), (target, name, answer)
            assert replies.read(1) == b"", f"unexpected TCP DNS data via {target}"


def tcp_dns_hijack(target):
    tcp_dns_roundtrip(
        target, [("echo.test", 0x2003, "198.18."), ("policy.test", 0x2004, "192.0.2.53")]
    )


def tcp_roundtrip(target, payload):
    connection = socket.create_connection(target, 5)
    connection.settimeout(5)
    assert connection.getpeername()[:2] == target, connection.getpeername()
    connection.sendall(payload)
    assert connection.recv(64) == payload
    connection.close()


def egress_roundtrip(host, source_port):
    tcp_roundtrip((host, TCP_ECHO_PORT), b"egress-tcp")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    target = (host, UDP_ECHO_PORT)
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        # Use a fresh relay flow for each routing phase.
        client.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", source_port))
        client.sendto(b"egress-udp", target)
        data, peer = client.recvfrom(4096)
        assert peer[:2] == target, peer
        assert data == b"egress-udp", data


def main():
    fake = query("echo.test", 0x2001)
    assert fake.startswith("198.18."), fake

    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(b"forwarded-udp", (fake, UDP_ECHO_PORT))
    data, peer = client.recvfrom(4096)
    assert peer[:2] == (fake, UDP_ECHO_PORT), peer
    assert data == b"forwarded-udp", data
    print("FORWARDED UDP ok", flush=True)

    # Run TCP first so neighbor discovery for the IPv6 echo target has
    # completed before the single-shot DNS check below.
    tcp_roundtrip(V6_TCP_TARGET, b"forwarded-tcp-v6")
    print("FORWARDED TCP IPv6 ok", flush=True)

    bypass = query_v6_bypass("echo.test", 0x2002)
    assert bypass == "127.0.0.1", bypass
    print("FORWARDED IPv6 DNS bypass ok", flush=True)

    tcp_roundtrip(V4_TCP_TARGET, b"forwarded-tcp-v4")
    print("FORWARDED TCP IPv4 ok", flush=True)

    for target in (V4_DNS_TARGET, V6_DNS_TARGET):
        tcp_dns_hijack(target)
    print("FORWARDED TCP DNS framing, fake IP, and upstream policy ok", flush=True)
    print("FORWARDED PASS", flush=True)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    if mode == "tcp-only":
        tcp_dns_hijack(V4_DNS_TARGET)
        assert query("echo.test", 0x2005, V4_DNS_TARGET) == "127.0.0.1"
    elif mode == "udp-only":
        assert query("echo.test", 0x2006, V4_DNS_TARGET).startswith("198.18.")
        tcp_dns_roundtrip(V4_DNS_TARGET, [("echo.test", 0x2007, "192.0.2.53")])
    elif mode == "local-tcp-dns":
        tcp_dns_hijack(V4_DNS_TARGET)
    elif mode == "egress":
        source_port, ipv4, ipv6 = sys.argv[2:]
        for host in (ipv4, ipv6):
            egress_roundtrip(host, int(source_port))
    elif mode == "both":
        main()
    else:
        raise ValueError(f"unknown test mode {mode}")
