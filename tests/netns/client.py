import socket
import struct

V4_DNS_TARGET = ("198.51.100.2", 53)
V6_DNS_TARGET = ("2001:db8:2::2", 53)
UDP_ECHO_PORT = 19001
SOCKS_UDP_PORT = 19002
TCP_ECHO_PORT = 19003
MIXED_PORT = 17890
TRANSPARENT_TARGET = ("203.0.113.5", 19003)
V6_TRANSPARENT_TARGET = ("2001:db8:2::2", 19003)
V6_UDP_TARGET = ("2001:db8:2::2", 19001)
VETH_TCP_TARGET = ("198.51.100.2", 19003)
VETH_UDP_TARGET = ("198.51.100.2", 19001)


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


def query(name, identifier, target=V4_DNS_TARGET, *, source_port=0):
    v6 = ":" in target[0]
    with socket.socket(
        socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM
    ) as client:
        client.settimeout(5)
        if source_port:
            client.bind(("::" if v6 else "0.0.0.0", source_port))
        request = build_query(name, identifier)
        client.sendto(request, target)
        response, peer = client.recvfrom(4096)
        assert peer[:2] == target, f"unexpected DNS reply source {peer}"
        assert response[:2] == request[:2], f"wrong DNS transaction via {target}"
        return parse_a(response)


def udp_roundtrip(fake_ip, port, payload):
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(payload, (fake_ip, port))
    data, peer = client.recvfrom(4096)
    assert peer[:2] == (fake_ip, port), f"unexpected reply source {peer}"
    assert data == payload, f"unexpected UDP payload {data!r}"


def udp_roundtrip_v6(target, port, payload):
    client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(payload, (target, port))
    data, peer = client.recvfrom(4096)
    assert peer[:2] == (target, port), f"unexpected reply source {peer}"
    assert data == payload, f"unexpected UDP payload {data!r}"


def socks_connect(host, port):
    connection = socket.create_connection(("127.0.0.1", MIXED_PORT), 5)
    connection.settimeout(5)
    connection.sendall(b"\x05\x01\x00")
    assert connection.recv(2) == b"\x05\x00"
    request = b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    connection.sendall(request)
    reply = b""
    while len(reply) < 10:
        chunk = connection.recv(10 - len(reply))
        assert chunk, "SOCKS CONNECT closed"
        reply += chunk
    assert reply[0] == 0x05 and reply[1] == 0x00, reply
    return connection


def main():
    fake = query("echo.test", 0x1001)
    assert fake.startswith("198.18."), fake
    print("DNS fake-IP", fake, flush=True)
    udp_roundtrip(fake, UDP_ECHO_PORT, b"direct-udp")
    print("DIRECT UDP ok", flush=True)

    proxy_fake = query("proxy.test", 0x1002)
    assert proxy_fake.startswith("198.18."), proxy_fake
    udp_roundtrip(proxy_fake, SOCKS_UDP_PORT, b"socks5-udp")
    print("SOCKS5 UDP ok", flush=True)

    mixed = socks_connect("127.0.0.1", TCP_ECHO_PORT)
    mixed.sendall(b"mixed-tcp")
    assert mixed.recv(64) == b"mixed-tcp"
    mixed.close()
    print("mixed TCP ok", flush=True)

    transparent = socket.create_connection(TRANSPARENT_TARGET, 5)
    transparent.settimeout(5)
    transparent.sendall(b"transparent-tcp")
    assert transparent.recv(64) == b"transparent-tcp"
    transparent.close()
    print("transparent TCP ok", flush=True)

    v6 = socket.create_connection(V6_TRANSPARENT_TARGET, 5)
    v6.settimeout(5)
    assert v6.getpeername()[:2] == V6_TRANSPARENT_TARGET, v6.getpeername()
    v6.sendall(b"transparent-tcp-v6")
    assert v6.recv(64) == b"transparent-tcp-v6"
    v6.close()
    print("transparent TCP IPv6 ok", flush=True)

    # IPv6 UDP must keep using the TUN capture path.
    udp_roundtrip_v6(V6_UDP_TARGET[0], V6_UDP_TARGET[1], b"direct-udp-v6")
    print("DIRECT UDP IPv6 ok", flush=True)

    # The IPv6 loopback sibling shares the IPv4 listener's fake-IP mapping.
    ipv6_answer = query("echo.test", 0x1003, V6_DNS_TARGET)
    assert ipv6_answer == fake, ipv6_answer
    print("IPv6 DNS capture ok", flush=True)

    veth_tcp = socket.create_connection(VETH_TCP_TARGET, 5)
    veth_tcp.settimeout(5)
    veth_tcp.sendall(b"direct-veth-tcp")
    assert veth_tcp.recv(64) == b"direct-veth-tcp"
    veth_tcp.close()
    print("DIRECT veth TCP ok", flush=True)
    udp_roundtrip(VETH_UDP_TARGET[0], VETH_UDP_TARGET[1], b"direct-veth-udp")
    print("DIRECT veth UDP ok", flush=True)
    print("LOCAL PASS", flush=True)


if __name__ == "__main__":
    main()
