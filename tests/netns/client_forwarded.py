import socket
import struct

DNS_TARGET = ("8.8.8.8", 53)
V6_DNS_TARGET = ("2001:db8:2::2", 53)
UDP_ECHO_PORT = 19001
V4_TCP_TARGET = ("198.51.100.2", 19003)
V6_TCP_TARGET = ("2001:db8:2::2", 19003)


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


def query(name, identifier):
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(build_query(name, identifier), DNS_TARGET)
    response, _peer = client.recvfrom(4096)
    return parse_a(response)


def query_v6_bypass(name, identifier):
    client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(build_query(name, identifier), V6_DNS_TARGET)
    response, peer = client.recvfrom(4096)
    assert peer[:2] == V6_DNS_TARGET, f"unexpected DNS reply source {peer}"
    return parse_a(response)


def tcp_roundtrip(target, payload):
    connection = socket.create_connection(target, 5)
    connection.settimeout(5)
    assert connection.getpeername()[:2] == target, connection.getpeername()
    connection.sendall(payload)
    assert connection.recv(64) == payload
    connection.close()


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
    print("FORWARDED PASS", flush=True)


if __name__ == "__main__":
    main()
