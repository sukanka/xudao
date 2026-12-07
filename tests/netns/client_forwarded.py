import socket
import struct

DNS_TARGET = ("8.8.8.8", 53)
UDP_ECHO_PORT = 19001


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


def query(name, identifier):
    labels = (
        b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
        + b"\x00"
    )
    request = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + labels
    request += struct.pack("!HH", 1, 1)
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(request, DNS_TARGET)
    response, _peer = client.recvfrom(4096)
    return parse_a(response)


def main():
    fake = query("echo.test", 0x2001)
    assert fake.startswith("198.18."), fake

    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(b"forwarded-udp", (fake, UDP_ECHO_PORT))
    data, peer = client.recvfrom(4096)
    assert peer == (fake, UDP_ECHO_PORT), peer
    assert data == b"forwarded-udp", data
    print("FORWARDED PASS", flush=True)


if __name__ == "__main__":
    main()
