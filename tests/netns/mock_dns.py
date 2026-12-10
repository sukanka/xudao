import socket
import struct
import sys

def skip_name(message, offset):
    while offset < len(message):
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1
    raise ValueError("truncated name")


def make_response(data, address):
    if len(data) < 12:
        return None
    question_count = struct.unpack("!H", data[4:6])[0]
    offset = 12
    questions = []
    for _ in range(question_count):
        end = skip_name(data, offset)
        if end + 4 > len(data):
            questions = []
            break
        qtype, qclass = struct.unpack("!HH", data[end : end + 4])
        questions.append((data[offset : end + 4], qtype, qclass))
        offset = end + 4
    if not questions:
        return None

    answers = b""
    count = 0
    for _question, qtype, _qclass in questions:
        if qtype == 1:
            answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
            answers += socket.inet_aton(address)
            count += 1
    header = data[0:2] + struct.pack("!HHHHH", 0x8180, len(questions), count, 0, 0)
    response = header
    for question, _qtype, _qclass in questions:
        response += question
    return response + answers


def serve_tcp(server, address):
    server.listen()
    while True:
        connection, peer = server.accept()
        print(f"TCP query from {peer}", flush=True)
        with connection:
            connection.settimeout(5)
            with connection.makefile("rb") as request:
                prefix = request.read(2)
                if len(prefix) != 2:
                    continue
                length = int.from_bytes(prefix, "big")
                data = request.read(length)
            if len(data) == length and (response := make_response(data, address)):
                connection.sendall(len(response).to_bytes(2, "big") + response)


def serve_udp(server, address):
    while True:
        data, peer = server.recvfrom(4096)
        print(f"query from {peer}", flush=True)
        if response := make_response(data, address):
            server.sendto(response, peer)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 15353
    tcp = len(sys.argv) > 3 and sys.argv[3] == "tcp"
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as server:
        if family == socket.AF_INET6:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        server.bind((host, port))
        print(f"mock DNS listening on {host}:{port}", flush=True)
        if tcp:
            serve_tcp(server, "192.0.2.53")
        else:
            serve_udp(server, "127.0.0.1")


if __name__ == "__main__":
    main()
