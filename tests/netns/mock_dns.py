import socket
import struct
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 15353
UPSTREAM = (HOST, PORT)
FAMILY = socket.AF_INET6 if ":" in UPSTREAM[0] else socket.AF_INET


def skip_name(message, offset):
    while offset < len(message):
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1
    raise ValueError("truncated name")


server = socket.socket(FAMILY, socket.SOCK_DGRAM)
if FAMILY == socket.AF_INET6:
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
server.bind(UPSTREAM)
print(f"mock DNS listening on {UPSTREAM[0]}:{UPSTREAM[1]}", flush=True)
while True:
    data, peer = server.recvfrom(4096)
    print(f"query from {peer}", flush=True)
    if len(data) < 12:
        continue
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
        continue

    answers = b""
    count = 0
    for question, qtype, _qclass in questions:
        if qtype == 1:
            answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
            answers += socket.inet_aton("127.0.0.1")
            count += 1
    header = data[0:2] + struct.pack("!HHHHH", 0x8180, len(questions), count, 0, 0)
    response = header
    for question, _qtype, _qclass in questions:
        response += question
    server.sendto(response + answers, peer)
