import socket
import struct

UPSTREAM = ("127.0.0.1", 15353)


def skip_name(message, offset):
    while offset < len(message):
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1
    raise ValueError("truncated name")


server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(UPSTREAM)
print("mock DNS listening", flush=True)
while True:
    data, peer = server.recvfrom(4096)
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
