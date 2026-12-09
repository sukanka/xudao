"""Hold and repeat one SYN in the private eBPF transport-rule fixture."""

import json
import select
import socket
import struct
import sys

NETLINK_NETFILTER = 12
QUEUE_SUBSYSTEM = 3 << 8
NFQ_PACKET, NFQ_VERDICT, NFQ_CONFIG = (QUEUE_SUBSYSTEM + index for index in range(3))
NLMSG_ERROR = 2
NLM_F_REQUEST_ACK = 0x5
NFQA_PACKET_HDR, NFQA_VERDICT_HDR, NFQA_MARK, NFQA_PAYLOAD = 1, 2, 3, 10
NFQA_CFG_CMD, NFQA_CFG_PARAMS, NFQA_CFG_QUEUE_MAXLEN = 1, 2, 3
NFQ_BIND, NFQ_COPY_PACKET, NF_REPEAT = 1, 2, 4
QUEUE = 38000
DIRECT = 0x8
RELEASE = DIRECT | 0x40000000
HEADER = struct.Struct("=IHHII")
ATTR = struct.Struct("=HH")


def aligned(length):
    return (length + 3) & ~3


def attribute(kind, data):
    length = ATTR.size + len(data)
    return ATTR.pack(length, kind) + data + bytes(aligned(length) - length)


def attributes(data):
    values = {}
    while data:
        length, kind = ATTR.unpack_from(data)
        if not ATTR.size <= length <= len(data):
            raise ValueError("invalid NFQUEUE attribute length")
        values[kind & 0x3fff] = data[ATTR.size:length]
        data = data[aligned(length):]
    return values


def receive(sock):
    data, sender = sock.recvfrom(4096)
    length, kind, _, sequence, _ = HEADER.unpack_from(data)
    if sender != (0, 0) or not HEADER.size <= length <= len(data):
        raise ValueError("invalid NFQUEUE kernel message")
    return kind, sequence, data[HEADER.size:length]


def request(sock, kind, sequence, *attrs):
    body = struct.pack("!BBH", socket.AF_UNSPEC, 0, QUEUE) + b"".join(attrs)
    sock.sendto(HEADER.pack(HEADER.size + len(body), kind, NLM_F_REQUEST_ACK, sequence, 0)
                + body, (0, 0))
    response, replied, data = receive(sock)
    if response != NLMSG_ERROR or replied != sequence:
        raise ValueError(f"missing NFQUEUE acknowledgement for request {sequence}")
    error, = struct.unpack_from("=i", data)
    if error:
        raise OSError(-error, f"NFQUEUE request {sequence} failed")


def held_syn(sock):
    kind, _, data = receive(sock)
    family, version, queue = struct.unpack_from("!BBH", data)
    if (kind, family, version, queue) != (NFQ_PACKET, socket.AF_INET, 0, QUEUE):
        raise ValueError("unexpected packet on fixture NFQUEUE")
    attrs = attributes(data[4:])
    packet_id, protocol, hook = struct.unpack("!IHB", attrs[NFQA_PACKET_HDR])
    mark, = struct.unpack("!I", attrs[NFQA_MARK])
    packet = attrs[NFQA_PAYLOAD]
    ip_len = (packet[0] & 0x0f) * 4
    if (protocol, hook, mark, packet[0] >> 4, packet[9]) != (0x0800, 0, DIRECT, 4, socket.IPPROTO_TCP):
        raise ValueError("expected a TC-marked IPv4 TCP packet in prerouting")
    if ip_len < 20 or len(packet) < ip_len + 20 or packet[ip_len + 13] & 0x17 != 0x02:
        raise ValueError("queued packet is not an initial SYN")
    sport, dport = struct.unpack_from("!HH", packet, ip_len)
    return {"id": packet_id, "mark": mark, "src": socket.inet_ntoa(packet[12:16]),
            "dst": socket.inet_ntoa(packet[16:20]), "sport": sport, "dport": dport}


def main():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
        sock.bind((0, 0))
        sock.settimeout(5)
        request(sock, NFQ_CONFIG, 1,
                attribute(NFQA_CFG_CMD, struct.pack("!BBH", NFQ_BIND, 0, socket.AF_INET)),
                attribute(NFQA_CFG_PARAMS, struct.pack("!IB", 128, NFQ_COPY_PACKET)),
                attribute(NFQA_CFG_QUEUE_MAXLEN, struct.pack("!I", 1)))
        print("ready", flush=True)
        packet = held_syn(sock)
        print(json.dumps(packet), flush=True)
        if not select.select([sys.stdin], [], [], 20)[0] or sys.stdin.readline() != "repeat\n":
            raise TimeoutError("fixture did not release the queued SYN")
        request(sock, NFQ_VERDICT, 2,
                attribute(NFQA_VERDICT_HDR, struct.pack("!II", NF_REPEAT, packet["id"])),
                attribute(NFQA_MARK, struct.pack("!I", packet["mark"] | RELEASE)))
        print("repeated", flush=True)


if __name__ == "__main__":
    main()
