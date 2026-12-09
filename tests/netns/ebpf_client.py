"""Traffic client for the eBPF DIRECT network-namespace e2e.

The client only knows IP destinations; whether a flow is forwarded directly by
the kernel or proxied by xudao is decided by the harness and the rules.

Usage:
    ebpf_client.py tcp HOST PORT PAYLOAD
    ebpf_client.py udp HOST PORT PAYLOAD
    ebpf_client.py hold HOST PORT READY_FILE GO_FILE
"""

import pathlib
import socket
import sys
import time

TIMEOUT = 10.0


def tcp_roundtrip(connection, payload):
    connection.sendall(payload)
    received = b""
    while len(received) < len(payload):
        chunk = connection.recv(4096)
        if not chunk:
            raise AssertionError("connection closed before the echo arrived")
        received += chunk
    if received != payload:
        raise AssertionError(f"echo mismatch: {received!r}")


def tcp_connect(host, port):
    return socket.create_connection((host, port), TIMEOUT)


def run_tcp(host, port, payload):
    with tcp_connect(host, port) as connection:
        connection.settimeout(TIMEOUT)
        tcp_roundtrip(connection, payload)
    print("tcp ok", host, port, flush=True)


def run_udp(host, port, payload):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    client = socket.socket(family, socket.SOCK_DGRAM)
    client.settimeout(TIMEOUT)
    try:
        client.sendto(payload, (host, port))
        data, peer = client.recvfrom(65535)
    finally:
        client.close()
    if data != payload:
        raise AssertionError(f"udp echo mismatch: {data!r}")
    if peer[0] != host or peer[1] != port:
        raise AssertionError(f"udp reply source {peer}, expected {(host, port)}")
    print("udp ok", host, port, flush=True)


def run_hold(host, port, ready_path, go_path):
    ready = pathlib.Path(ready_path)
    go = pathlib.Path(go_path)
    with tcp_connect(host, port) as connection:
        connection.settimeout(TIMEOUT)
        tcp_roundtrip(connection, b"before-reload")
        ready.touch()
        deadline = time.monotonic() + TIMEOUT * 6
        while not go.exists():
            if time.monotonic() > deadline:
                raise AssertionError("timed out waiting for the reload marker")
            time.sleep(0.05)
        tcp_roundtrip(connection, b"after-reload")
    print("held tcp ok", host, port, flush=True)


def main():
    command = sys.argv[1]
    if command == "tcp":
        run_tcp(sys.argv[2], int(sys.argv[3]), sys.argv[4].encode())
    elif command == "udp":
        run_udp(sys.argv[2], int(sys.argv[3]), sys.argv[4].encode())
    elif command == "send":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.sendto(b"punt probe", (sys.argv[2], int(sys.argv[3])))
    elif command == "hold":
        run_hold(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
    else:
        raise SystemExit(f"unknown command {command}")


if __name__ == "__main__":
    main()
