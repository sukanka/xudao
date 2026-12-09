import socket
import sys
import threading

UDP_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 19001
TCP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19003
HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
FAMILY = socket.AF_INET6 if ":" in HOST else socket.AF_INET


def udp_echo():
    server = socket.socket(FAMILY, socket.SOCK_DGRAM)
    if FAMILY == socket.AF_INET6:
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.bind((HOST, UDP_PORT))
    print(f"UDP echo listening on {HOST}", flush=True)
    while True:
        data, peer = server.recvfrom(65535)
        server.sendto(data, peer)


def tcp_echo():
    server = socket.socket(FAMILY, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if FAMILY == socket.AF_INET6:
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.bind((HOST, TCP_PORT))
    server.listen(16)
    print(f"TCP echo listening on {HOST}", flush=True)
    while True:
        connection, _peer = server.accept()
        threading.Thread(target=handle, args=(connection,), daemon=True).start()


def handle(connection):
    with connection:
        while True:
            data = connection.recv(4096)
            if not data:
                return
            connection.sendall(data)


threading.Thread(target=tcp_echo, daemon=True).start()
udp_echo()
