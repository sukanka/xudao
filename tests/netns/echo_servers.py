import socket
import threading

UDP_PORT = 19001
TCP_PORT = 19003


def udp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", UDP_PORT))
    print("UDP echo listening", flush=True)
    while True:
        data, peer = server.recvfrom(65535)
        server.sendto(data, peer)


def tcp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", TCP_PORT))
    server.listen(16)
    print("TCP echo listening", flush=True)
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
