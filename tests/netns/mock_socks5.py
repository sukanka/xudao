import socket
import struct
import threading

LISTEN = ("127.0.0.1", 11080)


def read_exact(connection, count):
    data = b""
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_address(connection, atyp):
    if atyp == 0x01:
        read_exact(connection, 6)
    elif atyp == 0x03:
        length = read_exact(connection, 1)[0]
        read_exact(connection, length + 2)
    elif atyp == 0x04:
        read_exact(connection, 18)
    else:
        raise ValueError("unsupported address type")


def echo_tcp(connection):
    while True:
        data = connection.recv(4096)
        if not data:
            return
        connection.sendall(data)


def udp_associate(connection):
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.bind(("127.0.0.1", 0))
    port = relay.getsockname()[1]
    connection.sendall(
        b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port)
    )
    relay.settimeout(30)
    while True:
        data, peer = relay.recvfrom(65535)
        print("socks udp", peer, len(data), flush=True)
        relay.sendto(data, peer)


def handle(connection):
    try:
        _version, methods = read_exact(connection, 2)
        read_exact(connection, methods)
        connection.sendall(b"\x05\x00")
        request = read_exact(connection, 4)
        if request[0] != 0x05:
            return
        read_address(connection, request[3])
        if request[1] == 0x01:
            connection.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            echo_tcp(connection)
        elif request[1] == 0x03:
            udp_associate(connection)
    except (EOFError, OSError, TimeoutError, ValueError):
        pass
    finally:
        connection.close()


listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(LISTEN)
listener.listen(16)
print("mock SOCKS listening", flush=True)
while True:
    connection, _peer = listener.accept()
    threading.Thread(target=handle, args=(connection,), daemon=True).start()
