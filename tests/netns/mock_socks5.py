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
        host = socket.inet_ntoa(read_exact(connection, 4))
    elif atyp == 0x03:
        length = read_exact(connection, 1)[0]
        host = read_exact(connection, length).decode()
    elif atyp == 0x04:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(connection, 16))
    else:
        raise ValueError("unsupported address type")
    port = struct.unpack("!H", read_exact(connection, 2))[0]
    return host, port


def udp_target(datagram):
    if len(datagram) < 4:
        return None
    atyp = datagram[3]
    if atyp == 0x01 and len(datagram) >= 10:
        return socket.inet_ntoa(datagram[4:8]), struct.unpack("!H", datagram[8:10])[0]
    if atyp == 0x03 and len(datagram) >= 5:
        length = datagram[4]
        end = 5 + length + 2
        if len(datagram) >= end:
            return datagram[5 : 5 + length].decode(), struct.unpack(
                "!H", datagram[5 + length : end]
            )[0]
    if atyp == 0x04 and len(datagram) >= 22:
        return socket.inet_ntop(socket.AF_INET6, datagram[4:20]), struct.unpack(
            "!H", datagram[20:22]
        )[0]
    return None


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
        print("socks udp", udp_target(data), len(data), flush=True)
        relay.sendto(data, peer)


def handle(connection):
    try:
        _version, methods = read_exact(connection, 2)
        read_exact(connection, methods)
        connection.sendall(b"\x05\x00")
        request = read_exact(connection, 4)
        if request[0] != 0x05:
            return
        host, port = read_address(connection, request[3])
        if request[1] == 0x01:
            print("socks connect", host, port, flush=True)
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
