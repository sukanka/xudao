"""Observe both Hysteria2 QUIC Initials in the peer namespace."""

import contextlib
import socket
import subprocess
import sys
import time


def trigger(phase):
    with contextlib.ExitStack() as sockets:
        for family in (4, 6):
            client = sockets.enter_context(socket.create_connection(("127.0.0.1", 17890), 5))
            with client.makefile("rb") as response:
                client.sendall(b"\x05\x01\x00")
                assert response.read(2) == b"\x05\x00"
            name = f"hy2-v{family}-{phase}.invalid".encode()
            client.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + b"\x00\x50")
        # The listeners check the Initials while these SOCKS requests are pending.
        time.sleep(12)


def observe(proxy_ns, ipv4, ipv6, port, phase):
    with contextlib.ExitStack() as sockets:
        listeners = []
        for family, host in ((socket.AF_INET, ipv4), (socket.AF_INET6, ipv6)):
            peer = sockets.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            peer.settimeout(5)
            peer.bind((host, port))
            listeners.append((peer, host))
        trigger = subprocess.Popen(
            ["ip", "netns", "exec", proxy_ns, sys.executable, __file__, "trigger", phase]
        )
        try:
            for peer, host in listeners:
                packet, source = peer.recvfrom(4096)
                assert len(packet) >= 1200, (host, source, len(packet))
                assert packet[0] & 0xF0 == 0xC0, (host, source, packet[:5])
                assert packet[1:5] == b"\x00\x00\x00\x01", (host, source, packet[:5])
        finally:
            trigger.terminate()
            trigger.wait(timeout=3)


if __name__ == "__main__":
    if sys.argv[1] == "trigger":
        trigger(sys.argv[2])
    else:
        namespace, v4, v6, port, phase = sys.argv[1:]
        observe(namespace, v4, v6, int(port), phase)
