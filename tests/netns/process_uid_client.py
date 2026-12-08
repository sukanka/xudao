"""Client used by tests/netns/process_uid.sh.

``local`` connects from inside the proxy namespace (output REDIRECT). The UID
rule must match and REJECT the connection.
``forwarded`` connects from another namespace (TPROXY). No client socket exists
in the proxy namespace, so the UID condition must be false and MATCH must let
the connection through.
"""

import socket
import sys

TARGET = ("198.51.100.2", 19003)
PAYLOAD = b"process-uid"


def local_client():
    try:
        connection = socket.create_connection(TARGET, 5)
    except OSError:
        print("local client was rejected before the handshake", flush=True)
        return
    connection.settimeout(5)
    try:
        connection.sendall(PAYLOAD)
        data = connection.recv(64)
    except OSError:
        data = b""
    finally:
        connection.close()
    assert not data, f"local client unexpectedly received {data!r}"
    print("local UID condition matched: connection rejected", flush=True)


def forwarded_client():
    connection = socket.create_connection(TARGET, 5)
    connection.settimeout(5)
    connection.sendall(PAYLOAD)
    data = connection.recv(64)
    connection.close()
    assert data == PAYLOAD, f"unexpected forwarded echo {data!r}"
    print("forwarded traffic without a local socket succeeded", flush=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"local", "forwarded"}:
        raise SystemExit("usage: process_uid_client.py local|forwarded")
    if sys.argv[1] == "local":
        local_client()
    else:
        forwarded_client()


if __name__ == "__main__":
    main()
