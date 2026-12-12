"""Client used by tests/netns/process_uid.sh.

Modes:
``ready``
    Read the controller's connection list with the test bearer token.
``unauthenticated``
    Verify the same endpoint returns HTTP 401 without the token.
``local``
    IPv4 TCP from inside the proxy namespace (output REDIRECT). The UID rule
    must match and REJECT the connection.
``forwarded``
    IPv4 TCP from another namespace (TPROXY). No client socket exists in the
    proxy namespace, so the UID condition must be false and MATCH must let the
    connection through.
``local6``
    IPv6 TCP from inside the proxy namespace (output REDIRECT). The UID rule
    must match and REJECT the connection.
``local-echo``
    IPv4 and IPv6 TCP control flows whose UID does not match the rule. Both
    must echo and be reported as Redir.
``local-udp6-echo``
    IPv6 UDP from inside the proxy namespace through the TUN. The current UID
    must not match the UID rule, proving the capture and DIRECT control path.
``local-udp6-reject``
    IPv6 UDP from inside the proxy namespace through the TUN. The UID rule
    must match and drop the first datagram.
``forwarded6``
    IPv6 TCP (TPROXY) and IPv6 UDP (TUN) from another namespace. No client
    socket exists in the proxy namespace, so the UID condition must be false
    and MATCH,DIRECT must deliver both.
"""

import http.client
import json
from pathlib import Path
import socket
import sys

TARGET = ("198.51.100.2", 19003)
TARGET6_TCP = ("2001:db8:2::2", 19003)
TARGET6_UDP = ("2001:db8:2::2", 19001)
PAYLOAD = b"process-uid"


def get_connections(headers, expected_status):
    api = http.client.HTTPConnection("10.99.0.1", 17891, timeout=2)
    try:
        api.request("GET", "/connections", headers=headers)
        response = api.getresponse()
        if response.status != expected_status:
            raise AssertionError(
                f"GET /connections returned {response.status}, expected {expected_status}"
            )
        if response.status == 200:
            return json.load(response)["connections"]
    finally:
        api.close()


def records():
    token = Path(__file__).with_name("controller.secret").read_text(encoding="ascii").strip()
    return get_connections({"Authorization": f"Bearer {token}"}, 200)


def unauthenticated():
    get_connections({}, 401)
    print("controller rejected unauthenticated GET /connections with HTTP 401", flush=True)


def assert_ingress(client, target, network, ingress):
    source_port = str(client.getsockname()[1])
    rows = [
        row["metadata"]
        for row in records()
        if row["metadata"]["sourcePort"] == source_port
        and row["metadata"]["destinationIP"] == target[0]
        and row["metadata"]["destinationPort"] == str(target[1])
        and row["metadata"]["network"] == network
    ]
    assert len(rows) == 1, f"expected one active {ingress} {network} flow: {rows}"
    assert rows[0]["type"] == ingress, f"expected {ingress} {network} flow: {rows}"


def rejected_tcp_client(target, family):
    try:
        connection = socket.create_connection(target, 5)
    except OSError:
        print(f"{family} client was rejected before the handshake", flush=True)
        return
    connection.settimeout(5)
    try:
        connection.sendall(PAYLOAD)
        data = connection.recv(64)
    except OSError:
        data = b""
    finally:
        connection.close()
    assert not data, f"{family} client unexpectedly received {data!r}"
    print(f"{family} UID condition matched: connection rejected", flush=True)


def local_client():
    rejected_tcp_client(TARGET, "local IPv4")


def local6_client():
    rejected_tcp_client(TARGET6_TCP, "local IPv6")


def tcp_echo(target, ingress):
    with socket.create_connection(target, 5) as connection:
        connection.sendall(PAYLOAD)
        data = connection.recv(64)
        assert data == PAYLOAD, f"unexpected {ingress} echo {data!r}"
        assert_ingress(connection, target, "tcp", ingress)


def local_echo():
    for target in (TARGET, TARGET6_TCP):
        tcp_echo(target, "Redir")


def forwarded_client():
    tcp_echo(TARGET, "TProxy")
    print("forwarded IPv4 traffic without a local socket succeeded", flush=True)


def udp6_echo(payload):
    client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client.settimeout(5)
    try:
        client.sendto(payload, TARGET6_UDP)
        data, peer = client.recvfrom(4096)
        assert_ingress(client, TARGET6_UDP, "udp", "Tun")
    finally:
        client.close()
    assert peer[:2] == TARGET6_UDP, f"unexpected IPv6 UDP reply source {peer}"
    assert data == payload, f"unexpected IPv6 UDP payload {data!r}"


def local_udp6_echo():
    udp6_echo(PAYLOAD)
    print("local IPv6 TUN UDP control echoed", flush=True)


def local_udp6_reject():
    client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client.settimeout(2)
    try:
        client.sendto(PAYLOAD, TARGET6_UDP)
        try:
            data, peer = client.recvfrom(4096)
        except socket.timeout:
            print("local IPv6 TUN UDP was attributed and rejected", flush=True)
            return
    finally:
        client.close()
    raise AssertionError(
        f"UID rule did not reject local IPv6 UDP datagram {data!r} from {peer}"
    )


def forwarded6_client():
    tcp_echo(TARGET6_TCP, "TProxy")
    print("forwarded IPv6 TCP without a local socket succeeded", flush=True)

    # The TCP roundtrip above primes neighbor discovery for the echo target so
    # this single-shot UDP datagram is not dropped while the veth resolves it.
    udp6_echo(PAYLOAD)
    print("forwarded IPv6 UDP without a local socket succeeded", flush=True)


MODES = {
    "ready": records,
    "unauthenticated": unauthenticated,
    "local": local_client,
    "forwarded": forwarded_client,
    "local6": local6_client,
    "local-echo": local_echo,
    "local-udp6-echo": local_udp6_echo,
    "local-udp6-reject": local_udp6_reject,
    "forwarded6": forwarded6_client,
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in MODES:
        raise SystemExit("usage: process_uid_client.py " + "|".join(MODES))
    MODES[sys.argv[1]]()


if __name__ == "__main__":
    main()
