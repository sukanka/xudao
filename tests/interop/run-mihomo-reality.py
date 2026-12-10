#!/usr/bin/env python3
"""Test the Mihomo REALITY reference with synthetic credentials on loopback."""

import base64
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time


LOOPBACK = '127.0.0.1'
SNI = 'cover.invalid'
UUID = '00000000-0000-0000-0000-000000000001'
SHORT_ID = 'abcd'
PAYLOAD = b'reality reference'
TIMEOUT = 5


def openssl(*args, data=None):
    return subprocess.run(
        ['openssl', *args], input=data, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=TIMEOUT, check=True,
    ).stdout


def reality_keys():
    pem = openssl('genpkey', '-algorithm', 'X25519')
    private = openssl('pkey', '-outform', 'DER', data=pem)
    public = openssl('pkey', '-pubout', '-outform', 'DER', data=pem)
    # RFC 8410 DER wrappers around raw 32-byte X25519 keys.
    assert private[:-32] == bytes.fromhex('302e020100300506032b656e04220420')
    assert public[:-32] == bytes.fromhex('302a300506032b656e032100')
    return tuple(
        base64.urlsafe_b64encode(key[-32:]).decode().rstrip('=')
        for key in (private, public)
    )


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise EOFError('connection closed during the reference exchange')
        result.extend(chunk)
    return result


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            payload = read_exact(self.request, len(PAYLOAD))
            self.server.received.set()
            self.request.sendall(payload)
        except (EOFError, OSError):
            pass


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                if tls.recv(1) == b'\x00':
                    self.server.saw_vless.set()
        except (OSError, EOFError):
            pass


class LoopbackServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextlib.contextmanager
def listener(handler):
    with LoopbackServer((LOOPBACK, 0), handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def free_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def mihomo(root, label, port, settings):
    home = Path(tempfile.mkdtemp(prefix=label, dir=root))
    config = home / 'config.yaml'
    config.write_text(json.dumps({
        'mode': 'rule', 'log-level': 'silent', 'geo-auto-update': False,
        'allow-lan': False, 'bind-address': LOOPBACK, **settings,
    }))
    env = dict(os.environ, SSL_CERT_FILE=str(root / 'cover.pem'))
    command = [os.environ.get('MIHOMO', 'mihomo'), '-d', home, '-f', config]
    with open(os.devnull, 'wb') as quiet:
        tested = subprocess.run(
            [*command, '-t'], env=env, stdout=quiet, stderr=quiet, timeout=TIMEOUT,
        )
        assert tested.returncode == 0, f'{label} configuration failed validation'
        process = subprocess.Popen(command, env=env, stdout=quiet, stderr=quiet)
        try:
            deadline = time.monotonic() + TIMEOUT
            while process.poll() is None:
                try:
                    with socket.create_connection((LOOPBACK, port), timeout=0.1):
                        break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'{label} readiness timed out') from None
                    time.sleep(0.02)
            else:
                raise RuntimeError(f'{label} exited before readiness')
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def socks_echo(port, target):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as sock:
        sock.sendall(b'\x05\x01\x00')
        assert read_exact(sock, 2) == b'\x05\x00', 'unexpected local SOCKS authentication'
        sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(LOOPBACK) + target.to_bytes(2, 'big'))
        try:
            header = read_exact(sock, 4)
            assert header[0] == 5, 'unexpected local SOCKS version'
            if header[1] != 0:
                return False
            address_length = read_exact(sock, 1)[0] if header[3] == 3 else {1: 4, 4: 16}[header[3]]
            read_exact(sock, address_length + 2)
            sock.sendall(PAYLOAD)
            return read_exact(sock, len(PAYLOAD)) == PAYLOAD
        except (EOFError, ConnectionError):
            return False


def exercise(root, peer, target, readiness_port, key, short_id, profile, flow, *, hybrid=False):
    port = free_port()
    settings = {
        'mixed-port': port,
        'rules': [f'DST-PORT,{readiness_port},DIRECT', 'MATCH,fixture'],
        'proxies': [{
            'name': 'fixture', 'type': 'vless', 'server': LOOPBACK, 'port': peer,
            'uuid': UUID, 'network': 'tcp', 'tls': True, 'servername': SNI,
            'client-fingerprint': profile, 'flow': flow,
            'reality-opts': {
                'public-key': key, 'short-id': short_id, 'support-x25519mlkem768': hybrid,
            },
        }],
    }
    with mihomo(root, 'client', port, settings):
        # Mihomo binds the mixed listener while its tunnel is still suspended.
        # Require a round trip through a separate DIRECT route before testing it.
        deadline = time.monotonic() + TIMEOUT
        while not socks_echo(port, readiness_port):
            if time.monotonic() >= deadline:
                raise RuntimeError('reference client routing did not become ready')
            time.sleep(0.02)
        return socks_echo(port, target)


def main():
    with tempfile.TemporaryDirectory(prefix='xudao-reality-') as directory:
        root = Path(directory)
        cert, key = root / 'cover.pem', root / 'cover.key'
        san = ','.join([f'DNS:{SNI}', *(f'DNS:fixture-{i}.{SNI}' for i in range(20))])
        openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-nodes', '-days', '1', '-subj', f'/CN={SNI}', '-addext', f'subjectAltName={san}',
                '-out', cert, '-keyout', key)
        private, public = reality_keys()
        _, wrong_key = reality_keys()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.set_ecdh_curve('X25519')
        tls.set_alpn_protocols(['h2', 'http/1.1'])
        tls.load_cert_chain(cert, key)
        with listener(Cover) as cover, listener(Echo) as echo, listener(Echo) as readiness:
            cover.tls = tls
            cover.saw_vless = threading.Event()
            echo.received = threading.Event()
            readiness.received = threading.Event()
            target = echo.server_address[1]
            readiness_port = readiness.server_address[1]
            for flow, profiles in (('', ['chrome', 'firefox']), ('xtls-rprx-vision', ['chrome'])):
                peer = free_port()
                settings = {'rules': ['MATCH,DIRECT'], 'listeners': [{
                    'name': 'reality-fixture', 'type': 'vless', 'listen': LOOPBACK, 'port': peer,
                    'users': [{'uuid': UUID, 'flow': flow}],
                    'reality-config': {
                        'dest': f'{LOOPBACK}:{cover.server_address[1]}', 'private-key': private,
                        'short-id': [SHORT_ID], 'server-names': [SNI],
                    },
                }]}
                with mihomo(root, 'reference-peer', peer, settings):
                    verifier = ssl.create_default_context(cafile=cert)
                    with socket.create_connection((LOOPBACK, peer), timeout=TIMEOUT) as sock:
                        with verifier.wrap_socket(sock, server_hostname=SNI):
                            pass
                    for profile in profiles:
                        passed = exercise(
                            root, peer, target, readiness_port, public, SHORT_ID, profile, flow,
                        )
                        case = f'{profile}, {flow or "empty flow"}'
                        assert passed, f'reference echo failed for {case}'
                        print(f'Mihomo REALITY TCP echo passed ({case})')
                    if flow:
                        continue

                    passed = exercise(
                        root, peer, target, readiness_port, public, SHORT_ID, 'chrome', flow,
                        hybrid=True,
                    )
                    assert passed, 'reference echo failed with the hybrid key share enabled'
                    print('Mihomo REALITY TCP echo passed (chrome, hybrid key share enabled)')
                    for label, candidate_key, short_id in (
                        ('wrong public key', wrong_key, SHORT_ID), ('wrong short ID', public, 'abce'),
                    ):
                        echo.received.clear()
                        accepted = exercise(
                            root, peer, target, readiness_port, candidate_key, short_id,
                            'chrome', flow,
                        )
                        assert not accepted, f'{label} accepted'
                        assert not echo.received.is_set(), 'unverified traffic reached the echo peer'
                        assert not cover.saw_vless.is_set(), 'VLESS header reached the TLS cover'
                        print(f'Mihomo rejected {label}')


if __name__ == '__main__':
    main()
