"""Shared loopback fixtures for the executable Mihomo interop tests."""

import base64
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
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


def cover_certificate(root):
    cert, key = root / 'cover.pem', root / 'cover.key'
    san = ','.join([f'DNS:{SNI}', *(f'DNS:fixture-{i}.{SNI}' for i in range(20))])
    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-days', '1', '-subj', f'/CN={SNI}', '-addext', f'subjectAltName={san}',
            '-out', cert, '-keyout', key)
    return cert, key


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


class LoopbackServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextlib.contextmanager
def listener(handler, **attributes):
    with LoopbackServer((LOOPBACK, 0), handler) as server:
        vars(server).update(attributes)
        worker = threading.Thread(
            target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True,
        )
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


def probe_tcp(port):
    with socket.create_connection((LOOPBACK, port), timeout=0.1):
        pass


@contextlib.contextmanager
def proxy_process(root, label, port, settings, *, executable=None, xudao=False,
                  diagnostics=False):
    home = Path(tempfile.mkdtemp(prefix=label, dir=root))
    config = home / 'config.yaml'
    config.write_text(json.dumps({
        'mode': 'rule', 'log-level': 'silent', 'geo-auto-update': False,
        'allow-lan': False, 'bind-address': LOOPBACK, 'dns': {'enable': False}, **settings,
    }))
    # Shell settings must not replace the fixture config, relax path checks or run hooks.
    ignored = {'SKIP_SAFE_PATH_CHECK', 'SAFE_PATHS', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'}
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('CLASH_') and key.upper() not in ignored}
    env.update(SSL_CERT_FILE=str(root / 'cover.pem'), SSL_CERT_DIR=str(home))
    if xudao:
        command = [executable, 'run', '-d', home, '-f', config]
        check = [executable, 'check', '-d', home, '-f', config]
    else:
        command = [executable or os.environ.get('MIHOMO', 'mihomo'), '-d', home, '-f', config]
        check = [*command, '-t']
    output = home / 'process.log' if diagnostics else os.devnull
    with open(output, 'w+b') as log:
        tested = subprocess.run(
            check, env=env, stdout=log, stderr=log, timeout=TIMEOUT,
        )
        detail = log_tail(log) if tested.returncode != 0 and diagnostics else ''
        assert tested.returncode == 0, f'{label} configuration failed validation{detail}'
        process = subprocess.Popen(command, env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + TIMEOUT
            while process.poll() is None:
                try:
                    probe_tcp(port)
                    break
                except ConnectionRefusedError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f'{label} readiness timed out') from None
                    time.sleep(0.02)
            else:
                raise RuntimeError(f'{label} exited before readiness')
            yield
        except Exception as error:
            if diagnostics:
                raise RuntimeError(f'{error}{log_tail(log)}') from error
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def log_tail(log):
    size = log.seek(0, os.SEEK_END)
    log.seek(max(0, size - 4096))
    output = log.read().decode(errors='replace').strip()
    return f'\nProxy log\n{output}' if output else ''


@contextlib.contextmanager
def socks_request(port, target):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as sock:
        sock.sendall(b'\x05\x01\x00')
        assert read_exact(sock, 2) == b'\x05\x00', 'unexpected local SOCKS authentication'
        sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(LOOPBACK) + target.to_bytes(2, 'big'))
        yield sock


def socks_success(sock):
    header = read_exact(sock, 4)
    assert header[0] == 5, 'unexpected local SOCKS version'
    if header[1] != 0:
        return False
    address_length = read_exact(sock, 1)[0] if header[3] == 3 else {1: 4, 4: 16}[header[3]]
    read_exact(sock, address_length + 2)
    return True


def socks_echo(port, target):
    with socks_request(port, target) as sock:
        try:
            if not socks_success(sock):
                return False
            sock.sendall(PAYLOAD)
            return read_exact(sock, len(PAYLOAD)) == PAYLOAD
        except (EOFError, ConnectionError):
            return False


def vless_listener(port, flow='', **settings):
    return {
        'name': 'vless-fixture', 'type': 'vless', 'listen': LOOPBACK, 'port': port,
        'users': [{'uuid': UUID, 'flow': flow}], **settings,
    }


def reality_listener(port, cover_port, private, flow):
    return vless_listener(port, flow, **{'name': 'reality-fixture', 'reality-config': {
        'dest': f'{LOOPBACK}:{cover_port}', 'private-key': private,
        'short-id': [SHORT_ID], 'server-names': [SNI],
    }})
