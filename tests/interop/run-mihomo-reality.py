#!/usr/bin/env python3
"""Test the Mihomo REALITY reference with synthetic credentials on loopback."""

from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
import threading
import time

from mihomo_fixture import (
    Echo, LOOPBACK, SHORT_ID, SNI, TIMEOUT, UUID, cover_certificate, free_port,
    listener, proxy_process, reality_keys, reality_listener, socks_echo,
)


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                if tls.recv(1) == b'\x00':
                    self.server.saw_vless.set()
        except (OSError, EOFError):
            pass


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
    with proxy_process(root, 'client', port, settings):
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
        cert, key = cover_certificate(root)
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
                settings = {
                    'rules': ['MATCH,DIRECT'],
                    'listeners': [reality_listener(peer, cover.server_address[1], private, flow)],
                }
                with proxy_process(root, 'reference-peer', peer, settings):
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
