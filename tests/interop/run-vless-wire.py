#!/usr/bin/env python3
r"""Exercise local Mihomo VLESS listeners through prebuilt client binaries.

Run on Linux in a loopback-only network namespace, for example

    XUDAO=/path/to/xudao unshare -Urn sh -c \
        'ip link set lo up && python3 -B tests/interop/run-vless-wire.py'

Use --reference-only to exercise the same fixtures with Mihomo as the client.
"""

import argparse
import contextlib
from dataclasses import dataclass, field
import hashlib
import itertools
import os
from pathlib import Path
from queue import Empty, Queue
import select
import shutil
import socket
import socketserver
import ssl
import tempfile
import threading
import time
import uuid

from mihomo_fixture import (
    Echo, LOOPBACK, PAYLOAD, SHORT_ID, SNI, TIMEOUT, UUID, cover_certificate,
    free_port, listener, openssl, proxy_process, read_exact, reality_keys,
    reality_listener, socks_echo, socks_request, socks_success, vless_listener,
)
from tls_client_hello import X25519, X25519_MLKEM768, client_hello, identifier


PROFILES = ('chrome', 'safari', 'ios')
# Mihomo 1.19.34 uses uTLS Chrome 133, Safari 26.3 and iOS 14.
APPLE_EXTENSION_ORDER = (
    'GREASE', '0x0000', '0x0017', '0xff01', '0x000a', '0x000b', '0x0010',
    '0x0005', '0x000d', '0x0012', '0x0033', '0x002d', '0x002b',
)
SIGNATURES = {
    'chrome': (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601),
    'safari': (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201),
    'ios': (0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201),
}
VISION = 'xtls-rprx-vision'
WS_PATH = '/vless-wire'
HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
UPLOAD = hashlib.shake_256(b'fixture upload').digest(192 * 1024 + 157)
DOWNLOAD = hashlib.shake_256(b'fixture download').digest(256 * 1024 + 719)
WIRE_LIMIT = 1024 * 1024
DIRECT_WIRE_BYTES = 160 * 1024


@dataclass
class Wire:
    upload: bytearray = field(default_factory=bytearray)
    download: bytearray = field(default_factory=bytearray)
    done: threading.Event = field(default_factory=threading.Event)
    failure: str = ''


class Relay(socketserver.BaseRequestHandler):
    """Forward unmodified bytes and collect both streams of one TCP connection."""

    def handle(self):
        wire = Wire()
        self.server.captures.put(wire)
        try:
            with socket.create_connection((LOOPBACK, self.server.peer), timeout=TIMEOUT) as peer:
                self.request.settimeout(TIMEOUT)
                self.copy(peer, wire)
        except (ConnectionResetError, BrokenPipeError):
            # A rejected handshake may end with a reset.
            pass
        except (OSError, ValueError) as error:
            wire.failure = str(error)
        finally:
            wire.done.set()

    def copy(self, peer, wire):
        directions = {self.request: (peer, wire.upload), peer: (self.request, wire.download)}
        deadline = time.monotonic() + 3 * TIMEOUT
        while directions:
            ready, _, _ = select.select(directions, [], [], max(0, deadline - time.monotonic()))
            if not ready or time.monotonic() >= deadline:
                raise TimeoutError('wire relay timed out')
            for source in ready:
                target, capture = directions[source]
                chunk = source.recv(64 * 1024)
                if not chunk:
                    del directions[source]
                    with contextlib.suppress(OSError):
                        target.shutdown(socket.SHUT_WR)
                    continue
                if len(capture) + len(chunk) > WIRE_LIMIT:
                    raise ValueError('wire capture exceeded limit')
                capture.extend(chunk)
                target.sendall(chunk)


class AuditedCover(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            first = self.request.recv(1, socket.MSG_PEEK)
        except (ConnectionResetError, TimeoutError):
            return
        if not first:
            # The reference peer can dial the cover during its TCP readiness probe.
            return
        if first != b'\x16':
            self.server.observations.put((False, first))
            return
        data = bytearray()
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as stream:
                while len(data) < WIRE_LIMIT:
                    chunk = stream.recv(min(4096, WIRE_LIMIT - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
        except OSError:
            # Authentication failure may close the connection during the handshake.
            pass
        finally:
            self.server.observations.put((True, bytes(data)))


class ObservedEcho(Echo):
    def handle(self):
        self.server.reached.set()
        super().handle()


class InnerPeer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as stream:
                # Send a small record each way before the large exchange, so
                # every implementation can signal its Vision direct transition.
                assert read_exact(stream, len(PAYLOAD)) == PAYLOAD
                stream.sendall(PAYLOAD)
                assert read_exact(stream, len(UPLOAD)) == UPLOAD
                write_fragments(stream.sendall, DOWNLOAD)
        except (AssertionError, EOFError, OSError) as error:
            self.server.errors.put(str(error) or 'inner TLS peer received unexpected payload')


def write_fragments(write, payload):
    start = 0
    for size in itertools.cycle((37, 3301, 17389, 257, 4093)):
        write(payload[start:start + size])
        start += size
        if start >= len(payload):
            return


class InnerClient:
    """Run real inner TLS and keep the encrypted records for direct-mode assertions."""

    def __init__(self, sock, tls):
        self.sock = sock
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.stream = tls.wrap_bio(self.incoming, self.outgoing, server_hostname=SNI)
        self.upload, self.download = bytearray(), bytearray()

    def flush(self):
        data = self.outgoing.read()
        if data:
            self.upload.extend(data)
            self.sock.sendall(data)

    def exchange(self, operation, *args):
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(64 * 1024)
                if not data:
                    raise EOFError('inner TLS closed early')
                self.download.extend(data)
                self.incoming.write(data)
            else:
                self.flush()
                return result

    def write(self, data):
        assert self.exchange(self.stream.write, data) == len(data)

    def recv(self, size):
        return self.exchange(self.stream.read, size)


def server_tls(cert, key, *, alpn=()):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.set_ecdh_curve('X25519')
    if alpn:
        tls.set_alpn_protocols(list(alpn))
    tls.load_cert_chain(cert, key)
    return tls


def trusted_tls(cert):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cafile=cert)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.set_ecdh_curve('X25519')
    return tls


def port(server):
    return server.server_address[1]


def vision_exchange(client, target, tls):
    with socks_request(client, port(target)) as sock:
        assert socks_success(sock), 'local SOCKS rejected the inner TLS connection'
        inner = InnerClient(sock, tls)
        inner.exchange(inner.stream.do_handshake)
        assert inner.stream.version() == 'TLSv1.3'
        inner.write(PAYLOAD)
        assert read_exact(inner, len(PAYLOAD)) == PAYLOAD, 'inner TLS warmup failed'
        up_start, down_start = len(inner.upload), len(inner.download)
        write_fragments(inner.write, UPLOAD)
        assert read_exact(inner, len(DOWNLOAD)) == DOWNLOAD, 'inner TLS download changed'
        # Exclude the warmup records. Most of the large exchange must be visible
        # in both outer TCP streams with exactly the same inner ciphertext.
        return bytes(inner.upload[up_start:]), bytes(inner.download[down_start:])


def expected_echo(client, target):
    assert socks_echo(client, port(target)), 'VLESS target did not echo the payload'


def rejected(client, target):
    with socks_request(client, port(target)) as sock:
        # Mihomo retries the failing outbound before closing the SOCKS connection.
        sock.settimeout(2 * TIMEOUT)
        try:
            if not socks_success(sock):
                return
            sock.sendall(PAYLOAD)
            received = sock.recv(1)
        except (EOFError, ConnectionError):
            return
        assert not received, 'rejected connection returned application data'


def observation(queue, label, timeout=TIMEOUT):
    try:
        return queue.get(timeout=timeout)
    except Empty:
        raise AssertionError(f'no {label} was observed') from None


def audit_cover(cover):
    tls, data = observation(cover.observations, 'TLS cover connection', timeout=2 * TIMEOUT)
    assert tls, 'cover received bytes before a TLS handshake'
    assert len(data) < WIRE_LIMIT, 'TLS cover exceeded capture limit'
    assert uuid.UUID(UUID).bytes not in data and PAYLOAD not in data, 'VLESS data reached the cover'
    # Mihomo can send an ordinary HTTP/2 cover request after rejecting REALITY.
    assert not data or data.startswith(HTTP2_PREFACE), 'unexpected application data reached the cover'
    return data


def verify_cover(peer, cover, cert):
    tls = trusted_tls(cert)
    tls.set_alpn_protocols(['h2', 'http/1.1'])
    with socket.create_connection((LOOPBACK, peer), timeout=TIMEOUT) as sock:
        with tls.wrap_socket(sock, server_hostname=SNI) as stream:
            certificate = ssl.PEM_cert_to_DER_cert(cert.read_text())
            assert stream.getpeercert(binary_form=True) == certificate
            assert stream.selected_alpn_protocol() == 'h2'
    assert not audit_cover(cover), 'cover readiness probe sent application data'


def outbound(profile, network, *, skip_verify=False, credentials=None):
    node = {
        'name': 'fixture', 'type': 'vless', 'server': LOOPBACK, 'uuid': UUID,
        'network': network, 'tls': True, 'servername': SNI,
        'client-fingerprint': profile, 'smux': {'enabled': False},
    }
    if network == 'ws':
        node['ws-opts'] = {'path': WS_PATH, 'headers': {'Host': SNI}}
    if credentials is not None:
        key, short_id = credentials
        node['flow'] = VISION
        node['reality-opts'] = {'public-key': key, 'short-id': short_id}
    else:
        node['skip-cert-verify'] = skip_verify
    return node


@contextlib.contextmanager
def peer_process(root, make_listener):
    peer = free_port()
    settings = {
        'rules': [f'IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve', 'MATCH,REJECT'],
        'listeners': [make_listener(peer)],
    }
    with proxy_process(root, 'vless-peer', peer, settings, diagnostics=True):
        yield peer


def exercise(root, client, node, relay, readiness, action):
    mixed = free_port()
    settings = {
        'mixed-port': mixed, 'log-level': 'info',
        'rules': [f'DST-PORT,{readiness},DIRECT', 'MATCH,fixture'],
        'proxies': [dict(node, port=port(relay))],
    }
    with proxy_process(
        root, 'xudao-client' if client else 'mihomo-client', mixed, settings,
        executable=client, xudao=client is not None, diagnostics=True,
    ):
        # Mihomo can bind its local SOCKS port before routing becomes available.
        deadline = time.monotonic() + TIMEOUT
        while not socks_echo(mixed, readiness):
            if time.monotonic() >= deadline:
                raise RuntimeError('fixture client routing did not become ready')
            time.sleep(0.02)
        return action(mixed)


def compare_hello(reference, actual):
    differences = []
    for key in sorted(reference.keys() | actual.keys()):
        if reference.get(key) != actual.get(key):
            differences.append(f'{key}: first={reference.get(key)!r}, observed={actual.get(key)!r}')
    assert not differences, '\n  '.join(['ClientHello mismatch', *differences])


def check_hello(node, hello):
    profile = node['client-fingerprint']
    alpn = ('http/1.1',) if node['network'] == 'ws' else ('h2', 'http/1.1')
    groups = [X25519, 0x0017, 0x0018]
    shares = [('GREASE', 1), (identifier(X25519), 32)]
    expected = {
        'server names': ((0, SNI),), 'ALPN': alpn, 'GREASE key share data': ('00',),
        'signature algorithms': tuple(map(identifier, SIGNATURES[profile])),
    }
    if profile != 'chrome':
        groups.append(0x0019)
    if profile != 'ios' and 'reality-opts' not in node:
        groups.insert(0, X25519_MLKEM768)
        shares.insert(1, (identifier(X25519_MLKEM768), 1216))
        expected['X25519 share reused'] = False
    expected['supported groups'] = ('GREASE', *map(identifier, groups))
    expected['key shares'] = tuple(shares)

    if profile == 'chrome':
        expected['GREASE extensions'] = ((0, ''), (17, '00'))
    elif profile == 'safari':
        expected['extension order'] = (*APPLE_EXTENSION_ORDER, '0x001b', 'GREASE')
        expected['GREASE extensions'] = ((0, ''), (14, '00'))
    else:
        expected['extension order'] = (*APPLE_EXTENSION_ORDER, 'GREASE', '0x0015')
        expected['GREASE extensions'] = ((0, ''), (13, '00'))
    for field, value in expected.items():
        assert hello.get(field) == value, f'{field}: expected {value!r}, observed {hello.get(field)!r}'

    padding = hello.get('padding')
    if profile == 'ios':
        assert padding is not None, 'iOS ClientHello omitted padding'
        size, handshake_size = padding
        unpadded = handshake_size - size - 4
        assert 256 <= unpadded < 512 and size == max(1, 512 - unpadded - 4), (
            f'iOS ClientHello padding was {size} bytes with an unpadded handshake size of {unpadded}'
        )
    else:
        assert padding is None, f'{profile} ClientHello unexpectedly included padding'


class Suite:
    def __init__(self, root, xudao, readiness):
        self.root, self.xudao, self.readiness = root, xudao, readiness
        self.failures = []
        self.reference_profiles = {}

    def case(self, label, peer, node, action, *, direct=False, rejected_target=None, cover=None):
        reference = self.run(f'Mihomo {label}', None, peer, node, action,
                             direct=direct, rejected_target=rejected_target, cover=cover)
        if reference is not None:
            self.check_reference_profile(node, reference)
        if self.xudao:
            self.run(f'xudao {label}', self.xudao, peer, node, action,
                     direct=direct, rejected_target=rejected_target, cover=cover, reference=reference)

    def check_reference_profile(self, node, hello):
        network = 'reality' if 'reality-opts' in node else node['network']
        profile = node['client-fingerprint']
        references = self.reference_profiles.setdefault(network, {})
        if profile in references:
            return
        for name, other in references.items():
            if hello == other:
                self.failures.append(f'Mihomo {network} emitted identical profiles for {name} and {profile}')
        references[profile] = hello

    def run(self, label, client, peer, node, action, *, direct, rejected_target, cover, reference=None):
        def check(operation):
            try:
                return operation()
            except (AssertionError, EOFError, OSError, RuntimeError, ValueError) as error:
                self.failures.append(f'{label}: {error}')
                return None

        before = len(self.failures)
        captures = Queue()
        if rejected_target is not None:
            rejected_target.reached.clear()
        with listener(Relay, peer=peer, captures=captures) as relay:
            data = check(lambda: exercise(self.root, client, node, relay, self.readiness, action))
        wire = check(lambda: observation(captures, 'outbound TCP connection'))
        if wire is None:
            return None
        hello = None
        while True:
            if not wire.done.wait(TIMEOUT):
                self.failures.append(f'{label}: wire relay did not finish')
                return None
            if wire.failure:
                self.failures.append(f'{label}: {wire.failure}')
            if wire.download[:1] != b'\x16' or wire.download[5:6] != b'\x02':
                self.failures.append(f'{label}: peer sent no TLS ServerHello')
            observed = check(lambda: client_hello(
                wire.upload, shuffled_extensions=node['client-fingerprint'] == 'chrome',
            ))
            if observed is not None:
                check(lambda: check_hello(node, observed))
                expected = reference if reference is not None else hello
                if expected is not None:
                    check(lambda: compare_hello(expected, observed))
                if hello is None:
                    hello = observed
            if cover is not None:
                check(lambda: audit_cover(cover))
            if direct and data is not None:
                for name, inner, outer in zip(('upload', 'download'), data,
                                              (wire.upload, wire.download)):
                    # Allow the implementations to detect application data on
                    # different records near the start of the transfer.
                    if len(inner) < DIRECT_WIRE_BYTES or inner[-DIRECT_WIRE_BYTES:] not in outer:
                        self.failures.append(
                            f'{label}: Vision {name} did not expose the inner TLS records',
                        )
            try:
                wire = captures.get_nowait()
            except Empty:
                break
            if rejected_target is None:
                self.failures.append(f'{label}: outbound opened more than one connection')
                break
        if rejected_target is not None and rejected_target.reached.is_set():
            self.failures.append(f'{label}: rejected connection reached the VLESS target')
        if before == len(self.failures):
            print(f'{label} passed')
        return hello


def ordinary_tls(suite):
    cert, key = suite.root / 'ordinary.pem', suite.root / 'ordinary.key'
    # A separate self-signed cert is absent from the clients' isolated trust store.
    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-nodes', '-days', '1', '-subj', f'/CN={SNI}', '-addext', f'subjectAltName=DNS:{SNI}',
            '-out', cert, '-keyout', key)
    # Mihomo accepts inline PEM and restricts referenced files to its own home.
    pem = {'certificate': cert.read_text(), 'private-key': key.read_text()}
    for network in ('tcp', 'ws'):
        settings = dict(pem)
        if network == 'ws':
            settings['ws-path'] = WS_PATH
        with peer_process(suite.root, lambda peer: vless_listener(peer, **settings)) as peer:
            for profile in PROFILES:
                for skip in (True, False):
                    node = outbound(profile, network, skip_verify=skip)
                    outcome = 'echo' if skip else 'untrusted certificate rejection'
                    with listener(ObservedEcho, reached=threading.Event(),
                                  received=threading.Event()) as target:
                        exchange = expected_echo if skip else rejected
                        suite.case(f'VLESS TLS {network} {profile} {outcome}', peer, node,
                                   lambda client: exchange(client, target),
                                   rejected_target=None if skip else target)


def reality(suite, cert, key):
    private, public = reality_keys()
    _, wrong_key = reality_keys()
    cover_tls = server_tls(cert, key, alpn=('h2', 'http/1.1'))
    inner_tls = server_tls(cert, key)
    inner_tls.num_tickets = 0
    verifier = trusted_tls(cert)

    with (
        listener(AuditedCover, tls=cover_tls, observations=Queue()) as cover,
        peer_process(suite.root, lambda peer: reality_listener(peer, port(cover), private, VISION)) as peer,
    ):
        for profile in ('safari', 'ios'):
            node = outbound(profile, 'tcp', credentials=(public, SHORT_ID))
            with listener(Echo, received=threading.Event()) as target:
                suite.case(f'REALITY Vision {profile} plain echo', peer, node,
                           lambda client: expected_echo(client, target))
            with listener(InnerPeer, tls=inner_tls, errors=Queue()) as inner:
                suite.case(f'REALITY Vision {profile} inner TLS direct', peer, node,
                           lambda client: vision_exchange(client, inner, verifier), direct=True)
                while not inner.errors.empty():
                    suite.failures.append(f'REALITY Vision {profile} inner TLS peer: {inner.errors.get()}')

    for profile in ('safari', 'ios'):
        for label, credentials in (
            ('wrong public key', (wrong_key, SHORT_ID)), ('wrong short ID', (public, 'abce')),
        ):
            with (
                listener(AuditedCover, tls=cover_tls, observations=Queue()) as cover,
                peer_process(suite.root, lambda peer: reality_listener(peer, port(cover), private, VISION)) as peer,
                listener(ObservedEcho, reached=threading.Event(), received=threading.Event()) as target,
            ):
                verify_cover(peer, cover, cert)
                suite.case(f'REALITY Vision {profile} rejection ({label})', peer,
                           outbound(profile, 'tcp', credentials=credentials),
                           lambda client: rejected(client, target), rejected_target=target, cover=cover)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('xudao', nargs='?', default=os.environ.get('XUDAO', 'xudao'),
                        help='path to a prebuilt xudao binary (default: XUDAO or PATH)')
    parser.add_argument('--reference-only', action='store_true', help='run the Mihomo fixtures alone')
    args = parser.parse_args()
    xudao = None if args.reference_only else shutil.which(args.xudao)
    if not args.reference_only and xudao is None:
        parser.error('prebuilt xudao binary not found; pass an executable path or set XUDAO')
    if shutil.which(os.environ.get('MIHOMO', 'mihomo')) is None:
        parser.error('Mihomo binary not found; set MIHOMO')
    with tempfile.TemporaryDirectory(prefix='xudao-vless-wire-') as directory:
        root = Path(directory)
        cert, key = cover_certificate(root)
        try:
            with listener(Echo, received=threading.Event()) as readiness:
                suite = Suite(root, xudao, port(readiness))
                reality(suite, cert, key)
                ordinary_tls(suite)
        except PermissionError as error:
            parser.exit(1, f'loopback fixture access denied: {error}\n')
        if suite.failures:
            parser.exit(1, '\n'.join(suite.failures) + '\n')


if __name__ == '__main__':
    main()
