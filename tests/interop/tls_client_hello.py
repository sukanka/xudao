"""Decode the profile fields of a captured first TLS ClientHello."""


X25519 = 0x001d
X25519_MLKEM768 = 0x11ec


class Reader:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def __bool__(self):
        return self.position < len(self.data)

    def take(self, size):
        end = self.position + size
        if end > len(self.data):
            raise ValueError('truncated TLS field')
        result = self.data[self.position:end]
        self.position = end
        return result

    def number(self, size):
        return int.from_bytes(self.take(size), 'big')

    def vector(self, length_size):
        return self.take(self.number(length_size))

    def end(self):
        if self:
            raise ValueError('trailing bytes in TLS field')


def grease(value):
    return (value & 0x0f0f) == 0x0a0a and (value >> 8) == (value & 0xff)


def identifier(value):
    return 'GREASE' if grease(value) else f'0x{value:04x}'


def uint16s(data):
    wire = Reader(data)
    result = []
    while wire:
        result.append(wire.number(2))
    return tuple(result)


def first_handshake(data):
    records = Reader(data)
    handshake = bytearray()
    versions = []
    while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], 'big'):
        if records.number(1) != 22:
            raise ValueError('expected a handshake TLS record before the ClientHello')
        versions.append(records.number(2))
        handshake.extend(records.vector(2))
    if handshake[0] != 1:
        raise ValueError('first TLS handshake message is not a ClientHello')
    size = int.from_bytes(handshake[1:4], 'big') + 4
    return Reader(handshake[4:size]), tuple(map(identifier, versions)), size


def client_hello(data, *, shuffled_extensions=False):
    """Keep deterministic wire fields and omit ephemeral values."""
    hello, versions, handshake_size = first_handshake(data)
    profile = {
        'record legacy versions': versions,
        'ClientHello legacy version': identifier(hello.number(2)),
    }
    hello.take(32)  # Client random.
    profile['session ID length'] = len(hello.vector(1))
    profile['cipher suites'] = tuple(map(identifier, uint16s(hello.vector(2))))
    profile['compression methods'] = tuple(hello.vector(1))
    extensions = Reader(hello.vector(2) if hello else b'')
    hello.end()

    order = []
    grease_extensions = []
    seen = set()
    groups = ()
    shares = {}
    while extensions:
        kind, content = extensions.number(2), extensions.vector(2)
        if kind in seen:
            raise ValueError(f'duplicate TLS extension 0x{kind:04x}')
        seen.add(kind)
        if grease(kind):
            grease_extensions.append((len(order), content.hex()))
        elif kind == 10:
            wire = Reader(content)
            groups = uint16s(wire.vector(2))
            wire.end()
            profile['supported groups'] = tuple(map(identifier, groups))
        elif kind == 21:
            if any(content):
                raise ValueError('TLS padding extension contains nonzero bytes')
            profile['padding'] = (len(content), handshake_size)
        elif kind == 51:
            shares = key_shares(content)
            profile['key shares'] = tuple((identifier(group), len(key)) for group, key in shares.items())
            profile['GREASE key share data'] = tuple(key.hex() for group, key in shares.items() if grease(group))
            if X25519 in shares and X25519_MLKEM768 in shares:
                profile['X25519 share reused'] = shares[X25519] == shares[X25519_MLKEM768][-32:]
        else:
            name = EXTENSION_NAMES.get(kind, f'extension 0x{kind:04x}')
            profile[name] = extension(kind, content)
        order.append(identifier(kind))
    if not set(shares).issubset(groups):
        raise ValueError('TLS key share group not listed in supported groups')
    if not shuffled_extensions:
        profile['extension order'] = tuple(order)
    profile['GREASE extensions'] = tuple(grease_extensions)
    return profile


EXTENSION_NAMES = {
    0: 'server names',
    5: 'status request',
    11: 'point formats',
    13: 'signature algorithms',
    16: 'ALPN',
    18: 'signed certificate timestamp',
    23: 'extended master secret',
    27: 'certificate compression algorithms',
    28: 'record size limit',
    35: 'session ticket',
    43: 'supported versions',
    45: 'PSK key exchange modes',
    50: 'certificate signature algorithms',
    0x4469: 'application settings (old codepoint)',
    0x44cd: 'application settings',
    0xfe0d: 'ECH',
    0xff01: 'renegotiation info',
}


def key_shares(content):
    wire = Reader(content)
    entries = Reader(wire.vector(2))
    wire.end()
    shares = {}
    while entries:
        group, key = entries.number(2), entries.vector(2)
        if group in shares:
            raise ValueError(f'duplicate TLS key share {identifier(group)}')
        shares[group] = key
    return shares


def extension(kind, content):
    wire = Reader(content)
    if kind in (0, 16):
        entries = Reader(wire.vector(2))
        result = []
        while entries:
            if kind == 0:
                result.append((entries.number(1), entries.vector(2).decode('ascii')))
            else:
                result.append(entries.vector(1).decode('ascii'))
        value = tuple(result)
    elif kind in (13, 27, 43, 50):
        values = wire.vector(1 if kind in (27, 43) else 2)
        value = tuple(map(identifier, uint16s(values)))
    elif kind in (11, 45):
        value = tuple(wire.vector(1))
    elif kind == 0xfe0d:
        # Loopback has no ECH config. Compare the GREASE structure while allowing
        # random config IDs, ciphertext and the permitted BoringSSL sizes.
        outer, kdf, aead = wire.number(1), wire.number(2), wire.number(2)
        if outer != 0:
            raise ValueError('expected an outer GREASE ECH extension')
        wire.take(1)
        encapsulated = wire.vector(2)
        payload = wire.vector(2)
        if len(encapsulated) != 32 or len(payload) not in (144, 176, 208, 240):
            raise ValueError('unexpected GREASE ECH encapsulation or payload size')
        value = (identifier(kdf), identifier(aead), len(encapsulated))
    else:
        return content.hex()
    wire.end()
    return value
