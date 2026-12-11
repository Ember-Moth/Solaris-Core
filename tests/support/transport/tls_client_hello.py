#!/usr/bin/env python3
"""Capture real outgoing TLS records, not BoringSSL's configured preferences."""
import argparse
import hashlib
import hmac
from io import BytesIO
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile


def uint(data):
    return int.from_bytes(data, 'big')


def take(data, size):
    assert len(data) >= size, (len(data), size)
    return data[:size], data[size:]


def vector(data, width):
    length, data = take(data, width)
    return take(data, uint(length))


def only_vector(data, width):
    body, remainder = vector(data, width)
    assert not remainder
    return body


def u16s(data):
    assert len(data) % 2 == 0
    return [uint(data[i:i + 2]) for i in range(0, len(data), 2)]


def grease(code):
    return (code & 0x0f0f) == 0x0a0a and code >> 8 == code & 0xff


def ungreased(codes):
    return [code for code in codes if not grease(code)]


def ja4(ciphers, extensions, signatures, versions, alpn):
    # FoxIO technical_details/JA4.md: sorted ciphers/extensions, wire-order
    # signature algorithms; SNI and ALPN count but are not hashed.
    def names(codes):
        return ','.join(f'{code:04x}' for code in codes)

    def digest(text):
        return hashlib.sha256(text.encode('ascii')).hexdigest()[:12]

    version = {0x0304: '13', 0x0303: '12'}[max(versions)]
    sni = 'd' if 0 in extensions else 'i'
    first_alpn = alpn[0]
    alpn_code = first_alpn[:1] + first_alpn[-1:]
    cipher_hash = digest(names(sorted(ciphers)))
    ext_hash = digest(names(sorted(set(extensions) - {0, 16})) + '_' + names(signatures))
    return f't{version}{sni}{len(ciphers):02}{len(extensions):02}{alpn_code}_{cipher_hash}_{ext_hash}'


def read_hello(wire):
    hello = b''
    while len(hello) < 4 or len(hello) < 4 + uint(hello[1:4]):
        header = wire.read(5)
        assert len(header) == 5 and header[0:2] == b'\x16\x03', header.hex()
        length = uint(header[3:5])
        assert 0 < length <= 16384
        record = wire.read(length)
        assert len(record) == length
        hello += record
    assert hello[0] == 1 and uint(hello[1:4]) == len(hello) - 4
    return hello


def capture(client, pem, mode):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        with subprocess.Popen([client, mode, str(listener.getsockname()[1]), str(pem)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(4)
                    hello = read_hello(wire)
                stdout, stderr = process.communicate(timeout=5)
            except BaseException as exc:
                process.kill()
                stdout, stderr = process.communicate(timeout=5)
                raise RuntimeError(f'{mode}: capture failed\n{stdout}{stderr}') from exc
            assert process.returncode == 0, (mode, stdout, stderr)
            return hello


def resume_handshake(peer, wire, record, context):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = context.wrap_bio(incoming, outgoing, server_side=True)
    incoming.write(record)
    while True:
        try:
            server.do_handshake()
            break
        except ssl.SSLWantReadError:
            peer.sendall(outgoing.read())
            data = wire.read1(16384)
            assert data, 'resumption fixture closed during TLS handshake'
            incoming.write(data)
    # Send the marker after NewSessionTicket. Solaris reads it before closing.
    assert server.write(b'!') == 1
    peer.sendall(outgoing.read())
    return server.session_reused


def capture_resumptions(client, pem, key, fixture):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pem, key)
    context.set_alpn_protocols(['h2'])
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        tickets = []
        with subprocess.Popen([client, 'resumption', str(listener.getsockname()[1]), str(pem)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                for index in range(7):
                    peer, _ = listener.accept()
                    with peer, peer.makefile('rb') as wire:
                        peer.settimeout(4)
                        header = wire.read(5)
                        record = header + wire.read(uint(header[3:5]))
                        mode = 'resumed' if index in (2, 3) else 'chrome'
                        _, ticket = check(read_hello(BytesIO(record)), fixture, mode)
                        if ticket:
                            tickets.append(ticket)
                        if index in (0, 2, 5):
                            context.num_tickets = 0 if index == 2 else 2
                            assert resume_handshake(peer, wire, record, context) == (index == 2)
                stdout, stderr = process.communicate(timeout=5)
            except BaseException as exc:
                process.kill()
                stdout, stderr = process.communicate(timeout=5)
                raise RuntimeError(f'resumption: capture failed\n{stdout}{stderr}') from exc
            assert process.returncode == 0, (stdout, stderr)
        assert len(tickets) == 2 and tickets[0] != tickets[1], 'TLS 1.3 ticket reused'


def check(hello, fixture, mode):
    reality, shadow = mode.startswith('reality-'), mode == 'shadow'
    tls13_only = reality or shadow
    assert hello[4:6] == b'\x03\x03'
    session, data = vector(hello[38:], 1)
    assert len(session) == 32
    if shadow:
        tag = hmac.digest(b'capture-test-key', hello[:67] + b'\0' * 4 + hello[71:], 'sha1')[:4]
        assert hmac.compare_digest(tag, session[-4:]), 'ShadowTLS did not authenticate the serialized Hello'
    ciphers, data = vector(data, 2)
    compression, data = vector(data, 1)
    assert compression == b'\0'
    extensions = {}
    data = only_vector(data, 2)
    while data:
        code, data = take(data, 2)
        code = uint(code)
        assert code not in extensions, f'duplicate extension {code:04x}'
        extensions[code], data = vector(data, 2)
    groups = u16s(only_vector(extensions[10], 2))
    signatures = u16s(only_vector(extensions[13], 2))
    versions = u16s(only_vector(extensions[43], 1))
    ciphers = u16s(ciphers)
    for codes in (ciphers, groups, versions):
        assert codes and grease(codes[0]) and len(codes) == 1 + len(ungreased(codes)), codes
    assert sum(grease(code) for code in extensions) == 2
    ciphers, groups, signatures, versions = map(ungreased, (ciphers, groups, signatures, versions))
    order = ungreased(extensions)

    def expected(name):
        return [int(value, 16) for value in fixture[name]]

    assert ciphers == expected('ciphers')[:3 if tls13_only else 9 if mode == 'doh' else None], (mode, ciphers)
    assert versions == expected('versions')[:1 if tls13_only else None], (mode, versions)
    assert signatures == expected('signatures') + ([0x0807] if reality else []), (mode, signatures)
    expected_groups, expected_shares = expected('groups'), expected('shares')
    if mode == 'reality-x25519':
        expected_groups = expected_shares = [0x001d]
    elif mode == 'reality-hybrid':
        expected_shares = [0x11ec]
    assert groups == expected_groups, (mode, groups)
    shares = []
    share_data = only_vector(extensions[51], 2)
    while share_data:
        code, share_data = take(share_data, 2)
        share, share_data = vector(share_data, 2)
        group = uint(code)
        if grease(group):
            assert not shares and share == b'\0'
        else:
            assert len(share) == {0x11ec: 1216, 0x001d: 32}[group]
        shares.append(group)
    assert grease(shares[0]) and len(shares) == 1 + len(expected_shares)
    assert ungreased(shares) == expected_shares, (mode, shares)

    alps = int(fixture['alps'], 16)
    expected_extensions = set(expected('extensions'))
    if tls13_only:
        expected_extensions -= {11, 23, 35, 45, 0xff01}  # TLS 1.2 fields and PSK modes
    if mode in ('dot', 'http1'):
        expected_extensions.remove(alps)
    ticket = None
    if mode == 'resumed':
        expected_extensions.add(41)
        assert list(extensions)[-1] == 41, 'PSK must be the last extension'
        identities, binders = vector(extensions[41], 2)
        ticket, age = vector(identities, 2)
        assert ticket and len(age) == 4     # exactly one ticket and its obfuscated age
        binder = only_vector(only_vector(binders, 2), 1)
        assert len(binder) in (32, 48) and any(binder)
    assert set(order) == expected_extensions, (mode, set(order) ^ expected_extensions)
    assert extensions[0] == b'\x00\x12\x00\x00\x0fcapture.example'
    assert extensions[5] == b'\x01\0\0\0\0'  # OCSP with empty responder ID and request extensions
    assert extensions[18] == b''  # SCT request
    assert extensions[27] == b'\x02\x00\x02'  # Brotli only
    anchors = only_vector(extensions[0xca34], 2)
    anchor_ids = []
    while anchors:
        anchor, anchors = vector(anchors, 1)
        anchor_ids.append(anchor.hex())
    assert anchor_ids == fixture['trust_anchor_ids'], anchor_ids
    ech = extensions[0xfe0d]
    assert len(ech) > 10 and ech[0] == 0  # ECHOuter, with no supplied ECHConfig
    if not tls13_only:
        assert extensions[23] == extensions[35] == b''  # EMS and empty session ticket
        assert extensions[45] == b'\x01\x01'  # psk_dhe_ke only
    alpn = []
    data = only_vector(extensions[16], 2)
    while data:
        name, data = vector(data, 1)
        alpn.append(name.decode('ascii'))
    alpn_expected = {'dot': ['dot'], 'doh': ['h2'], 'http1': ['http/1.1']}.get(mode, fixture['alpn'])
    assert alpn == alpn_expected, (mode, alpn)
    if 'h2' in alpn:
        assert extensions[alps] == b'\x00\x03\x02h2'
    fingerprint = ja4(ciphers, order, signatures, versions, alpn)
    assert fingerprint == fixture['ja4']['reality' if reality else mode], (mode, fingerprint)
    return tuple(order), ticket


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('fixture', type=Path)
    parser.add_argument('--reality', action='store_true')
    parser.add_argument('--shadow', action='store_true')
    parser.add_argument('--chrome-record', type=Path, help='also compare a full raw Chrome TLS handshake')
    parser.add_argument('--chrome-resumed-record', type=Path, help='also compare a resumed raw Chrome TLS handshake')
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text(encoding='utf-8'))
    assert args.fixture.name == f"chrome_{fixture['chrome']}.json"
    for record, mode in ((args.chrome_record, 'chrome'), (args.chrome_resumed_record, 'resumed')):
        if record:
            with record.open('rb') as wire:
                check(read_hello(wire), fixture, mode)
    modes = ['chrome', 'dot', 'doh', 'http1']
    if args.reality:
        modes.extend(('reality-hybrid+x25519', 'reality-hybrid', 'reality-x25519'))
    if args.shadow:
        modes.append('shadow')
    with tempfile.TemporaryDirectory(prefix='solaris-tls-hello-') as temp:
        key, pem = Path(temp) / 'key.pem', Path(temp) / 'ca.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key), '-out', str(pem), '-days', '1', '-subj', '/CN=capture.example'],
                       check=True, capture_output=True, timeout=10)
        for mode in modes:
            # Ignore the changing GREASE values before testing permutation.
            orders = {check(capture(args.client, pem, mode), fixture, mode)[0] for _ in range(4)}
            assert len(orders) > 1, f'{mode}: extensions were not permuted'
        capture_resumptions(args.client, pem, key, fixture)
    print(f"Chrome {fixture['chrome']} / JA4 {fixture['ja4']['chrome']} and {fixture['ja4']['resumed']}: "
          f"verified {', '.join(modes)}, resumed")


if __name__ == '__main__':
    main()
