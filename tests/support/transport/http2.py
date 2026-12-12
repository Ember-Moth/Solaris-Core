#!/usr/bin/env python3
"""Independent frame-level peer for the shared owner-local HTTP/2 client."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import tempfile

PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
POST_SIZE = 48000
GET_SIZE = 73728


def exact(conn, length):
    data = bytearray()
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise EOFError(f'expected {length}, received {len(data)}')
        data.extend(chunk)
    return bytes(data)


def frame(kind, flags, stream, payload=b''):
    return len(payload).to_bytes(3, 'big') + bytes((kind, flags)) + struct.pack('!I', stream) + payload


def read(conn):
    header = exact(conn, 9)
    return header[3], header[4], int.from_bytes(header[5:], 'big'), exact(conn, int.from_bytes(header[:3], 'big'))


def status(code):
    # Literal header with static name :status (HPACK index 8), no indexing.
    return b'\x08\x03' + str(code).encode('ascii')


def serve(conn, chrome):
    # Limit the server-side stream window to 8 KiB, so the client must stall
    # before it can write all 48 KiB of its early POST.
    conn.sendall(frame(4, 0, 0, struct.pack('!HI', 4, 8192)))
    assert exact(conn, len(PREFACE)) == PREFACE
    if chrome:
        assert read(conn) == (4, 0, 0, struct.pack('!HIHIHIHI', 1, 65536, 2, 0, 4, 6291456, 6, 262144))
        assert read(conn) == (8, 0, 0, struct.pack('!I', 15663105))
    else:
        assert read(conn) == (4, 0, 0, struct.pack('!HIHI', 2, 0, 6, 262144))
    seen = []
    upload = bytearray()
    acknowledged = False
    while len(seen) != 4 or not acknowledged:
        kind, flags, stream, body = read(conn)
        if kind == 1:
            assert stream == 2 * len(seen) + 1
            assert flags == (0x24 if chrome else 0x04) | (stream != 3)
            if chrome:
                parent = seen[-1] if seen else 0
                assert body[:5] == struct.pack('!IB', (1 << 31) | parent, 146)
            seen.append(stream)
        else:
            assert (kind, flags, stream, body) == (4, 1, 0, b'')
            acknowledged = True

    # Pause GET while allowing the POST and two failed streams to progress.
    # Its 103 is a test-side barrier: the client already installed our 8 KiB
    # SETTINGS, but cannot wait for final response headers to start the body.
    conn.sendall(frame(1, 4, 1, status(200)) + frame(1, 4, 3, status(103)) +
                 frame(3, 0, 5, struct.pack('!I', 8)) + frame(7, 0, 0, struct.pack('!II', 3, 0)))
    initial = 49152
    conn.sendall(frame(0, 0, 1, b'G' * 16384) * (initial // 16384))
    while len(upload) != 8192:
        kind, flags, stream, body = read(conn)
        assert kind == 0 and stream == 3 and not flags
        upload.extend(body)
        assert upload == b'P' * len(upload) and len(upload) <= 8192, (len(upload), set(upload))
    # Quiet interval with no additional stream credit.
    assert not ((chrome and conn.pending()) or select.select([conn], [], [], .05)[0])
    conn.sendall(frame(8, 0, 3, struct.pack('!I', POST_SIZE)))
    while True:
        kind, flags, stream, body = read(conn)
        assert kind != 8, 'flow credit returned while GET is paused'
        if kind != 0:
            continue
        assert stream == 3
        upload.extend(body)
        if flags & 1:
            assert upload == b'P' * POST_SIZE
            break
    conn.sendall(frame(1, 4, 3, status(201)) + frame(0, 0, 3, b'B' * 37) +
                 frame(1, 5, 3, b'\x00\x07x-final\x03yes'))
    if not chrome:
        # The remainder will not fit the default connection/stream windows
        # unless the application resumed GET and acknowledged consumed bytes.
        windows = set()
        while windows != {0, 1}:
            kind, _, stream, body = read(conn)
            if kind == 8 and struct.unpack('!I', body)[0] >= GET_SIZE - 65535:
                windows.add(stream)
    conn.sendall(frame(0, 0, 1, b'G' * 16384) + frame(0, 1, 1, b'G' * (GET_SIZE - initial - 16384)))


def serve_keepalive(conn):
    conn.sendall(frame(4, 0, 0, struct.pack('!HI', 4, 8192)))
    assert exact(conn, len(PREFACE)) == PREFACE
    assert read(conn) == (4, 0, 0, struct.pack('!HIHI', 2, 0, 6, 262144))
    upload, headers = 0, False
    while upload < 8192 or not headers:
        kind, flags, stream, body = read(conn)
        if kind == 1:
            assert stream == 1 and not flags & 1
            headers = True
        elif kind == 0:
            assert stream == 1 and not flags & 1
            upload += len(body)
    # A complete response, then NO_ERROR: the 24 KiB still queued is not needed.
    conn.sendall(frame(4, 1, 0) + frame(1, 5, 1, status(200)) + frame(3, 0, 1, struct.pack('!I', 0)))
    pings = []
    try:
        while True:
            kind, flags, stream, body = read(conn)
            if kind == 6 and not flags & 1:
                pings.append(body)
                if len(pings) == 1:
                    conn.sendall(frame(6, 1, 0, body))
            assert kind != 1, 'no request headers after the reset'
    except (EOFError, ConnectionResetError):
        pass
    assert len(pings) == 2, pings


def case(binary, tls_context=None, cert=None, keepalive=False):
    with socket.socket() as server, ExitStack() as stack:
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        server.settimeout(8)
        command = [binary, str(server.getsockname()[1])]
        if cert:
            command.append(str(cert))
        if keepalive:
            command.append('keepalive')
        child = subprocess.Popen(command)
        try:
            conn = stack.enter_context(server.accept()[0])
            conn.settimeout(8)
            if tls_context:
                conn = stack.enter_context(tls_context.wrap_socket(conn, server_side=True))
                assert conn.selected_alpn_protocol() == 'h2'
            if keepalive:
                serve_keepalive(conn)
            else:
                serve(conn, tls_context is not None)
            assert child.wait(timeout=8) == 0
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('--tls', action='store_true')
    parser.add_argument('--keepalive', action='store_true')
    args = parser.parse_args()
    if args.keepalive:
        case(args.binary, keepalive=True)
    elif not args.tls:
        case(args.binary)
    else:
        with tempfile.TemporaryDirectory(prefix='solaris-http2-') as tmp:
            key, cert, cfg = (Path(tmp) / name for name in ('key.pem', 'cert.pem', 'openssl.cnf'))
            cfg.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                           '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n'
                           'basicConstraints=critical,CA:TRUE\n')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                            '-out', str(cert), '-days', '1', '-config', str(cfg)],
                           check=True, capture_output=True, timeout=20)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            context.set_alpn_protocols(['h2'])
            case(args.binary, context, cert)


if __name__ == '__main__':
    main()
