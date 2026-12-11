#!/usr/bin/env python3
"""Solaris Conf and public SDK against sing-box and a controlled TLS/H2 peer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

from runtime_advanced import DatagramPeer, launch
from runtime_proxy import (Runtime, address, by_name, config, exact, proxy_config, read_address,
                           socks_greet, socks_tcp, udp_control, udp_exchange)
from runtime_trojan import Peer, stop

PASSWORD = 'naive-loopback-test'
DOMAIN = 'naive-target.test'
BANNER = b'naive peer banner\n'
UPLOAD = bytes((i * 17 + 29) & 255 for i in range(614419))
DOWNLOAD = bytes((i * 23 + 7) & 255 for i in range(786451))
EARLY = b'The client sent this before the 200 response.'
H2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'


def frame(kind, flags, stream, data=b''):
    return len(data).to_bytes(3, 'big') + bytes((kind, flags)) + struct.pack('!I', stream) + data


def read_frame(conn):
    head = exact(conn, 9)
    return head[3], head[4], int.from_bytes(head[5:], 'big'), exact(conn, int.from_bytes(head[:3], 'big'))


def padded(data):
    return struct.pack('!HB', len(data), 4) + data + b'\0' * 4


def controlled_peer(context, evidence, reconnect):
    def handler(conn):
        with context.wrap_socket(conn, server_side=True) as secure:
            assert secure.selected_alpn_protocol() == 'h2'
            assert exact(secure, 24) == H2_PREFACE
            assert read_frame(secure) == (4, 0, 0, struct.pack('!HIHIHIHI', 1, 65536, 2, 0, 4, 6291456, 6, 262144))
            assert read_frame(secure) == (8, 0, 0, struct.pack('!I', 15663105))
            secure.sendall(frame(4, 0, 0))
            if reconnect.is_set():
                # The first CONNECT on the replacement carrier uses the mode
                # already learned for this proxy, before this carrier's 200.
                wire = bytearray()
                while True:
                    kind, _, sid, data = read_frame(secure)
                    if kind == 0:
                        assert sid == 1
                        wire.extend(data)
                        if len(wire) >= 3 and len(wire) >= 3 + len(EARLY) + wire[2]:
                            assert wire[3:3 + len(EARLY)] == EARLY
                            break
                secure.sendall(frame(1, 4, 1, b'\x88\x00\x07padding\x01~') + frame(0, 1, 1, padded(BANNER)))
                return
            streams = set()
            while streams != {1, 3}:
                kind, _, sid, data = read_frame(secure)
                assert kind != 0, ('DATA before first 200', sid, data)
                if kind == 1:
                    streams.add(sid)
            # Both local clients pipelined DATA with their SOCKS requests.
            # Wait for a prohibited early frame before replying to either.
            timeout = secure.gettimeout()
            secure.settimeout(.25)
            try:
                while True:
                    kind, _, sid, data = read_frame(secure)
                    assert kind != 0, ('DATA before first 200', sid, data)
            except socket.timeout:
                pass
            finally:
                secure.settimeout(timeout)
            for stream in (1, 3):
                secure.sendall(frame(1, 4, stream, b'\x88\x00\x07padding\x01~'))
                wire = bytearray()
                while True:
                    kind, _, sid, data = read_frame(secure)
                    if kind == 0:
                        assert sid == stream, ('DATA before this stream\'s 200', sid, data)
                        wire.extend(data)
                        if len(wire) >= 3 and len(wire) >= 3 + len(EARLY) + wire[2]:
                            assert wire[3:3 + len(EARLY)] == EARLY
                            break
                secure.sendall(frame(0, 1, stream, padded(BANNER)))
            while streams:
                kind, flags, sid, _ = read_frame(secure)
                if kind == 3 or (kind == 0 and flags & 1):
                    streams.discard(sid)
            for i in (1, 2):
                stream = 2 * i + 3
                wire = bytearray()
                while True:
                    kind, flags, sid, data = read_frame(secure)
                    if sid != stream:
                        continue
                    if kind == 1:
                        assert flags == 0x24 and data[:5] == b'\x80\0\0\0\x92', (flags, data)
                    elif kind == 0:
                        wire.extend(data)
                        if i < 2:
                            if len(wire) < 3 or len(wire) < 3 + len(EARLY) + wire[2]:
                                continue
                            assert wire[:2] == struct.pack('!H', len(EARLY)) and wire[3:3 + len(EARLY)] == EARLY
                            assert wire[3 + len(EARLY):] == b'\0' * wire[2]
                        else:
                            if len(wire) < len(EARLY):
                                continue
                            assert wire == EARLY, wire
                        break
                # The peer cannot reach this line before receiving application
                # DATA. In particular no 200 has been written to TLS yet.
                evidence.put(i)
                secure.sendall(frame(1, 4, stream, b'\x88'))
                if i != 1:
                    secure.sendall(frame(0, 1, stream, BANNER))
                # Wait for the local half close or reset before the next
                # exchange, so the next CONNECT starts at root priority.
                while True:
                    try:
                        kind, flags, sid, _ = read_frame(secure)
                    except EOFError:
                        raise AssertionError('unexpected carrier EOF between CONNECT streams') from None
                    if sid == stream and (kind == 3 or (kind == 0 and flags & 1)):
                        break
            while True:
                kind, _, stream, _ = read_frame(secure)
                if kind == 1 and stream == 9:
                    break
            # With no early write, this valid 200 can switch from the cached
            # raw mode to padding. An END_STREAM with truncated DATA is then
            # a protocol failure, not a short deliverable application write.
            reconnect.set()
            secure.sendall(frame(1, 4, 9, b'\x88\x00\x07padding\x01~') +
                           frame(7, 0, 0, struct.pack('!II', 9, 0)) + frame(0, 1, 9, b'\0\x06\x02ab'))
            evidence.put(3)
            try:
                while read_frame(secure)[:3] != (3, 0, 9):
                    pass
            except EOFError:
                pass  # Runtime stop may race the final RST.
    return Peer(handler)


def expect_closed(conn):
    try:
        assert conn.recv(1) == b'', 'received application bytes from a failed stream'
    except (ConnectionResetError, ConnectionAbortedError):
        pass


def controlled_udp(context, cases, complete):
    def handler(conn):
        with context.wrap_socket(conn, server_side=True) as secure:
            assert exact(secure, 24) == H2_PREFACE
            secure.sendall(frame(4, 0, 0))
            inputs = {}
            for index, (stream, host, port, payload) in enumerate(cases):
                while True:
                    kind, flags, sid, data = read_frame(secure)
                    if kind == 1:
                        assert sid == stream and flags == 0x24 and sid not in inputs
                        inputs[sid] = bytearray()
                        secure.sendall(frame(1, 4, sid, b'\x88\x00\x07padding\x01~\x00\x12padding-type-reply\x01' + b'1'))
                    if kind == 0:
                        assert sid == stream
                        body = inputs[sid]
                        body.extend(data)
                        if len(body) < 3:
                            continue
                        length, pad = struct.unpack('!HB', body[:3])
                        if len(body) < 3 + length + pad:
                            continue
                        standard = address(host, port)
                        uot = bytes(({1: 0, 4: 1, 3: 2}[standard[0]],)) + standard[1:]
                        encoded = uot + struct.pack('!H', len(payload)) + payload
                        prefix = b'\0' + standard if index == 0 or cases[index - 1][0] != stream else b''
                        assert body[3:3 + length] == prefix + encoded, body
                        assert body[3 + length:] == b'\0' * pad, body
                        body.clear()
                        secure.sendall(frame(0, 0, sid, padded(encoded)))
                        break
            complete.put(True)
            # Keep the connection up until the replies reach the runtime.
            while True:
                try:
                    read_frame(secure)
                except EOFError:
                    break
    return Peer(handler)


def run(args, root, cleanup):
    key, cert, openssl = root / 'key.pem', root / 'cert.pem', root / 'cert.cnf'
    openssl.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                       '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n'
                       'basicConstraints=critical,CA:TRUE\n')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                    '-out', str(cert), '-days', '1', '-config', str(openssl)],
                   check=True, capture_output=True, timeout=20)
    accepted = queue.Queue()

    def exchange(conn):
        accepted.put(True)
        conn.sendall(BANNER)
        with ThreadPoolExecutor(max_workers=1) as pool:
            sent = pool.submit(conn.sendall, DOWNLOAD)
            assert exact(conn, len(UPLOAD)) == UPLOAD
            sent.result(timeout=5)
        # Keep the origin alive until the client has consumed all download
        # bytes; avoid racing the reference router's stream teardown.
        assert exact(conn, 1) == b'!'

    tcp = Peer(exchange)
    cleanup.callback(tcp.s.close)
    udp4, udp4b, udp6 = (DatagramPeer(family) for family in (socket.AF_INET, socket.AF_INET, socket.AF_INET6))
    for endpoint in (udp4, udp4b, udp6):
        cleanup.callback(endpoint.close)
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        peer_port = reserved.getsockname()[1]
    reference = root / 'sing-box.json'
    reference.write_text(json.dumps({
        'log': {'level': 'debug'},
        'dns': {'servers': [{'type': 'hosts', 'tag': 'loopback', 'predefined': {DOMAIN: ['127.0.0.1']}}]},
        'inbounds': [{'type': 'naive', 'network': 'tcp', 'listen': '127.0.0.1', 'listen_port': peer_port,
                      'users': [{'username': 'test', 'password': PASSWORD}],
                      'tls': {'enabled': True, 'alpn': ['h2'], 'certificate_path': str(cert), 'key_path': str(key)}}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'final': 'direct', 'default_domain_resolver': {'server': 'loopback'}},
    }))
    log = cleanup.enter_context((root / 'sing-box.log').open('w+'))
    reference_process = launch(args.peer, reference, peer_port, log)
    cleanup.callback(stop, reference_process)
    connections = queue.Queue()

    def relay(source, target):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                target.sendall(data)
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def tap(client):
        connections.put(True)
        client.settimeout(None)
        with socket.create_connection(('127.0.0.1', peer_port), timeout=3) as proxy:
            proxy.settimeout(None)
            reverse = threading.Thread(target=relay, args=(proxy, client), daemon=True)
            reverse.start()
            relay(client, proxy)
            reverse.join(timeout=3)

    counter = Peer(tap)
    cleanup.callback(counter.s.close)
    runtime = Runtime(args.client)
    cleanup.callback(runtime.abort)

    def conf(port, password):
        return config(18080, 18081, route='edge') + proxy_config({
            'name': 'edge', 'type': 'naive', 'server': '127.0.0.1', 'port': port,
            'username': 'test', 'password': password, 'tls-server-name': 'localhost', 'udp-relay': True,
        })

    def activate(port=counter.port, password=PASSWORD):
        listeners = by_name(runtime.prepare(0, conf(port, password), ephemeral=True))
        runtime.commit(0)
        runtime.command('R', b'\0')
        return listeners['socks']['port']

    try:
        runtime.prepare(0, conf(counter.port, PASSWORD), ephemeral=True, expected=-1)
        runtime.command('Y', cert.read_bytes())
        socks = activate()
        target = SimpleNamespace(host=DOMAIN, port=tcp.port)
        with ExitStack() as tunnels, ThreadPoolExecutor(max_workers=4) as pool:
            channels = [tunnels.enter_context(socks_tcp(socks, target)) for _ in range(4)]
            sends = [pool.submit(conn.sendall, UPLOAD) for conn in channels]
            for conn, sent in zip(channels, sends):
                assert exact(conn, len(BANNER)) == BANNER
                assert exact(conn, len(DOWNLOAD)) == DOWNLOAD
                sent.result(timeout=5)
                conn.sendall(b'!')
                assert accepted.get(timeout=5)
        assert connections.get(timeout=5) and connections.empty(), 'concurrent CONNECT streams did not share one TLS connection'

        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            # Mix destinations and cross the eight-record transition on the
            # real peer's asymmetric padding path before trying IPv6/domain.
            for index in range(10):
                dst = udp4 if index % 2 == 0 else udp4b
                data = bytes([index]) + UPLOAD[:8191 if index == 1 else 31]
                udp_exchange(client, bound, dst, data)
                assert dst.received.get(timeout=5)[2] == data
            udp_exchange(client, bound, udp6, b'IPv6')
            assert udp6.received.get(timeout=5)[2] == b'IPv6'
            payload = b'domain resolved by sing-box'
            client.sendto(b'\0\0\0' + address(DOMAIN, udp4b.port) + payload, bound)
            assert client.recv(65536) in [b'\0\0\0' + address(host, udp4b.port) + payload for host in (DOMAIN, udp4b.host)]
            assert udp4b.received.get(timeout=5)[2] == payload
        assert connections.empty(), 'UoT did not reuse the idle HTTP/2 session'

        bad = activate(password='wrong')
        bad_revision = runtime.command('Q')['revision']
        with socks_greet(bad) as client:
            client.sendall(b'\x05\x01\x00' + address(tcp.host, tcp.port) + EARLY)
            try:
                response = exact(client, 3)
                assert response[0] == 5 and response[2] == 0, response
                read_address(client)
                if response[1] == 0:
                    assert client.recv(1) == b'', 'wrong password reached the destination'
            except (EOFError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
        deadline = time.monotonic() + 5
        while True:
            failed = [x for x in runtime.command('L', b'\1')['connections']
                      if x['revision'] == bad_revision and x['state'] == 3]
            if failed:
                # Depending on the platform the denial arrives as 407, RST,
                # or a closed carrier. The origin must never receive a dial.
                assert all(item['status'] in (-13, -8, -5) for item in failed), failed
                break
            assert time.monotonic() < deadline, 'no asynchronous failure for denied CONNECT'
            time.sleep(.01)
        assert accepted.empty(), 'wrong password reached the TCP origin'

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key); context.set_alpn_protocols(['h2'])
        evidence, reconnect = queue.Queue(), threading.Event()
        controlled = controlled_peer(context, evidence, reconnect)
        cleanup.callback(controlled.s.close)
        socks = activate(port=controlled.port)
        with socks_greet(socks) as first, socks_greet(socks) as second:
            request = b'\x05\x01\x00' + address(tcp.host, tcp.port) + EARLY
            first.sendall(request)
            second.sendall(request)
            # The inbound's two flows may reach HTTP/2 in either order.
            for client in (first, second):
                assert exact(client, 3) == b'\x05\x00\x00'
                read_address(client)
            for client in (first, second):
                assert exact(client, len(BANNER)) == BANNER
        for i in (1, 2):
            with socks_tcp(socks, tcp) as client:
                client.sendall(EARLY)
                try:
                    assert evidence.get(timeout=4) == i
                except queue.Empty as error:
                    controlled.check()
                    raise AssertionError(f'no early DATA on controlled stream {i}') from error
                if i == 1:
                    try:
                        assert client.recv(1) == b'', 'rejected early padding was silently accepted'
                    except (ConnectionResetError, ConnectionAbortedError):
                        pass
                else:
                    assert exact(client, len(BANNER)) == BANNER
        with socks_tcp(socks, tcp) as client:
            assert evidence.get(timeout=4) == 3
            expect_closed(client)
        with socks_tcp(socks, tcp) as client:
            client.sendall(EARLY)
            assert exact(client, len(BANNER)) == BANNER

        bad_alpn = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # In TLS 1.2 the server observes client Finished before sending its
        # own, so immediate post-ALPN rejection cannot race the test handshake.
        bad_alpn.maximum_version = ssl.TLSVersion.TLSv1_2
        bad_alpn.load_cert_chain(cert, key); bad_alpn.set_alpn_protocols(['http/1.1'])
        checked = queue.Queue()

        def http1_only(conn):
            with bad_alpn.wrap_socket(conn, server_side=True) as secure:
                assert secure.selected_alpn_protocol() == 'http/1.1'
                try:
                    assert secure.recv(1) == b'', 'HTTP/2 bytes sent without h2 ALPN'
                except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
                    pass
                checked.put(True)

        http1 = Peer(http1_only)
        cleanup.callback(http1.s.close)
        socks = activate(port=http1.port)
        with socks_greet(socks) as client:
            client.sendall(b'\x05\x01\x00' + address(tcp.host, tcp.port))
            try:
                result = exact(client, 3)
                assert result[0] == 5 and result[1] != 0, result
                read_address(client)
            except (EOFError, ConnectionResetError, ConnectionAbortedError):
                pass
        try:
            assert checked.get(timeout=4)
        except queue.Empty:
            http1.check()
            raise

        def fail_carrier(conn):
            with context.wrap_socket(conn, server_side=True) as secure:
                assert exact(secure, 24) == H2_PREFACE
                secure.sendall(frame(4, 0, 0))
                ids = []
                while len(ids) != 2:
                    kind, _, sid, _ = read_frame(secure)
                    if kind == 1:
                        ids.append(sid)
                assert ids == [1, 3], ids

        failed_peer = Peer(fail_carrier)
        cleanup.callback(failed_peer.s.close)
        socks = activate(port=failed_peer.port)
        with socks_greet(socks) as first, socks_greet(socks) as second:
            request = b'\x05\x01\x00' + address(tcp.host, tcp.port)
            first.sendall(request)
            second.sendall(request)
            for client in (first, second):
                try:
                    result = exact(client, 3)
                    assert result[0] == 5 and result[1] != 0, result
                    read_address(client)
                    expect_closed(client)
                except (EOFError, ConnectionResetError, ConnectionAbortedError):
                    pass

        complete = queue.Queue()
        datagrams = [(1, udp4.host, udp4.port, b'A'), (1, udp4b.host, udp4b.port, UPLOAD[:8191]),
                     (1, udp4.host, udp4.port, b'A again'), (3, udp6.host, udp6.port, b'IPv6'),
                     (5, DOMAIN, udp4b.port, b'domain')]
        udp_peer = controlled_udp(context, datagrams, complete)
        cleanup.callback(udp_peer.s.close)
        socks = activate(port=udp_peer.port)
        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            for _, host, port, payload in datagrams:
                udp_exchange(client, bound, SimpleNamespace(host=host, port=port), payload)
            assert complete.get(timeout=5)
        runtime.finish()
        for endpoint in (tcp, udp4, udp4b, udp6, counter, controlled, http1, failed_peer, udp_peer):
            endpoint.check()
        print('Naive HTTPS: probe, concurrent CONNECT, fast open and reconnect; TCP and UoT reuse one TLS carrier')
    except Exception:
        log.seek(0)
        print(log.read(), flush=True)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('--peer', required=True)
    parser.add_argument('--version', required=True)
    args = parser.parse_args()
    version = subprocess.check_output([args.peer, 'version'], text=True).splitlines()[0]
    assert version.split()[-1].removeprefix('v') == args.version.removeprefix('v'), version
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='solaris-naive-')))
        run(args, root, cleanup)


if __name__ == '__main__':
    main()
