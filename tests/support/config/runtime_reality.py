#!/usr/bin/env python3
"""REALITY through Solaris Conf and the public runtime, with independent peers."""
import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from runtime_advanced import DatagramPeer, Reservations, launch, reserve, xray_freedom
from runtime_proxy import (Runtime, Peer, assert_echo, by_name, config, connect, echo,
                           http_tunnel, proxy_config, udp_control, udp_exchange, until)

UUID = '00112233-4455-6677-8899-aabbccddeeff'
PASSWORD = 'solaris-reality-test-password'
SHORT = '0102030405060708'
CLOCK_WINDOW_MS = 3000
LOOPBACK = '127.0.0.1'
PAYLOAD = bytes((i * 17 + 29) & 255 for i in range(16387))


def key(hex_bytes):
    return base64.urlsafe_b64encode(bytes.fromhex(hex_bytes)).decode().rstrip('=')


# RFC 7748 §6.1 Alice keypair and Bob's distinct public key.
PRIVATE = key('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
PUBLIC = key('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
WRONG = key('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')


class Tap:
    """A single-use TCP relay recording both directions until the client closes."""
    def __init__(self, upstream, delay=0):
        self.s = socket.socket()
        self.s.bind((LOOPBACK, 0))
        self.host, self.port = self.s.getsockname()
        self.s.settimeout(10)
        self.s.listen(1)
        self.captures = queue.Queue()
        threading.Thread(target=self.relay, args=(upstream, delay), daemon=True).start()

    def relay(self, upstream_port, delay):
        wire = [bytearray(), bytearray()]
        try:
            downstream, _ = self.s.accept()
            with downstream, connect(upstream_port) as upstream:
                sockets = [downstream, upstream]
                readers = sockets[:]
                while readers:
                    readable, _, _ = select.select(readers, [], [], 8)
                    assert readable, 'relay did not receive EOF'
                    for conn in readable:
                        direction = sockets.index(conn)
                        other = sockets[1 - direction]
                        try:
                            data = conn.recv(65536)
                        except (ConnectionResetError, ConnectionAbortedError):
                            data = b''
                        if data:
                            if direction == 0 and not wire[0] and delay:
                                time.sleep(delay)  # Age the sealed timestamp, not the system clock.
                            wire[direction].extend(data)
                            try:
                                other.sendall(data)
                            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                                pass
                        else:
                            readers.remove(conn)
                            if direction == 0:
                                readers.clear()
                                break
                            try:
                                other.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
            self.captures.put(tuple(bytes(part) for part in wire))
        except Exception as exc:
            self.captures.put(exc)
        finally:
            self.s.close()

    def capture(self):
        result = self.captures.get(timeout=10)
        if isinstance(result, Exception):
            raise result
        return result


def records(wire):
    while wire:
        assert len(wire) >= 5 and wire[1] == 3, wire[:10].hex()
        end = 5 + int.from_bytes(wire[3:5], 'big')
        assert len(wire) >= end
        yield wire[:end]
        wire = wire[end:]


def check_client_hello(wire, expected_shares):
    hello = next(records(wire))[5:]
    assert hello[0] == 1 and int.from_bytes(hello[1:4], 'big') == len(hello) - 4
    assert hello[38] == 32 and any(hello[39:71]), 'missing authenticated session ID'

    def vector(data, width):
        end = width + int.from_bytes(data[:width], 'big')
        assert len(data) >= end
        return data[width:end], data[end:]

    _, tail = vector(hello[71:], 2)  # cipher suites
    _, tail = vector(tail, 1)  # compression
    extensions, trailing = vector(tail, 2)
    assert not trailing
    shares = []
    while extensions:
        kind = int.from_bytes(extensions[:2], 'big')
        value, extensions = vector(extensions[2:], 2)
        assert kind not in (41, 42, 45), 'PSK, early data or PSK modes offered'
        if kind == 51:
            entries, trailing = vector(value, 2)
            assert not trailing
            while entries:
                group = int.from_bytes(entries[:2], 'big')
                _, entries = vector(entries[2:], 2)
                if (group & 0x0f0f) != 0x0a0a or (group >> 8) != (group & 0xff):
                    shares.append(group)
    assert shares == expected_shares, (shares, expected_shares)


def install(runtime, node, ordinary=None):
    conf = config(18080, 18081, route='proxy') + proxy_config(node)
    if ordinary:
        conf += proxy_config(ordinary).split('\n', 1)[1]
    prepared = runtime.prepare(0, conf, ephemeral=True)
    runtime.commit(0)
    runtime.command('R', b'\0')
    return by_name(prepared)


def transfer(runtime, node, tcp, tls, secure, udp4, udp6):
    vision = 'flow' in node
    outer_tap = Tap(node['port']) if vision else None
    inner_tap = Tap(secure.port) if vision else None
    listeners = install(runtime, dict(node, port=outer_tap.port) if vision else node)
    web, socks = listeners['web']['port'], listeners['socks']['port']
    if vision:
        with http_tunnel(web, inner_tap) as conn, tls.wrap_socket(conn, server_hostname='localhost') as inner:
            for _ in range(20):
                assert_echo(inner, PAYLOAD)
        outer = outer_tap.capture()
        nested = inner_tap.capture()
        check_client_hello(outer[0], [4588] if node.get('reality-key-share') == 'hybrid' else [4588, 29])
        for outer_direction, nested_direction in zip(outer, nested):
            assert any(record[0] == 23 and len(record) > 1024 and record in outer_direction
                       for record in records(nested_direction)), 'no byte-identical raw inner TLS record on REALITY wire'
        outer_tap.s.close()
        inner_tap.s.close()
        # Use the real inbound for the independent UDP association.
        listeners = install(runtime, node)
        socks = listeners['socks']['port']
    else:
        with http_tunnel(web, tcp) as conn:
            conn.settimeout(10)
            for i in range(20):
                try:
                    assert_echo(conn, PAYLOAD)
                except TimeoutError:
                    print('TCP transfer stalled at chunk', i, runtime.command('F'), flush=True)
                    raise
    control, bound = udp_control(socks)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        # Xray's reference XUDP buffers are 2 KiB; exercise a sustained
        # transfer with MTU-sized datagrams instead of oversized packets.
        count, size = (48, 1400) if node['type'] == 'vless' else (12, 8192)
        for target in (udp4, udp6):
            for i in range(count):
                try:
                    udp_exchange(client, bound, target, bytes([i]) + PAYLOAD[:size])
                except TimeoutError:
                    print('UDP stalled at', target.host, i, runtime.command('F'), flush=True)
                    raise
    tcp.check()


def reject(runtime, node, authority, target, delay=0, ordinary=None):
    tap = Tap(target, delay=delay)
    web = install(runtime, dict(node, port=tap.port), ordinary)['web']['port']
    try:
        with connect(web) as client:
            client.settimeout(8)
            # Queue application bytes with the request, before auth can finish.
            client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode() + PAYLOAD)
            try:
                assert not until(client).startswith(b'HTTP/1.1 200 ')
            except (EOFError, ConnectionResetError, ConnectionAbortedError):
                pass
        outgoing, incoming = tap.capture()
        client_records = list(records(outgoing))
        server_records = list(records(incoming))
        assert client_records and client_records[0][0] == 22, 'missing ClientHello'
        check_client_hello(outgoing, [4588, 29])
        assert all(record == b'\x14\x03\x03\x00\x01\x01' for record in client_records[1:]), 'client sent data after ClientHello'
        assert server_records and server_records[0][0] == 22 and server_records[0][5] == 2, 'no camouflage ServerHello'
        assert any(record[0] == 23 for record in server_records), 'no camouflage encrypted handshake'
    finally:
        tap.s.close()


def peer_config(protocol, ports, cover):
    if protocol == 'vless':
        inbounds = []
        for port, vision in zip(ports, (False, True)):
            client = {'id': UUID}
            if vision:
                client['flow'] = 'xtls-rprx-vision'
            inbounds.append({'listen': LOOPBACK, 'port': port, 'protocol': 'vless',
                             'settings': {'clients': [client], 'decryption': 'none'},
                             'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
                                 'target': f'{LOOPBACK}:{cover}', 'serverNames': ['localhost'],
                                 'privateKey': PRIVATE, 'shortIds': [SHORT], 'maxTimeDiff': CLOCK_WINDOW_MS}}})
        # Pinned Xray defaults to blackholing private destinations. Allow
        # loopback only and pin the v4 UDP source to an IPv4-only socket.
        outbounds, ipv6 = xray_freedom({'tag': 'direct', 'protocol': 'freedom', 'settings': {
            'finalRules': [{'action': 'allow', 'network': 'tcp,udp', 'ip': ['127.0.0.1/32', '::1/128']}]}})
        return {'log': {'loglevel': 'warning'}, 'inbounds': inbounds, 'outbounds': outbounds,
                'routing': {'rules': [ipv6]}}
    # sing-box serves AnyTLS and Trojan with the same users/TLS REALITY block.
    return {'log': {'level': 'warn'}, 'inbounds': [{'type': protocol, 'listen': LOOPBACK, 'listen_port': ports[0],
             'users': [{'name': 'runtime', 'password': PASSWORD}], 'tls': {
                 'enabled': True, 'server_name': 'localhost', 'reality': {
                     'enabled': True, 'private_key': PRIVATE, 'short_id': [SHORT], 'max_time_difference': f'{CLOCK_WINDOW_MS}ms',
                     'handshake': {'server': LOOPBACK, 'server_port': cover}}}}],
             'outbounds': [{'type': 'direct', 'tag': 'direct'}], 'route': {'final': 'direct'}}


def stop(child):
    if child.poll() is None:
        child.terminate()
    child.wait(timeout=5)


def test(args):
    version = subprocess.check_output([args.peer, 'version'], text=True, timeout=5).splitlines()[0]
    assert args.version.removeprefix('v') in version, version
    with tempfile.TemporaryDirectory(prefix='solaris-reality-') as directory, ExitStack() as stack:
        root = Path(directory)
        cert, private = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', str(private), '-out', str(cert)], check=True, capture_output=True, timeout=10)
        log = stack.enter_context((root / 'camouflage.log').open('w+'))
        cover = subprocess.Popen([args.camouflage, str(cert), str(private)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=log, text=True)
        stack.callback(stop, cover)
        line = cover.stdout.readline()
        if not line:
            log.seek(0)
            raise AssertionError(log.read())
        cover_port = json.loads(line)['target_tls13']
        tls = ssl.create_default_context(cafile=cert)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        # The decoy is a working, trusted TLS server, not a handshake error fixture.
        with connect(cover_port) as conn, tls.wrap_socket(conn, server_hostname='localhost') as ordinary:
            assert ordinary.version() == 'TLSv1.3'

        def tls_echo(conn):
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version = ssl.TLSVersion.TLSv1_3
            server.load_cert_chain(cert, private)
            with server.wrap_socket(conn, server_side=True) as inner:
                echo(inner)

        tcp, secure = Peer(echo), Peer(tls_echo)
        udp4, udp6 = DatagramPeer(socket.AF_INET), DatagramPeer(socket.AF_INET6)
        for udp in (udp4, udp6):
            stack.callback(udp.close)
        reservations = Reservations()
        ports = [reserve(reservations) for _ in range(2 if args.protocol == 'vless' else 1)]
        for guard in reservations.guards:
            stack.callback(guard.close)
        path = root / 'peer.json'
        path.write_text(json.dumps(peer_config(args.protocol, ports, cover_port)))
        for sock in reservations:
            sock.close()
        peer_log = stack.enter_context((root / 'peer.log').open('w+'))
        stack.callback(stop, launch(args.peer, path, ports[0], peer_log))
        runtime = Runtime(args.client)
        stack.callback(runtime.abort)
        node = {'name': 'proxy', 'type': args.protocol, 'server': LOOPBACK, 'port': ports[0],
                'tls-server-name': 'localhost', 'reality-public-key': PUBLIC, 'reality-short-id': SHORT,
                'udp-relay': True}
        if args.protocol == 'vless':
            node.update({'uuid': UUID, 'packet-encoding': 'xudp'})
        else:
            node['password'] = PASSWORD
        try:
            for index, port in enumerate(ports):
                candidate = dict(node, port=port)
                if index:
                    candidate['flow'] = 'xtls-rprx-vision'
                for share in (None, 'hybrid' if args.protocol == 'vless' else 'x25519'):
                    selected = dict(candidate)
                    if share:
                        selected['reality-key-share'] = share
                    transfer(runtime, selected, tcp, tls, secure, udp4, udp6)
                    print(args.protocol, selected.get('flow', ''), share or 'hybrid+x25519 (default)',
                          'TCP/UDP4/UDP6 passed', flush=True)
            # Include an unused ordinary TLS node so the runtime really
            # loads the decoy CA: REALITY must not fall back even then.
            runtime.command('Y', cert.read_bytes())
            ordinary = {field: value for field, value in node.items() if not field.startswith('reality-')}
            ordinary.update(name='ordinary', port=cover_port)
            if args.protocol == 'vless':
                ordinary['tls'] = True
            uncontacted = queue.Queue()
            destination = Peer(lambda conn: uncontacted.put(True))
            for name, changes, target, delay in [('key', {'reality-public-key': WRONG}, ports[0], 0),
                                                  ('short ID', {'reality-short-id': 'ff'}, ports[0], 0),
                                                  ('time window', {}, ports[0], CLOCK_WINDOW_MS / 1000 + .3),
                                                  ('ordinary certificate', {}, cover_port, 0)]:
                reject(runtime, dict(node, **changes), f'{LOOPBACK}:{destination.port}', target, delay, ordinary)
                assert uncontacted.empty(), f'{name}: proxy dialed the inner destination'
                print(args.protocol, name, 'rejected without proxy payload on wire', flush=True)
            runtime.finish()
            for endpoint in (tcp, secure, udp4, udp6, destination):
                endpoint.check()
        except Exception:
            for output in (peer_log, log):
                output.seek(0)
                print(output.read()[-8000:], flush=True)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('--protocol', required=True, choices=['vless', 'anytls', 'trojan'])
    parser.add_argument('--peer', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--camouflage', required=True)
    test(parser.parse_args())
