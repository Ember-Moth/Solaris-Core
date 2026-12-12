#!/usr/bin/env python3
"""Native Conf → public SDK/runtime → TLS Trojan against pinned sing-box."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace

from runtime_advanced import DatagramPeer, launch
from runtime_proxy import (Peer as RuntimePeer, Runtime, address, by_name, config, exact, http_tunnel,
                           proxy_config, read_address, socks_greet, socks_request, socks_tcp,
                           udp_control, udp_exchange)

PASSWORD = 'trojan-loopback-test'
DOMAIN = 'trojan-target.test'
BANNER = b'trojan server speaks first\n'
TRAILER = b'after client half-close\n'
UPLOAD = bytes((i * 17 + 29) & 255 for i in range(262159))
DOWNLOAD = bytes((i * 23 + 7) & 255 for i in range(393241))


class Peer(RuntimePeer):
    def run(self, udp):
        try:
            super().run(udp)
        except OSError:
            if self.s.fileno() != -1:
                raise


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)


def run(args, root, cleanup):
    key, cert, openssl = root / 'key.pem', root / 'cert.pem', root / 'cert.cnf'
    openssl.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                       '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n'
                       'basicConstraints=critical,CA:TRUE\n')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                    '-out', str(cert), '-days', '1', '-config', str(openssl)],
                   check=True, capture_output=True, timeout=20)
    accepted, delivered = queue.Queue(), queue.Queue()

    def exchange(conn):
        accepted.put(True)
        conn.sendall(BANNER)
        with ThreadPoolExecutor(max_workers=1) as pool:
            sent = pool.submit(conn.sendall, DOWNLOAD)
            assert exact(conn, len(UPLOAD)) == UPLOAD
            sent.result(timeout=5)
        assert conn.recv(1) == b''
        conn.sendall(TRAILER)
        delivered.put(True)

    tcp = Peer(exchange)
    cleanup.callback(tcp.s.close)
    udp4, udp4b, udp6 = (DatagramPeer(family) for family in (socket.AF_INET, socket.AF_INET, socket.AF_INET6))
    for endpoint in (udp4, udp4b, udp6):
        cleanup.callback(endpoint.close)
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        port = reserved.getsockname()[1]
    reference = root / 'sing-box.json'
    reference.write_text(json.dumps({
        'log': {'level': 'warn'},
        'dns': {'servers': [{'type': 'hosts', 'tag': 'loopback', 'predefined': {DOMAIN: ['127.0.0.1']}}]},
        'inbounds': [{'type': 'trojan', 'listen': '127.0.0.1', 'listen_port': port,
                      'users': [{'name': 'test', 'password': PASSWORD}],
                      'tls': {'enabled': True, 'certificate_path': str(cert), 'key_path': str(key)}}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'final': 'direct', 'default_domain_resolver': {'server': 'loopback'}},
    }))
    log = cleanup.enter_context((root / 'sing-box.log').open('w+'))
    child = launch(args.peer, reference, port, log)
    cleanup.callback(stop, child)
    runtime = Runtime(args.client)
    cleanup.callback(runtime.abort)

    def conf(password=PASSWORD, sni='localhost', server_port=port):
        return config(18080, 18081, route='edge') + proxy_config({
            'name': 'edge', 'type': 'trojan', 'server': '127.0.0.1', 'port': server_port,
            'password': password, 'tls-server-name': sni, 'udp-relay': True,
        })

    def activate(**options):
        listeners = by_name(runtime.prepare(0, conf(**options), ephemeral=True))
        runtime.commit(0)
        runtime.command('R', b'\0')
        return listeners

    try:
        runtime.prepare(0, conf(), ephemeral=True, expected=-1)  # the PEM-only host has no trust yet
        runtime.command('Y', cert.read_bytes())
        listeners = activate()
        assert listeners['web']['worker'] != listeners['socks']['worker']
        socks = listeners['socks']['port']
        tcp_name = SimpleNamespace(host=DOMAIN, port=tcp.port)
        with http_tunnel(listeners['web']['port'], tcp_name) as first, socks_tcp(socks, tcp) as second:
            for client in (first, second):
                assert exact(client, len(BANNER)) == BANNER
                with ThreadPoolExecutor(max_workers=1) as pool:
                    sent = pool.submit(client.sendall, UPLOAD)
                    assert exact(client, len(DOWNLOAD)) == DOWNLOAD
                    sent.result(timeout=5)
                client.shutdown(socket.SHUT_WR)
                assert exact(client, len(TRAILER)) == TRAILER
                assert accepted.get(timeout=5) and delivered.get(timeout=5)

        def check_datagrams(channels, packets):
            facts = runtime.command('L')['connections']
            datagrams = [entry for entry in facts if entry['packets_read'] == packets]
            assert len(datagrams) == 1 and datagrams[0]['channels'] == channels, facts

        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            for dst, data in ((udp4, b'first IPv4'), (udp4b, UPLOAD[:8191]), (udp4, b'first IPv4 again')):
                udp_exchange(client, bound, dst, data)
            check_datagrams(1, 3)  # one active TLS datagram lane for A/B/A
            udp_exchange(client, bound, udp6, b'IPv6')
            target = SimpleNamespace(host=DOMAIN, port=udp4b.port)
            payload = b'resolved at reference server'
            client.sendto(b'\0\0\0' + address(target.host, target.port) + payload, bound)
            reply = client.recv(65536)
            assert reply in [b'\0\0\0' + address(host, target.port) + payload for host in (DOMAIN, udp4b.host)], reply
            assert udp4b.received.get(timeout=5)[2] == UPLOAD[:8191]
            assert udp4b.received.get(timeout=5)[2] == payload
            check_datagrams(3, 5)  # shared association has one lane per address family

        wrong_password = activate(password='incorrect')['socks']['port']
        with socks_greet(wrong_password) as client:
            client.sendall(b'\x05\x01\x00' + address(tcp.host, tcp.port))
            try:
                header = exact(client, 3)
                assert header[0] == 5 and header[2] == 0, header
                read_address(client)
                if header[1] == 0:
                    # Trojan sends no authentication acknowledgment. A local
                    # SOCKS success may precede the independent peer's EOF.
                    client.sendall(UPLOAD[:128])
                    assert client.recv(1) == b'', 'wrong password reached the destination'
            except (EOFError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
        mismatch = activate(sni='wrong.example')['socks']['port']
        with socks_greet(mismatch) as client:
            socks_request(client, tcp.host, tcp.port, success=False)
        assert accepted.empty(), 'negative cases reached the TCP origin'

        # The pinned peer tests interoperability. A controlled TLS peer can
        # also verify a single first write and inject a malformed reply.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        injected = queue.Queue()
        dst = address(udp4.host, udp4.port)
        data = b'first datagram'
        frame = dst + struct.pack('!H', len(data))

        def malformed(conn):
            with context.wrap_socket(conn, server_side=True) as secure:
                auth = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
                assert secure.recv(16384) == auth + b'\r\n\x03' + dst + b'\r\n' + frame + b'\r\n' + data
                secure.sendall(frame + b'\r\r' + data)
                injected.put(True)
                assert secure.recv(1) == b'', 'malformed frame did not close TLS'

        bad_peer = Peer(malformed)
        cleanup.callback(bad_peer.s.close)
        socks = activate(server_port=bad_peer.port)['socks']['port']
        revision = runtime.command('Q')['revision']
        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            client.sendto(b'\0\0\0' + dst + data, bound)
            assert injected.get(timeout=5)
            deadline = time.monotonic() + 5
            while True:
                current = [entry for entry in runtime.command('L', b'\1')['connections']
                           if entry['revision'] == revision and entry['kind'] == 2]
                if current and current[0]['state'] == 3:
                    assert current[0]['status'] == -8 and current[0]['packets_read'] == 0, current  # SOLARIS_EIO
                    break
                assert time.monotonic() < deadline, current
                time.sleep(.01)
        runtime.finish()
        for endpoint in (tcp, udp4, udp4b, udp6, bad_peer):
            endpoint.check()
        print('Trojan TLS: bidirectional TCP on two owners; UDP A/B/A, IPv6 and domain; wrong password, TLS name and malformed frame rejected')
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
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='solaris-trojan-')))
        run(args, root, cleanup)


if __name__ == '__main__':
    main()
