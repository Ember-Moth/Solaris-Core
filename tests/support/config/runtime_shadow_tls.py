#!/usr/bin/env python3
"""Public SDK + native Conf through sing-box ShadowTLS v3 → Shadowsocks."""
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

from runtime_advanced import DatagramPeer, Reservations, launch, reserve
from runtime_proxy import (Peer as RuntimePeer, Runtime, by_name, config, exact, proxy_config, socks_greet,
                           socks_request, socks_tcp, udp_control, udp_exchange)

PASSWORD = 'shadowtls-loopback-test'
METHODS = {'aes-128-gcm': 'ss-loopback-test',
           '2022-blake3-aes-128-gcm': base64.b64encode(b'I' * 16).decode()}
UPLOAD = bytes((i * 17 + 29) % 256 for i in range(262159))
DOWNLOAD = bytes((i * 23 + 7) % 256 for i in range(393241))


class Peer(RuntimePeer):
    def run(self, udp):
        try:
            super().run(udp)
        except OSError:
            if self.s.fileno() != -1:
                raise


def capture_relay(destination, transcript):
    def handle(client):
        seen = bytearray()
        try:
            with socket.create_connection(('127.0.0.1', destination), timeout=5) as server:
                while ready := select.select([client, server], [], [], 6)[0]:
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        if source is client:
                            seen.extend(data)
                            server.sendall(data)
                        else:
                            client.sendall(data)
        finally:
            transcript.put(bytes(seen))
    return Peer(handle)


def assert_no_proxy_records(wire):
    assert wire and wire[0] == 22 and wire[5] == 1, 'expected ClientHello on wire'
    while wire:
        assert len(wire) >= 5, 'incomplete TLS record'
        assert wire[0] in (20, 21, 22), 'unexpected post-handshake or non-TLS payload'
        size = 5 + int.from_bytes(wire[3:5], 'big')
        assert size <= len(wire), 'incomplete TLS record body'
        wire = wire[size:]


def run(args, root, cleanup):
    cert, key = root / 'cert.pem', root / 'key.pem'
    # Keep certificate fixtures local; no public DNS or system roots are used.
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True, timeout=20)
    delivered = queue.Queue()

    def exchange(conn):
        assert exact(conn, len(UPLOAD)) == UPLOAD
        conn.sendall(DOWNLOAD)
        assert conn.recv(1) == b'', 'unexpected TCP payload after shutdown'
        delivered.put(True)

    def tls_server(version):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = version
        context.load_cert_chain(cert, key)

        def accept(conn):
            try:
                with context.wrap_socket(conn, server_side=True) as secure:
                    assert secure.recv(65536) == b'', 'SS payload reached the camouflage TLS application'
            except ssl.SSLError:
                # Strict client may disconnect before the camouflage handshake finishes.
                pass
        return peer(accept)

    def peer(handler):
        fixture = Peer(handler)
        cleanup.callback(fixture.s.close)
        return fixture

    tcp = peer(exchange)
    udp = DatagramPeer(socket.AF_INET)
    cleanup.callback(udp.close)
    camouflage = tls_server(ssl.TLSVersion.TLSv1_3)
    old_tls = tls_server(ssl.TLSVersion.TLSv1_2)
    reservations = Reservations()
    cleanup.callback(lambda: [sock.close() for sock in [*reservations, *reservations.guards]])
    inbounds, ports = [], {}

    def shadow(tag, detour, handshake):
        port = reserve(reservations)
        inbounds.append({'type': 'shadowtls', 'tag': tag, 'listen': '127.0.0.1', 'listen_port': port,
                         'version': 3, 'users': [{'name': 'test', 'password': PASSWORD}], 'strict_mode': True,
                         'handshake': {'server': handshake.host, 'server_port': handshake.port}, 'detour': detour})
        return port

    for method, secret in METHODS.items():
        ss = {'type': 'shadowsocks', 'listen': '127.0.0.1', 'method': method, 'password': secret}
        inbounds.append(dict(ss, tag=method, listen_port=reserve(reservations), network='tcp'))
        ports[method] = shadow('shadow-' + method, method, camouflage)
        # SS native UDP lives on exactly the endpoint where the ShadowTLS TCP
        # listener is bound. A deliberately wrong plugin password must not matter.
        inbounds.append(dict(ss, tag='native-' + method, listen_port=ports[method], network='udp'))
    modern = '2022-blake3-aes-128-gcm'
    tls12_port = shadow('shadow-tls12', modern, old_tls)
    path = root / 'sing-box.json'
    path.write_text(json.dumps({'log': {'level': 'debug'}, 'inbounds': inbounds,
                                'outbounds': [{'type': 'direct', 'tag': 'direct'}], 'route': {'final': 'direct'}}))
    for reservation in reservations:
        reservation.close()
    log = cleanup.enter_context((root / 'sing-box.log').open('w+'))
    sing = launch(args.peer, path, ports[modern], log)

    def stop_sing():
        sing.terminate()
        try:
            sing.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sing.kill(); sing.wait(timeout=5)
    cleanup.callback(stop_sing)
    runtime = Runtime(args.client)
    cleanup.callback(runtime.abort)

    def node(method, port, *, secret=PASSWORD, sni='localhost', uot=True):
        value = {'name': 'edge', 'type': 'ss', 'server': '127.0.0.1', 'port': port,
                 'encrypt-method': method, 'password': METHODS[method], 'udp-relay': True,
                 'shadow-tls-password': secret, 'shadow-tls-sni': sni, 'shadow-tls-version': 3}
        if uot:
            value.update({'udp-over-tcp': True, 'udp-over-tcp-version': 2})
        return config(18080, 18081, route='edge') + proxy_config(value)

    def activate(text):
        listeners = by_name(runtime.prepare(0, text, ephemeral=True))
        runtime.commit(0); runtime.command('R', b'\0')
        return listeners['socks']['port']

    def datagrams(socks_port, label):
        control, bound = udp_control(socks_port)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            for size in (41, 8191, 137):
                udp_exchange(client, bound, udp, label.encode() + UPLOAD[:size])
        udp.check()

    try:
        runtime.prepare(0, node(modern, ports[modern]), ephemeral=True, expected=-1)  # no host PEM (PEM-only host)
        runtime.command('Y', cert.read_bytes())
        for method, server in ports.items():
            socks = activate(node(method, server))
            with socks_tcp(socks, tcp) as client:
                client.sendall(UPLOAD)
                assert exact(client, len(DOWNLOAD)) == DOWNLOAD
                client.shutdown(socket.SHUT_WR)
            assert delivered.get(timeout=5)
            datagrams(socks, 'uot')
            socks = activate(node(method, server, secret='bad-password', uot=False))
            datagrams(socks, 'native')
            print(f'{method}: large bidirectional TCP, UoT and independent native UDP passed', flush=True)
        for label, upstream, secret, sni in [
            ('wrong password', ports[modern], 'bad-password', 'localhost'),
            ('wrong certificate name', ports[modern], PASSWORD, 'wrong.example'),
            ('plain TLS endpoint', camouflage.port, PASSWORD, 'localhost'),
            ('TLS 1.2 camouflage', tls12_port, PASSWORD, 'localhost'),
        ]:
            transcript = queue.Queue()
            relay = capture_relay(upstream, transcript)
            cleanup.callback(relay.s.close)
            socks = activate(node(modern, relay.port, secret=secret, sni=sni))
            with socks_greet(socks) as client:
                socks_request(client, tcp.host, tcp.port, success=False)
            assert_no_proxy_records(transcript.get(timeout=8))
            relay.check()
            print(f'{label}: negative SOCKS reply; no proxy records sent', flush=True)
        runtime.finish()
        for fixture in (tcp, camouflage, old_tls):
            fixture.check()
    except Exception:
        log.seek(0)
        print(log.read(), flush=True)
        print('Solaris connections:', runtime.command('L', b'\1'), flush=True)
        tcp.check()
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('--peer', required=True)
    parser.add_argument('--version', required=True)
    args = parser.parse_args()
    version = subprocess.check_output([args.peer, 'version'], text=True).splitlines()[0]
    assert args.version.removeprefix('v') in version, version
    with ExitStack() as cleanup:
        root = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='solaris-shadow-tls-')))
        run(args, root, cleanup)


if __name__ == '__main__':
    main()
