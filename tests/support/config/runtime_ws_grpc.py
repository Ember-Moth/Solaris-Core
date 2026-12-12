#!/usr/bin/env python3
"""ws, httpupgrade and gRPC through Solaris Conf and the public runtime against the pinned Xray.

A second, raw peer records what Solaris puts on the wire: the TLS ALPN offer and
the HTTP/1.1 Upgrade request head (Chrome 159 field order and values)."""
import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import re
import socket
import ssl
import subprocess
import tempfile
import threading

from runtime_advanced import DatagramPeer, Reservations, keys, launch, reserve, xray_freedom
from runtime_proxy import Runtime, Peer, echo, http_tunnel, assert_echo
from runtime_xhttp import (LOOPBACK, PASSWORD, PAYLOAD, PUBLIC, SHORT, UUID, inner_tls_round, install, reality_inbound,
                           refused, stop, tcp_round, tls_inbound, udp_round)

CHROME_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
             'Chrome/159.0.0.0 Safari/537.36')
SETTINGS = {'ws': 'wsSettings', 'httpupgrade': 'httpupgradeSettings', 'grpc': 'grpcSettings'}


def build(cert, private, cover, reservations, xray, networks):
    """Return (Xray inbounds, cases). Each case: name, node, checks, port."""
    inbounds, cases = [], []
    enc_private, enc_public = keys(xray, 'x25519')

    def add(name, protocol, security, network, settings, node, checks, flow=None, decryption='none'):
        if network not in networks:
            return
        port = reserve(reservations)
        if protocol == 'vless':
            user = {'id': UUID}
            if flow:
                user['flow'] = flow
            inbound = {'clients': [user], 'decryption': decryption}
        else:
            inbound = {'clients': [{'password': PASSWORD}]}
        stream = {'network': network, 'security': security, SETTINGS[network]: settings}
        if security == 'tls':
            stream['tlsSettings'] = tls_inbound(cert, private)
        elif security == 'reality':
            stream['realitySettings'] = reality_inbound(cover)
        inbounds.append({'tag': name, 'listen': LOOPBACK, 'port': port, 'protocol': protocol,
                         'settings': inbound, 'streamSettings': stream})
        base = {'name': 'proxy', 'type': protocol, 'server': LOOPBACK, 'port': port, 'udp-relay': True,
                'network': network}
        if protocol == 'vless':
            base.update({'uuid': UUID, 'packet-encoding': 'xudp'})
            if security == 'tls':
                base.update({'tls': True, 'tls-server-name': 'localhost'})
        else:
            base.update({'password': PASSWORD, 'tls-server-name': 'localhost'})
        if security == 'reality':
            base.update({'tls-server-name': 'localhost', 'reality-public-key': PUBLIC, 'reality-short-id': SHORT})
        base.update(node)
        cases.append((name, base, checks, port))

    both = {'tcp', 'udp'}
    # The server checks the Host name (Solaris adds the non-default port, Xray strips it) and the path.
    add('vless-ws-tls', 'vless', 'tls', 'ws', {'path': '/w', 'host': 'localhost'}, {'ws-path': '/w'}, both)
    add('vless-ws-plain', 'vless', 'none', 'ws', {'path': '/p'},
        {'ws-path': 'p', 'ws-host': 'cdn.example', 'ws-headers': 'X-Forwarded-Proto: https|User-Agent: chrome'}, both)
    # Early data: Xray strips ?ed= on both ends and reads Sec-WebSocket-Protocol when present.
    add('vless-ws-ed', 'vless', 'tls', 'ws', {'path': '/e?ed=2048'}, {'ws-path': '/e?ed=2048'}, both)
    # The server pings every second; Solaris answers and keeps the stream.
    add('vless-ws-heartbeat', 'vless', 'tls', 'ws', {'path': '/hb', 'heartbeatPeriod': 1}, {'ws-path': '/hb'}, {'tcp-slow'})
    add('trojan-ws-tls', 'trojan', 'tls', 'ws', {'path': '/t'}, {'ws-path': '/t'}, both)
    add('vless-httpupgrade-tls', 'vless', 'tls', 'httpupgrade', {'path': '/u', 'host': 'localhost'},
        {'httpupgrade-path': '/u'}, both)
    add('vless-httpupgrade-plain', 'vless', 'none', 'httpupgrade', {'path': '/q?a=1'}, {'httpupgrade-path': '/q?a=1'}, both)
    add('trojan-httpupgrade-tls', 'trojan', 'tls', 'httpupgrade', {'path': '/tu'}, {'httpupgrade-path': '/tu'}, both)
    add('vless-grpc-tls', 'vless', 'tls', 'grpc', {'serviceName': 'svc'}, {'grpc-service-name': 'svc'}, both)
    add('vless-grpc-plain', 'vless', 'none', 'grpc', {'serviceName': 'plain'}, {'grpc-service-name': 'plain'}, both)
    add('vless-grpc-multi', 'vless', 'tls', 'grpc', {'serviceName': '/my/sample/t1|t2'},
        {'grpc-service-name': '/my/sample/t1|t2', 'grpc-multi-mode': True, 'grpc-idle-timeout': 15}, both)
    add('trojan-grpc-tls', 'trojan', 'tls', 'grpc', {'serviceName': 'tg'}, {'grpc-service-name': 'tg'}, both)
    add('vless-grpc-reality', 'vless', 'reality', 'grpc', {'serviceName': 'r'}, {'grpc-service-name': 'r'}, both)
    add('trojan-grpc-reality', 'trojan', 'reality', 'grpc', {'serviceName': 'tr'}, {'grpc-service-name': 'tr'}, both)
    encryption = f'mlkem768x25519plus.native.600s.{enc_private}'
    for network, settings, node in (('ws', {'path': '/v'}, {'ws-path': '/v'}),
                                    ('grpc', {'serviceName': 'v'}, {'grpc-service-name': 'v'})):
        add(f'vless-{network}-encryption-vision', 'vless', 'tls', network, settings,
            dict(node, **{'flow': 'xtls-rprx-vision', 'encryption': f'mlkem768x25519plus.native.1rtt.{enc_public}'}),
            {'tcp', 'udp', 'vision'}, flow='xtls-rprx-vision', decryption=encryption)
    add('vless-httpupgrade-vision-without-encryption', 'vless', 'tls', 'httpupgrade', {'path': '/nv'},
        {'httpupgrade-path': '/nv', 'flow': 'xtls-rprx-vision'}, {'tcp-refused', 'udp-refused'}, flow='xtls-rprx-vision')
    # A path or service the server does not serve refuses the tunnel.
    add('vless-ws-wrong-path', 'vless', 'tls', 'ws', {'path': '/right'}, {'ws-path': '/wrong'}, {'tcp-refused'})
    add('vless-httpupgrade-wrong-path', 'vless', 'tls', 'httpupgrade', {'path': '/right'},
        {'httpupgrade-path': '/wrong'}, {'tcp-refused'})
    add('vless-grpc-wrong-service', 'vless', 'tls', 'grpc', {'serviceName': 'right'}, {'grpc-service-name': 'wrong'},
        {'tcp-refused'})
    return inbounds, cases


def check_case(runtime, name, node, checks, tcp, secure, tls, udp4, udp6):
    listeners = install(runtime, node)
    web, socks = listeners['web']['port'], listeners['socks']['port']
    if 'tcp' in checks:
        tcp_round(web, tcp)
        tcp_round(web, tcp, rounds=1)
    if 'tcp-slow' in checks:
        with http_tunnel(web, tcp) as conn:
            conn.settimeout(10)
            for _ in range(4):
                assert_echo(conn, PAYLOAD[:4096])
                threading.Event().wait(1.2)
    if 'tcp-refused' in checks:
        refused(web, tcp)
    if 'vision' in checks:
        inner_tls_round(web, secure, tls)
    if 'udp' in checks:
        udp_round(socks, udp4, udp6)
    if 'udp-refused' in checks:
        from runtime_proxy import udp_control, udp_exchange
        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            udp_exchange(client, bound, udp4, PAYLOAD[:64], success=False)
    print(name, 'passed', ' '.join(sorted(checks)), flush=True)


class Capture:
    """Raw HTTP/1.1 peer: records the negotiated ALPN and one request head, then answers 404."""
    def __init__(self, cert=None, private=None):
        self.s = socket.socket()
        self.s.bind((LOOPBACK, 0))
        self.port = self.s.getsockname()[1]
        self.s.listen(8)
        self.context = None
        if cert is not None:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(cert, private)
            # Server preference: h2 wins whenever the client offers it.
            self.context.set_alpn_protocols(['h2', 'http/1.1'])
        self.results = queue.Queue()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.s.accept()
            except OSError:
                return
            alpn, head = None, b''
            try:
                conn.settimeout(5)
                if self.context is not None:
                    conn = self.context.wrap_socket(conn, server_side=True)
                    alpn = conn.selected_alpn_protocol()
                while b'\r\n\r\n' not in head:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except (OSError, ssl.SSLError) as error:
                head = repr(error).encode()
            finally:
                conn.close()
                self.results.put((alpn, head))

    def close(self):
        self.s.close()


CHROME_ORDER = ['Host', 'Connection', 'Pragma', 'Cache-Control', 'User-Agent', 'Upgrade', 'Origin',
                'Sec-WebSocket-Version', 'Accept-Encoding', 'Accept-Language']


def check_head(head, target, host, origin, encoding, extra):
    lines = head.decode('latin-1').split('\r\n')
    assert lines[0] == f'GET {target} HTTP/1.1', lines[0]
    fields = [line.split(': ', 1) for line in lines[1:] if line]
    names = [name for name, _ in fields]
    expected = CHROME_ORDER + [name for name, _ in extra] + ['Sec-WebSocket-Key', 'Sec-WebSocket-Extensions']
    assert names == expected, names
    values = dict(fields)
    assert values['Host'] == host and values['Origin'] == origin, values
    assert values['Connection'] == 'Upgrade' and values['Upgrade'] == 'websocket', values
    assert values['Pragma'] == 'no-cache' and values['Cache-Control'] == 'no-cache', values
    assert values['User-Agent'] == CHROME_UA and values['Accept-Language'] == 'en-US,en;q=0.9', values
    assert values['Sec-WebSocket-Version'] == '13' and values['Accept-Encoding'] == encoding, values
    assert values['Sec-WebSocket-Extensions'] == 'permessage-deflate; client_max_window_bits', values
    assert len(base64.b64decode(values['Sec-WebSocket-Key'], validate=True)) == 16, values
    for name, value in extra:
        assert values[name] == value, values
    assert head.endswith(b'\r\n\r\n') and head.count(b'\r\n\r\n') == 1, head


def capture(runtime, cert, private, tcp, networks):
    """ALPN and the opening handshake exactly as sent, over TLS and plain TCP."""
    secure, plain = Capture(cert, private), Capture()
    try:
        checks = []
        if 'ws' in networks:
            checks += [
                (secure, {'type': 'vless', 'tls': True, 'tls-server-name': 'localhost', 'network': 'ws',
                          'ws-path': '/a b/%41?x=1', 'ws-headers': 'X-Test: one|Accept-Language: de'},
                 '/a%20b/A?x=1', f'localhost:{secure.port}', f'https://localhost:{secure.port}',
                 'gzip, deflate, br, zstd', [('X-Test', 'one')], 'de'),
                (plain, {'type': 'vless', 'network': 'ws', 'ws-host': 'front.example'},
                 '/', f'front.example:{plain.port}', f'http://front.example:{plain.port}', 'gzip, deflate', [], None),
            ]
        if 'httpupgrade' in networks:
            checks.append((secure, {'type': 'trojan', 'password': PASSWORD, 'tls-server-name': 'localhost',
                                    'network': 'httpupgrade', 'httpupgrade-path': '/h?k=v',
                                    'httpupgrade-host': 'cdn.example:443'},
                           '/h%3Fk=v', 'cdn.example:443', 'https://cdn.example', 'gzip, deflate, br, zstd', [], None))
        for peer, node, target, host, origin, encoding, extra, language in checks:
            node = dict(node, name='proxy', server=LOOPBACK, port=peer.port)
            if node['type'] == 'vless':
                node['uuid'] = UUID
            listeners = install(runtime, node)
            refused(listeners['web']['port'], tcp)
            alpn, head = peer.results.get(timeout=10)
            if peer is secure:
                assert alpn == 'http/1.1', alpn
            if language is not None:
                head = head.replace(f'Accept-Language: {language}'.encode(), b'Accept-Language: en-US,en;q=0.9')
            check_head(head, target, host, origin, encoding, extra)
        print('handshake capture passed', len(checks), flush=True)
    finally:
        secure.close()
        plain.close()


def test(args):
    networks = set(args.networks.split(','))
    version = subprocess.check_output([args.peer, 'version'], text=True, timeout=5).splitlines()[0]
    assert args.version.removeprefix('v') in version, version
    with tempfile.TemporaryDirectory(prefix='solaris-ws-grpc-') as directory, ExitStack() as stack:
        root = Path(directory)
        cert, private = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', str(private), '-out', str(cert)], check=True, capture_output=True, timeout=10)
        cover_log = stack.enter_context((root / 'camouflage.log').open('w+'))
        cover = subprocess.Popen([args.camouflage, str(cert), str(private)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=cover_log, text=True)
        stack.callback(stop, cover)
        cover_port = json.loads(cover.stdout.readline())['target_tls13']
        tls = ssl.create_default_context(cafile=cert)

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
        inbounds, cases = build(cert, private, cover_port, reservations, args.peer, networks)
        for guard in reservations.guards:
            stack.callback(guard.close)
        outbounds, ipv6 = xray_freedom({'tag': 'direct', 'protocol': 'freedom', 'settings': {
            'finalRules': [{'action': 'allow', 'network': 'tcp,udp', 'ip': ['127.0.0.1/32', '::1/128']}]}})
        peer = {'log': {'loglevel': 'debug', 'access': 'none'}, 'inbounds': inbounds, 'outbounds': outbounds,
                'routing': {'rules': [ipv6]}}
        path = root / 'peer.json'
        path.write_text(json.dumps(peer))
        for sock in reservations:
            sock.close()
        peer_log = stack.enter_context((root / 'peer.log').open('w+'))
        stack.callback(stop, launch(args.peer, path, cases[0][3], peer_log))
        runtime = Runtime(args.client)
        stack.callback(runtime.abort)
        runtime.command('Y', cert.read_bytes())
        try:
            for name, node, checks, _ in cases:
                if args.only and args.only not in name:
                    continue
                mark = peer_log.tell()
                check_case(runtime, name, node, checks, tcp, secure, tls, udp4, udp6)
                if 'vision' in checks:
                    # Xray saw Vision's direct command: Solaris bypassed encryption over the network.
                    peer_log.seek(mark)
                    log = peer_log.read()
                    assert re.search(r'Xtls Unpadding new block, content \d+ padding \d+ command 2', log), name
                    peer_log.seek(0, 2)
            if not args.only or 'capture' in args.only:
                capture(runtime, cert, private, tcp, networks)
            runtime.finish()
            for endpoint in (tcp, secure, udp4, udp6):
                endpoint.check()
        except Exception:
            peer_log.seek(0)
            print(peer_log.read()[-12000:], flush=True)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('--peer', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--camouflage', required=True)
    parser.add_argument('--networks', default='ws,httpupgrade,grpc')
    parser.add_argument('--only', default='')
    test(parser.parse_args())
