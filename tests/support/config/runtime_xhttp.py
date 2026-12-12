#!/usr/bin/env python3
"""XHTTP (+XMUX) through Solaris Conf and the public runtime against the pinned Xray."""
import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from runtime_advanced import DatagramPeer, Reservations, keys, launch, reserve, xray_freedom
from runtime_proxy import (Runtime, Peer, assert_echo, by_name, config, connect, echo, http_tunnel,
                           proxy_config, udp_control, udp_exchange, until)

UUID = '00112233-4455-6677-8899-aabbccddeeff'
PASSWORD = 'solaris-xhttp-test-password'
SHORT = '0102030405060708'
LOOPBACK = '127.0.0.1'
PAYLOAD = bytes((i * 17 + 29) & 255 for i in range(65537))


def key(hex_bytes):
    return base64.urlsafe_b64encode(bytes.fromhex(hex_bytes)).decode().rstrip('=')


# RFC 7748 §6.1 Alice keypair.
PRIVATE = key('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
PUBLIC = key('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')


class Counter:
    """TCP relay that counts connections (one XMUX client is one connection)."""
    def __init__(self, upstream):
        self.upstream = upstream
        self.s = socket.socket()
        self.s.bind((LOOPBACK, 0))
        self.port = self.s.getsockname()[1]
        self.s.listen(64)
        self.accepted = 0
        self.live = 0
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                down, _ = self.s.accept()
            except OSError:
                return
            with self.lock:
                self.accepted += 1
                self.live += 1
            threading.Thread(target=self.relay, args=(down,), daemon=True).start()

    def relay(self, down):
        try:
            with down, connect(self.upstream) as up:
                pair = [down, up]
                while True:
                    readable, _, _ = select.select(pair, [], [], 30)
                    if not readable:
                        return
                    for conn in readable:
                        data = conn.recv(65536)
                        if not data:
                            return
                        pair[1 - pair.index(conn)].sendall(data)
        except OSError:
            pass
        finally:
            with self.lock:
                self.live -= 1

    def reset(self):
        with self.lock:
            self.accepted = 0

    def close(self):
        self.s.close()


def install(runtime, node):
    conf = config(18080, 18081, route='proxy') + proxy_config(node)
    prepared = runtime.prepare(0, conf, ephemeral=True)
    runtime.commit(0)
    runtime.command('R', b'\0')
    return by_name(prepared)


def tcp_round(web, target, rounds=4, payload=PAYLOAD):
    with http_tunnel(web, target) as conn:
        conn.settimeout(10)
        for _ in range(rounds):
            assert_echo(conn, payload)


def udp_round(socks, udp4, udp6, count=24, size=1200):
    control, bound = udp_control(socks)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        for target in (udp4, udp6):
            for i in range(count):
                udp_exchange(client, bound, target, bytes([i]) + PAYLOAD[:size])


def inner_tls_round(web, secure, tls):
    with http_tunnel(web, secure) as conn, tls.wrap_socket(conn, server_hostname='localhost') as inner:
        inner.settimeout(10)
        for _ in range(8):
            assert_echo(inner, PAYLOAD[:16384])


def refused(web, target):
    """The tunnel must not reach the target (Solaris reports a failed CONNECT)."""
    with connect(web) as client:
        client.settimeout(8)
        authority = f'{target.host}:{target.port}'
        client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
        try:
            head = until(client)
        except (EOFError, ConnectionResetError, ConnectionAbortedError):
            return
        if head.startswith(b'HTTP/1.1 200 '):
            # Some failures surface only after the tunnel opens: no echo back.
            try:
                client.sendall(b'probe')
                assert client.recv(16) == b'', 'tunnel unexpectedly carried data'
            except (ConnectionResetError, ConnectionAbortedError, socket.timeout, BrokenPipeError):
                pass


def tls_inbound(cert, private):
    return {'certificates': [{'certificateFile': str(cert), 'keyFile': str(private)}]}


def reality_inbound(cover):
    return {'target': f'{LOOPBACK}:{cover}', 'serverNames': ['localhost'], 'privateKey': PRIVATE,
            'shortIds': [SHORT], 'maxTimeDiff': 60000}


def build(cert, private, cover, reservations, xray):
    """Return (Xray inbounds, cases). Each case: name, node, checks."""
    inbounds, cases = [], []
    enc_private, enc_public = keys(xray, 'x25519')

    def add(name, protocol, security, xhttp, node, checks, flow=None, decryption='none', client_xhttp=None):
        port = reserve(reservations)
        if protocol == 'vless':
            user = {'id': UUID}
            if flow:
                user['flow'] = flow
            settings = {'clients': [user], 'decryption': decryption}
        else:
            settings = {'clients': [{'password': PASSWORD}]}
        stream = {'network': 'xhttp', 'security': security, 'xhttpSettings': xhttp}
        if security == 'tls':
            stream['tlsSettings'] = tls_inbound(cert, private)
        else:
            stream['realitySettings'] = reality_inbound(cover)
        inbounds.append({'tag': name, 'listen': LOOPBACK, 'port': port, 'protocol': protocol,
                         'settings': settings, 'streamSettings': stream})
        base = {'name': 'proxy', 'type': protocol, 'server': LOOPBACK, 'port': port, 'udp-relay': True,
                'tls-server-name': 'localhost', 'network': 'xhttp'}
        if protocol == 'vless':
            base.update({'uuid': UUID, 'packet-encoding': 'xudp'})
            if security == 'tls':
                base['tls'] = True
        else:
            base['password'] = PASSWORD
        if security == 'reality':
            base.update({'reality-public-key': PUBLIC, 'reality-short-id': SHORT})
        base.update(node)
        cases.append((name, base, checks, port))

    path = lambda p, mode: {'path': p, 'mode': mode}
    # The server pins each mode, so a client choosing another one is refused.
    add('vless-tls-packet-up', 'vless', 'tls', path('/p', 'packet-up'),
        {'xhttp-path': '/p', 'xhttp-mode': 'packet-up'}, {'tcp', 'udp'})
    add('vless-tls-auto', 'vless', 'tls', path('/a', 'packet-up'), {'xhttp-path': '/a'}, {'tcp'})
    add('vless-tls-stream-up', 'vless', 'tls', path('/u', 'stream-up'),
        {'xhttp-path': '/u', 'xhttp-mode': 'stream-up'}, {'tcp', 'udp'})
    add('vless-tls-stream-one', 'vless', 'tls', path('/o', 'stream-one'),
        {'xhttp-path': '/o', 'xhttp-mode': 'stream-one'}, {'tcp', 'udp'})
    add('vless-reality-auto', 'vless', 'reality', path('/r', 'stream-one'), {'xhttp-path': '/r'}, {'tcp', 'udp'})
    add('vless-reality-packet-up', 'vless', 'reality', path('/rp', 'packet-up'),
        {'xhttp-path': '/rp', 'xhttp-mode': 'packet-up'}, {'tcp'})
    encryption = f'mlkem768x25519plus.native.600s.{enc_private}'
    for mode in ('stream-up', 'packet-up'):
        add('vless-encryption-vision-' + mode, 'vless', 'tls', path('/ev' + mode[0], mode),
            {'xhttp-path': '/ev' + mode[0], 'xhttp-mode': mode, 'flow': 'xtls-rprx-vision',
             'encryption': f'mlkem768x25519plus.native.1rtt.{enc_public}'},
            {'tcp', 'udp', 'vision'}, flow='xtls-rprx-vision', decryption=encryption)
    add('vless-encryption-reality', 'vless', 'reality', path('/er', 'stream-one'),
        {'xhttp-path': '/er', 'encryption': f'mlkem768x25519plus.native.0rtt.{enc_public}'},
        {'tcp', 'udp'}, decryption=encryption)
    add('vless-vision-without-encryption', 'vless', 'tls', path('/v', 'packet-up'),
        {'xhttp-path': '/v', 'flow': 'xtls-rprx-vision'}, {'tcp-refused', 'udp-refused'}, flow='xtls-rprx-vision')
    add('trojan-tls-packet-up', 'trojan', 'tls', path('/t', 'packet-up'), {'xhttp-path': '/t'}, {'tcp', 'udp'})
    add('trojan-tls-stream-up', 'trojan', 'tls', path('/tu', 'stream-up'),
        {'xhttp-path': '/tu', 'xhttp-mode': 'stream-up'}, {'tcp', 'udp'})
    add('trojan-reality-stream-one', 'trojan', 'reality', path('/tr', 'stream-one'), {'xhttp-path': '/tr'}, {'tcp', 'udp'})
    # Obfuscation: every placement and padding method, shared by both ends.
    header = {'path': '/h/x?keep=1&z=2', 'mode': 'packet-up', 'xPaddingBytes': '64-128', 'xPaddingObfsMode': True,
              'xPaddingHeader': 'X-Pad', 'xPaddingPlacement': 'header', 'xPaddingMethod': 'tokenish',
              'sessionIDPlacement': 'header', 'seqPlacement': 'query', 'uplinkDataPlacement': 'header',
              'uplinkHTTPMethod': 'GET', 'scMaxEachPostBytes': '2000-3000', 'uplinkChunkSize': '300-700',
              'headers': {'X-Custom': 'solaris'}}
    add('vless-obfs-header', 'vless', 'tls', header,
        {'xhttp-path': '/h/x?keep=1&z=2', 'xhttp-mode': 'packet-up', 'xhttp-padding-bytes': '64-128',
         'xhttp-padding-obfs-mode': True, 'xhttp-padding-header': 'X-Pad', 'xhttp-padding-placement': 'header',
         'xhttp-padding-method': 'tokenish', 'xhttp-session-id-placement': 'header', 'xhttp-seq-placement': 'query',
         'xhttp-uplink-data-placement': 'header', 'xhttp-uplink-http-method': 'get',
         'xhttp-sc-max-each-post-bytes': '2000-3000', 'xhttp-uplink-chunk-size': '300-700',
         'xhttp-headers': 'X-Custom: solaris'}, {'tcp-small', 'udp'})
    cookie = {'path': '/c', 'mode': 'packet-up', 'xPaddingObfsMode': True, 'xPaddingKey': 'pad',
              'xPaddingPlacement': 'cookie', 'sessionIDPlacement': 'cookie', 'sessionIDKey': 'sid',
              'sessionIDTable': 'Base62', 'sessionIDLength': '12-20', 'seqPlacement': 'cookie',
              'uplinkDataPlacement': 'cookie', 'scMaxEachPostBytes': '1500-2500', 'noGRPCHeader': True}
    add('vless-obfs-cookie', 'vless', 'tls', cookie,
        {'xhttp-path': '/c', 'xhttp-mode': 'packet-up', 'xhttp-padding-obfs-mode': True, 'xhttp-padding-key': 'pad',
         'xhttp-padding-placement': 'cookie', 'xhttp-session-id-placement': 'cookie', 'xhttp-session-id-key': 'sid',
         'xhttp-session-id-table': 'Base62', 'xhttp-session-id-length': '12-20', 'xhttp-seq-placement': 'cookie',
         'xhttp-uplink-data-placement': 'cookie', 'xhttp-sc-max-each-post-bytes': '1500-2500',
         'xhttp-no-grpc-header': True}, {'tcp-small'})
    query = {'path': '/q?a=b+c', 'mode': 'stream-up', 'xPaddingObfsMode': True, 'xPaddingKey': 'qp',
             'xPaddingPlacement': 'query', 'sessionIDPlacement': 'query', 'seqPlacement': 'header',
             'uplinkHTTPMethod': 'PUT', 'xPaddingBytes': '10-20'}
    add('vless-obfs-query', 'vless', 'tls', query,
        {'xhttp-path': '/q?a=b+c', 'xhttp-mode': 'stream-up', 'xhttp-padding-obfs-mode': True, 'xhttp-padding-key': 'qp',
         'xhttp-padding-placement': 'query', 'xhttp-session-id-placement': 'query', 'xhttp-seq-placement': 'header',
         'xhttp-uplink-http-method': 'PUT', 'xhttp-padding-bytes': '10-20'}, {'tcp'})
    qih = {'path': '/qi', 'mode': 'packet-up', 'xPaddingObfsMode': True, 'xPaddingKey': 'k', 'xPaddingHeader': 'Origin-Ref',
           'xPaddingPlacement': 'queryInHeader', 'scMinPostsIntervalMs': '5-10', 'scMaxEachPostBytes': '20000'}
    add('vless-obfs-query-in-header', 'vless', 'tls', qih,
        {'xhttp-path': '/qi', 'xhttp-mode': 'packet-up', 'xhttp-padding-obfs-mode': True, 'xhttp-padding-key': 'k',
         'xhttp-padding-header': 'Origin-Ref', 'xhttp-padding-placement': 'queryInHeader',
         'xhttp-sc-min-posts-interval-ms': '5-10', 'xhttp-sc-max-each-post-bytes': '20000'}, {'tcp'})
    return inbounds, cases


def check_case(runtime, name, node, checks, tcp, small, secure, tls, udp4, udp6):
    listeners = install(runtime, node)
    web, socks = listeners['web']['port'], listeners['socks']['port']
    if 'tcp' in checks:
        tcp_round(web, tcp)
        tcp_round(web, tcp, rounds=1)
    if 'tcp-small' in checks:
        # Header/cookie uplink data limits each POST to a few KiB.
        tcp_round(web, small, rounds=3, payload=PAYLOAD[:6000])
    if 'tcp-refused' in checks:
        refused(web, tcp)
    if 'vision' in checks:
        inner_tls_round(web, secure, tls)
    if 'udp' in checks:
        udp_round(socks, udp4, udp6)
    if 'udp-refused' in checks:
        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            udp_exchange(client, bound, udp4, PAYLOAD[:64], success=False)
    print(name, 'passed', ' '.join(sorted(checks)), flush=True)


def xmux(runtime, cert, private, reservations_port, counter, tcp):
    """XMUX rotation by connection count at the server's TCP listener."""
    base = {'name': 'proxy', 'type': 'vless', 'server': LOOPBACK, 'port': counter.port, 'uuid': UUID, 'tls': True,
            'tls-server-name': 'localhost', 'network': 'xhttp', 'xhttp-path': '/x', 'xhttp-mode': 'stream-one'}

    def sequential(changes, streams, pause=0.0):
        listeners = install(runtime, dict(base, **changes))
        counter.reset()
        for _ in range(streams):
            tcp_round(listeners['web']['port'], tcp, rounds=1, payload=PAYLOAD[:4096])
            time.sleep(pause)
        return counter.accepted

    def concurrent(changes, streams):
        listeners = install(runtime, dict(base, **changes))
        counter.reset()
        tunnels = [http_tunnel(listeners['web']['port'], tcp) for _ in range(streams)]
        try:
            for conn in tunnels:
                conn.settimeout(10)
                assert_echo(conn, PAYLOAD[:1024])
        finally:
            for conn in tunnels:
                conn.close()
        return counter.accepted

    # hMaxRequestTimes=2: a stream-one stream is one request, two per connection.
    assert sequential({'xhttp-xmux-h-max-request-times': '2'}, 6) == 3, counter.accepted
    # cMaxReuseTimes=3: three streams per connection.
    assert sequential({'xhttp-xmux-c-max-reuse-times': '3'}, 6) == 2, counter.accepted
    # Defaults (maxConnections 3): sequential streams fill three connections, then reuse.
    assert sequential({}, 6) == 3, counter.accepted
    # maxConcurrency=1: concurrent streams each need a connection.
    assert concurrent({'xhttp-xmux-max-concurrency': '1'}, 4) == 4, counter.accepted
    # maxConnections=2: four concurrent streams share two connections.
    assert concurrent({'xhttp-xmux-max-connections': '2'}, 4) == 2, counter.accepted
    # hMaxReusableSecs=1: a connection is not reused after it expires.
    assert sequential({'xhttp-xmux-h-max-reusable-secs': '1', 'xhttp-xmux-max-connections': '1'}, 2, pause=1.3) == 2, counter.accepted
    # packet-up: hMaxRequestTimes moves later POSTs of one stream to new connections.
    listeners = install(runtime, dict(base, **{'xhttp-mode': 'packet-up', 'xhttp-xmux-h-max-request-times': '3'}))
    counter.reset()
    tcp_round(listeners['web']['port'], tcp, rounds=6, payload=PAYLOAD[:2048])
    assert counter.accepted >= 3, counter.accepted
    print('xmux rotation passed', flush=True)
    # A path the server does not serve answers 404: no tunnel, for every mode.
    for mode in ('packet-up', 'stream-up', 'stream-one'):
        listeners = install(runtime, dict(base, **{'xhttp-mode': mode, 'xhttp-path': '/elsewhere'}))
        refused(listeners['web']['port'], tcp)
    print('wrong path refused', flush=True)


def lifecycle(runtime, node, tcp, counter):
    """Abrupt client close mid-transfer, then a peer-side close, then reuse."""
    listeners = install(runtime, node)
    web = listeners['web']['port']
    for _ in range(3):
        conn = http_tunnel(web, tcp)
        conn.sendall(PAYLOAD)
        conn.close()
    closing = Peer(lambda conn: conn.close())
    with http_tunnel(web, closing) as conn:
        conn.settimeout(8)
        assert conn.recv(16) == b''
    tcp_round(web, tcp, rounds=2)
    closing.check()
    # Across a reload (the old instance drains), a live packet-up stream keeps rotating connections.
    web = install(runtime, dict(node, **{'xhttp-xmux-h-max-request-times': '2'}))['web']['port']
    with http_tunnel(web, tcp) as conn:
        conn.settimeout(10)
        assert_echo(conn, PAYLOAD[:4096])
        install(runtime, node)
        for _ in range(6):
            assert_echo(conn, PAYLOAD[:4096])
    print('cancel, close and reload passed', flush=True)


def stop(child):
    if child.poll() is None:
        child.terminate()
    child.wait(timeout=5)


def test(args):
    version = subprocess.check_output([args.peer, 'version'], text=True, timeout=5).splitlines()[0]
    assert args.version.removeprefix('v') in version, version
    with tempfile.TemporaryDirectory(prefix='solaris-xhttp-') as directory, ExitStack() as stack:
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

        tcp, small, secure = Peer(echo), Peer(echo), Peer(tls_echo)
        udp4, udp6 = DatagramPeer(socket.AF_INET), DatagramPeer(socket.AF_INET6)
        for udp in (udp4, udp6):
            stack.callback(udp.close)
        reservations = Reservations()
        inbounds, cases = build(cert, private, cover_port, reservations, args.peer)
        mux_port = reserve(reservations)
        inbounds.append({'tag': 'xmux', 'listen': LOOPBACK, 'port': mux_port, 'protocol': 'vless',
                         'settings': {'clients': [{'id': UUID}], 'decryption': 'none'},
                         'streamSettings': {'network': 'xhttp', 'security': 'tls', 'tlsSettings': tls_inbound(cert, private),
                                            'xhttpSettings': {'path': '/x', 'mode': 'auto'}}})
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
        counter = Counter(mux_port)
        stack.callback(counter.close)
        runtime = Runtime(args.client)
        stack.callback(runtime.abort)
        runtime.command('Y', cert.read_bytes())
        try:
            for name, node, checks, _ in cases:
                if args.only and args.only not in name:
                    continue
                mark = peer_log.tell()
                check_case(runtime, name, node, checks, tcp, small, secure, tls, udp4, udp6)
                if 'vision' in checks:
                    # Xray saw Vision's direct command: Solaris bypassed encryption over XHTTP.
                    peer_log.seek(mark)
                    log = peer_log.read()
                    assert re.search(r'Xtls Unpadding new block, content \d+ padding \d+ command 2', log), name
                    peer_log.seek(0, 2)
            if not args.only or 'xmux' in args.only:
                xmux(runtime, cert, private, mux_port, counter, tcp)
                lifecycle(runtime, dict(cases[0][1]), tcp, counter)
            runtime.finish()
            for endpoint in (tcp, small, secure, udp4, udp6):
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
    parser.add_argument('--only', default='')
    test(parser.parse_args())
