#!/usr/bin/env python3
"""XHTTP wire contract against an independent Go net/http HTTP/2 peer:
packet-up seq, throttling and size bounds, out-of-order completion,
padding on the wire, request shapes per mode, and error paths."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'config'))
from runtime_proxy import Runtime, Peer, echo, config, proxy_config, by_name, http_tunnel, assert_echo, connect, until

UUID = '00112233-4455-6677-8899-aabbccddeeff'
PAYLOAD = bytes((i * 31 + 7) & 255 for i in range(40000))


class Log:
    def __init__(self, stream):
        self.events, self.queue = [], queue.Queue()
        threading.Thread(target=self.read, args=(stream,), daemon=True).start()

    def read(self, stream):
        for line in stream:
            self.queue.put(json.loads(line))

    def drain(self, settle=0.3):
        time.sleep(settle)
        while not self.queue.empty():
            self.events.append(self.queue.get())
        return self.events

    def requests(self, scenario):
        return [e for e in self.drain() if e['event'] == 'request' and e['scenario'] == scenario]


def install(runtime, node):
    conf = config(18080, 18081, route='proxy') + proxy_config(node)
    prepared = runtime.prepare(0, conf, ephemeral=True)
    runtime.commit(0)
    runtime.command('R', b'\0')
    return by_name(prepared)['web']['port']


def refused(web, target):
    with connect(web) as client:
        client.settimeout(8)
        authority = f'{target.host}:{target.port}'
        client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
        try:
            head = until(client)
        except (EOFError, ConnectionResetError, ConnectionAbortedError):
            return
        if head.startswith(b'HTTP/1.1 200 '):
            try:
                client.sendall(PAYLOAD[:64])
                assert client.recv(16) == b'', 'tunnel unexpectedly carried data'
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass


def test(args):
    with tempfile.TemporaryDirectory(prefix='solaris-xhttp-wire-') as directory, ExitStack() as stack:
        root = Path(directory)
        cert, private = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', str(private), '-out', str(cert)], check=True, capture_output=True, timeout=10)
        peer = subprocess.Popen([args.peer, str(cert), str(private)], stdout=subprocess.PIPE, text=True)
        stack.callback(lambda: (peer.kill(), peer.wait(5)))
        port = json.loads(peer.stdout.readline())['port']
        log = Log(peer.stdout)
        runtime = Runtime(args.client)
        stack.callback(runtime.abort)
        runtime.command('Y', cert.read_bytes())
        target = Peer(echo)
        base = {'name': 'proxy', 'type': 'vless', 'server': '127.0.0.1', 'port': port, 'uuid': UUID, 'tls': True,
                'tls-server-name': 'localhost', 'network': 'xhttp'}

        # packet-up: sequential POSTs with seq 0.., bounded size and spacing.
        web = install(runtime, dict(base, **{'xhttp-path': '/ok', 'xhttp-mode': 'packet-up',
            'xhttp-sc-min-posts-interval-ms': '100-120', 'xhttp-sc-max-each-post-bytes': '5000-6000',
            'xhttp-padding-bytes': '50-60', 'xhttp-host': 'cdn.example'}))
        with http_tunnel(web, target) as conn:
            conn.settimeout(15)
            assert_echo(conn, PAYLOAD)
        requests = log.requests('ok')
        gets = [r for r in requests if r['method'] == 'GET']
        posts = [r for r in requests if r['method'] == 'POST']
        assert len(gets) == 1 and gets[0]['session'] and gets[0]['proto'] == 'HTTP/2.0', gets
        session = gets[0]['session']
        assert all(r['session'] == session for r in posts), posts
        assert [r['seq'] for r in posts] == list(range(len(posts))), [r['seq'] for r in posts]
        assert sum(r['length'] for r in posts) == len(PAYLOAD) + 26, sum(r['length'] for r in posts)
        sizes = [r['length'] for r in posts]
        # RandBetween(5000, 6000) is [5000, 6000); below 8 KiB the upload pipe
        # holds one write, so each write is split at the stream's limit.
        assert max(sizes) < 6000 and max(sizes) >= 5000 and len(set(sizes[1::2][:-1])) <= 1, sizes
        assert all(r['content_length'] == r['length'] for r in posts), posts
        gaps = [(b['t'] - a['t']) / 1e6 for a, b in zip(posts, posts[1:])]
        assert min(gaps) >= 95, gaps
        assert all(50 <= r['padding'] < 60 for r in requests), [r['padding'] for r in requests]
        assert all(r['authority'] == 'cdn.example' and 'Chrome/159' in r['user_agent'] for r in requests)
        assert all(r['content_type'] == '' for r in requests), 'packet-up requests carry no gRPC type'
        print('packet-up seq/size/interval/padding passed:', len(posts), 'posts', flush=True)

        # Writes buffer up to maxUploadSize - 8 KiB while a POST waits out the interval.
        web = install(runtime, dict(base, **{'xhttp-path': '/ok', 'xhttp-mode': 'packet-up',
            'xhttp-sc-min-posts-interval-ms': '300', 'xhttp-sc-max-each-post-bytes': '200000'}))
        before = len(log.requests('ok'))
        with http_tunnel(web, target) as conn:
            conn.settimeout(15)
            assert_echo(conn, PAYLOAD * 3)
        posts = [r for r in log.requests('ok')[before:] if r['method'] == 'POST']
        assert sum(r['length'] for r in posts) == 3 * len(PAYLOAD) + 26 and len(posts) <= 4, [r['length'] for r in posts]
        print('packet-up batching passed:', [r['length'] for r in posts], flush=True)

        # Out-of-order completion: seq 1 answers 1.5 s late; later POSTs go on.
        web = install(runtime, dict(base, **{'xhttp-path': '/delay1', 'xhttp-mode': 'packet-up',
            'xhttp-sc-max-each-post-bytes': '4000'}))
        started = time.monotonic()
        with http_tunnel(web, target) as conn:
            conn.settimeout(15)
            assert_echo(conn, PAYLOAD[:20000])
            assert time.monotonic() - started < 1.2, 'uploads waited for a POST response'
        events = log.drain(settle=1.8)
        late = next(e['t'] for e in events if e['event'] == 'response' and e['seq'] == 1 and
                    any(r['session'] == e['session'] for r in log.requests('delay1')))
        later = [r for r in log.requests('delay1') if r['method'] == 'POST' and r['seq'] > 1]
        assert later and later[0]['t'] < late, 'POST seq 2 waited for the response of seq 1'
        print('out-of-order completion passed', flush=True)

        # A failed POST ends the stream; no unbounded posting afterwards.
        web = install(runtime, dict(base, **{'xhttp-path': '/fail3', 'xhttp-mode': 'packet-up',
            'xhttp-sc-max-each-post-bytes': '1000'}))
        with http_tunnel(web, target) as conn:
            conn.settimeout(8)
            conn.sendall(PAYLOAD[:20000])
            received = b''
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    received += chunk
            except (ConnectionResetError, ConnectionAbortedError):
                pass
        assert len(received) < 20000, len(received)
        seqs = [r['seq'] for r in log.requests('fail3') if r['method'] == 'POST']
        assert 3 in seqs and max(seqs) <= 5, seqs
        print('failed POST closes the stream passed', flush=True)

        # Non-200 download or stream-one response: no tunnel.
        for path, mode in (('/get404', 'packet-up'), ('/get404', 'stream-up'), ('/one500', 'stream-one')):
            web = install(runtime, dict(base, **{'xhttp-path': path, 'xhttp-mode': mode}))
            refused(web, target)
        print('non-200 responses refused', flush=True)

        # stream-up: one GET and one streaming POST of the same session.
        web = install(runtime, dict(base, **{'xhttp-path': '/ok', 'xhttp-mode': 'stream-up'}))
        before = len(log.requests('ok'))
        with http_tunnel(web, target) as conn:
            conn.settimeout(10)
            assert_echo(conn, PAYLOAD)
        shaped = log.requests('ok')[before:]
        # The peer runs each HTTP/2 stream in its own goroutine, so log order is not request order.
        assert sorted(r['method'] for r in shaped) == ['GET', 'POST'], shaped
        get, post = sorted(shaped, key=lambda r: r['method'])
        assert get['session'] == post['session'] and post['seq'] == -1, shaped
        assert post['content_type'] == 'application/grpc' and post['content_length'] == -1, shaped
        # stream-one: one sessionless POST; noGRPCHeader drops the type.
        for grpc in (True, False):
            node = dict(base, **{'xhttp-path': '/ok', 'xhttp-mode': 'stream-one'})
            if not grpc:
                node['xhttp-no-grpc-header'] = True
            web = install(runtime, node)
            before = len(log.requests('ok'))
            with http_tunnel(web, target) as conn:
                conn.settimeout(10)
                assert_echo(conn, PAYLOAD)
            shaped = log.requests('ok')[before:]
            assert len(shaped) == 1 and shaped[0]['method'] == 'POST' and shaped[0]['session'] == '', shaped
            assert shaped[0]['content_type'] == ('application/grpc' if grpc else ''), shaped
        print('stream-up and stream-one request shapes passed', flush=True)
        runtime.finish()
        target.check()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('client')
    parser.add_argument('--peer', required=True)
    test(parser.parse_args())
