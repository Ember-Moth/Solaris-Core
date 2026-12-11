#!/usr/bin/env python3
"""Drive the DoH client contract against the independent Go HTTP/2 fault-injection peer.

The C binary reports what the client observed (JSON); the peer reports what it
received on the wire (frames, headers, RST_STREAM, PING, connection counts). A
case passes only when both sides agree with the documented behavior. Loopback
only; certificates are ephemeral and generated with the OpenSSL CLI.
"""
import argparse
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from child_process import run as run_child

EIO, ETIMEDOUT, ECANCELLED, EAGAIN, EACCESS, EMSGSIZE, ECLOSED, EINVAL, ENETWORK = -8, -6, -9, -11, -13, -14, -5, -1, -15
RST_CANCEL, RST_NO_ERROR = 8, 0
cases_run = 0
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback control port: never via a proxy


def certificates(directory):
    openssl = shutil.which('openssl')
    if not openssl:
        raise RuntimeError('OpenSSL CLI is required for ephemeral DoH TLS fixtures')
    output = []
    for name in ('trusted', 'other'):
        cert, key = directory / (name + '.pem'), directory / (name + '.key')
        subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert),
                        '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1'],
                       check=True, capture_output=True, timeout=30)
        output.append((cert, key))
    return output


class Peer:
    def __init__(self, binary, cert, key, host='127.0.0.1', flags=()):
        self.host = host
        self.log = tempfile.TemporaryFile('w+')
        self.process = subprocess.Popen([str(binary), '-cert', str(cert), '-key', str(key), '-host', host, *flags],
                                        stdout=subprocess.PIPE, stderr=self.log, text=True)
        line = self.process.stdout.readline()
        if not line:
            self.log.seek(0)
            raise RuntimeError('DoH peer failed to start: ' + self.log.read())
        ports = json.loads(line)
        self.port, self.control = ports['port'], ports['control']

    def url(self, path):
        host = '[%s]' % self.host if ':' in self.host else self.host
        return 'http://%s:%d%s' % (host, self.control, path)

    def diagnostics(self):
        self.log.seek(0)
        return self.log.read()

    def stats(self):
        try:
            with OPENER.open(self.url('/stats'), timeout=5) as response:
                return json.loads(response.read())
        except OSError as error:
            raise RuntimeError(f'DoH peer unreachable ({error}); peer log:\n{self.diagnostics()}') from error

    def reset(self):
        OPENER.open(self.url('/reset'), timeout=5).read()

    def close(self):
        try:
            OPENER.open(self.url('/quit'), timeout=2).read()
        except OSError:
            pass
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self.log.close()


class Harness:
    def __init__(self, binary, ca):
        self.binary, self.ca = binary, ca

    def run(self, peer, flags, specs, ca=None, timeout=20, expect_exit=0, allowed_bad=()):
        global cases_run
        peer.reset()
        command = [str(self.binary), peer.host, str(peer.port), str(ca or self.ca), *flags, '--', *specs]
        completed = run_child(command, capture_output=True, text=True, timeout=timeout)
        assert completed.returncode == expect_exit, (flags, specs, completed.returncode, completed.stdout, completed.stderr)
        result = json.loads(completed.stdout) if expect_exit == 0 else None
        time.sleep(0.05)  # let the peer observe the final close/RST before sampling
        stats = peer.stats()
        # A client that correctly rejects a response closes while the peer may
        # still be reading or writing; that I/O failure is the peer's, not a
        # fault. The last two are Winsock's WSAECONNABORTED/WSAECONNRESET.
        closed = ('use of closed network connection', 'broken pipe', 'connection reset by peer',
                  'aborted by the software in your host machine.', 'forcibly closed by the remote host.')
        assert not [b for b in stats['bad'] if not b.startswith(tuple(allowed_bad))
                    and not (b.startswith(('read:', 'write:')) and b.endswith(closed))], (specs, stats['bad'])
        if result is not None:
            assert result['callbacks'] == result['accepted'], (specs, result)
            assert result['allocation_failures'] == 0 or any(f.startswith('--fail') or f.startswith('fail-alloc') for f in flags), result
        cases_run += 1
        return result, stats


def q(result, index=0):
    return result['queries'][index]


def ok(result, index=0, ttls=None, negative=False):
    query = q(result, index)
    assert query['status'] == 0 and query['callbacks'] == 1 and query['http_status'] == 200, query
    assert query['id'] == 0x1000 + index, query
    assert (query['rcode'] == 3 and query['answers'] == 0) if negative else (query['rcode'] == 0 and query['last_octet'] == 42), query
    if ttls is not None:
        assert query['ttls'] == ttls, (query, ttls)
    return query


def failed(result, index=0, status=None, http=None, attempts=None):
    query = q(result, index)
    assert query['status'] != 0 and query['callbacks'] == 1 and query['ttls'] == [], query
    if status is not None:
        assert query['status'] == status or (isinstance(status, tuple) and query['status'] in status), (query, status)
    if http is not None:
        assert query['http_status'] == http, (query, http)
    if attempts is not None:
        assert query['attempts'] == attempts, (query, attempts)
    return query


def lifecycle(result):
    assert result['create'] == 0 and result['on_close'] == 1 and result['parent_closed'] == 1, result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('--peer', required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    capabilities = json.loads(subprocess.check_output([str(binary), '--capabilities'], text=True))
    assert capabilities['tls'] and capabilities['doh'], 'DoH contract requires a TLS + encrypted-DNS build'
    parsed = json.loads(subprocess.check_output([str(binary), '--parse'], text=True))
    assert parsed == {'parse': 'ok'}, parsed
    with tempfile.TemporaryDirectory(prefix='solaris-doh-') as temporary:
        (trusted, key), (other, _) = certificates(Path(temporary))
        harness = Harness(binary, trusted)
        peers = []

        def start(host='127.0.0.1', *flags):
            peer = Peer(args.peer, trusted, key, host, flags)
            peers.append(peer)
            return peer

        try:
            main_peer = start()
            run_matrix(harness, main_peer, start, other)
        finally:
            for peer in peers:
                peer.close()
    print(f'{cases_run} DNS-over-HTTPS cases passed against an independent Go HTTP/2 peer')


def run_matrix(h, peer, start, other):
    port = peer.port
    # ---- baseline POST: wire shape, SETTINGS, no stray frames ----
    result, stats = h.run(peer, [], ['ok'])
    lifecycle(result); ok(result, ttls=[60])
    request = stats['requests'][0]
    assert stats['connections'] == 1 and len(stats['requests']) == 1 and result['policy_calls'] == 1, stats
    assert request['method'] == 'POST' and request['scheme'] == 'https' and request['path'] == '/dns-query', request
    assert request['authority'] == f'localhost:{port}' and request['content_type'] == 'application/dns-message', request
    assert request['accept'] == 'application/dns-message' and request['dns_id'] == 0, request  # ID zero upstream
    assert request['content_length'] == str(request['body_len']) and request['body_len'] > 12, request
    assert stats['alpn'] == {'h2': 1} and stats['resets'] == [] and stats['goaways_sent'] == 0, stats
    assert stats['client_settings']['enable_push'] == 0 and stats['client_settings']['max_concurrent_streams'] == 0, stats
    assert stats['client_settings']['max_header_list_size'] == 16 * 1024, stats
    assert stats['http1_requests'] == 0 and stats['plain_connections'] == 0, stats
    # ---- GET: unpadded canonical base64url, no body, no content-type ----
    result, stats = h.run(peer, [], ['ok:G'])
    lifecycle(result); ok(result, ttls=[60])
    request = stats['requests'][0]
    assert request['method'] == 'GET' and request['path'].startswith('/dns-query?dns=') and request['content_type'] == '', request
    assert request['dns_id'] == 0 and request['accept'] == 'application/dns-message', request
    # ---- method is per query; both share one connection ----
    result, stats = h.run(peer, [], ['reuse1:P', 'reuse2:G', 'reuse3:P'])
    lifecycle(result)
    for index in range(3):
        ok(result, index)
    assert stats['connections'] == 1 and result['policy_calls'] == 1 and len(stats['requests']) == 3, stats
    assert sorted(r['method'] for r in stats['requests']) == ['GET', 'POST', 'POST'], stats
    assert {r['conn'] for r in stats['requests']} == {1} and sorted(r['stream'] for r in stats['requests']) == [1, 3, 5], stats
    # ---- explicit authority/path; numeric identity; custom path with GET ----
    result, stats = h.run(peer, ['path=/doh/q', 'authority=doh.example:8443'], ['ok:G'])
    ok(result); request = stats['requests'][0]
    assert request['path'].startswith('/doh/q?dns=') and request['authority'] == 'doh.example:8443', request
    result, stats = h.run(peer, ['identity=127.0.0.1'], ['ok'])
    ok(result); assert stats['requests'][0]['authority'] == f'127.0.0.1:{port}', stats
    result, stats = h.run(peer, ['carrier'], ['ok'])
    ok(result); assert result['carrier_opens'] == 1 and result['policy_calls'] == 1, result
    # ---- IPv6 ----
    try:
        v6 = start('::1')
    except (RuntimeError, OSError):
        v6 = None
    if v6:
        result, stats = h.run(v6, [], ['ok', 'ok:G'])
        ok(result, 0); ok(result, 1)
        assert stats['connections'] == 1, stats
    # ---- Age: positive TTLs, saturation, strict grammar, RFC 2308 negative lifetime ----
    for name, ttl in (('age20', 80), ('ageeq', 0), ('ageover', 0)):
        result, _ = h.run(peer, [], [name]); query = ok(result, ttls=[ttl])
        assert query['age'] == (20 if name != 'ageover' else 4294967295), query
    result, _ = h.run(peer, [], ['negage']); query = ok(result, negative=True)
    assert query['rcode'] == 3 and query['soa_minimum'] == 60 and query['soa_ttl'] == 40, query  # min(300, 60) - 20
    result, _ = h.run(peer, [], ['neg0']); query = ok(result, negative=True); assert query['soa_ttl'] == 300 and query['age'] == 0, query
    result, _ = h.run(peer, [], ['negage500']); query = ok(result, negative=True); assert query['soa_ttl'] == 0, query
    # 'agews' (" 20 ") is invalid in HTTP/2 itself; nghttp2 would drop it, so it must fail the query instead.
    for name in ('agebad', 'ageneg', 'ageempty', 'agelist', 'agedec', 'agedup', 'agews'):
        result, stats = h.run(peer, [], [name]); failed(result, status=EIO)
        assert stats['connections'] == 1, (name, stats)
    # ---- content type, encoding ----
    result, _ = h.run(peer, [], ['ctcase']); ok(result)
    for name in ('ctparam', 'cttext', 'ctmissing', 'encoded'):
        result, _ = h.run(peer, [], [name]); failed(result, status=EIO, http=200)
    result, _ = h.run(peer, [], ['ctdup']); failed(result, status=EIO)  # rejected while the header block is still being read
    # ---- status codes; redirects are failures and are never followed ----
    for name, code in (('s404', 404), ('s500', 500), ('s204', 204), ('s206', 206), ('s302', 302), ('s308', 308)):
        for method in ('P', 'G'):
            # Headers alone reject the query; closing while the peer writes its body is valid.
            result, stats = h.run(peer, [], [f'{name}:{method}'], allowed_bad=('write:',))
            failed(result, status=EIO, http=code, attempts=1)
            assert stats['connections'] == 1 and len(stats['requests']) == 1, (name, stats)  # no second request anywhere
    # ---- interim responses, trailers ----
    for name in ('info103', 'info100'):
        result, _ = h.run(peer, [], [name]); ok(result)
    # The client aborts these responses, so a peer still writing (infoflood) may see a closed socket.
    for name in ('info101', 'infoflood', 'infoend', 'trailers'):
        result, _ = h.run(peer, [], [name], allowed_bad=('write:',)); failed(result, status=EIO)
    # ---- DNS message validation ----
    for name in ('badid', 'badq', 'tc', 'query', 'garbage', 'short', 'empty', 'emptyend', 'clshort', 'cllong', 'clbad'):
        result, _ = h.run(peer, [], [name]); failed(result)
    result, _ = h.run(peer, ['wire-limit=1024'], ['big']); failed(result, status=EMSGSIZE)
    result, _ = h.run(peer, ['wire-limit=1024'], ['bigcl']); failed(result, status=EMSGSIZE)
    result, _ = h.run(peer, ['wire-limit=1024'], ['ok']); ok(result)
    result, _ = h.run(peer, [], ['bighdr']); failed(result, status=EMSGSIZE)
    result, _ = h.run(peer, [], ['manyhdr']); failed(result, status=EMSGSIZE)
    result, _ = h.run(peer, ['header-count=200'], ['manyhdr']); ok(result)
    # ---- RST_STREAM and connection loss are failures, never replayed ----
    for name in ('rst_internal', 'rst_refused', 'rst_noerror', 'close0', 'closemid'):
        result, stats = h.run(peer, [], [name]); failed(result, attempts=1)
        assert len(stats['requests']) == 1, (name, stats)  # only a GOAWAY-proven stream is retried
    # ---- push: disabled in SETTINGS, PUSH_PROMISE reset or connection error ----
    early = start('127.0.0.1', '-ack-delay', '400ms')
    result, stats = h.run(early, [], ['pushearly'])
    ok(result); assert stats['push_promises'] == 1 and stats['push_resets'] >= 1, stats
    assert any(r['stream'] == 2 and r['code'] in (7, 8) for r in stats['resets']), stats  # promised stream reset (nghttp2 uses CANCEL)
    result, stats = h.run(peer, [], ['push']); failed(result)
    # ---- deadlines and cancellation are per stream ----
    result, stats = h.run(peer, ['linger=200'], ['hang:P:300'])
    query = failed(result, status=ETIMEDOUT); assert 250 <= query['duration_ms'] < 1500, query
    assert [(r['stream'], r['code']) for r in stats['resets']] == [(1, RST_CANCEL)], stats
    result, stats = h.run(peer, ['linger=200'], ['hang:P:5000:100'])
    failed(result, status=ECANCELLED); assert [(r['stream'], r['code']) for r in stats['resets']] == [(1, RST_CANCEL)], stats
    result, stats = h.run(peer, ['linger=200'], ['hang:G:5000:100'])
    failed(result, status=ECANCELLED); assert [(r['stream'], r['code']) for r in stats['resets']] == [(1, RST_CANCEL)], stats
    result, stats = h.run(peer, ['linger=250'], ['hang:P:5000:100', 'slow'])
    failed(result, 0, status=ECANCELLED); ok(result, 1)
    assert stats['connections'] == 1 and [(r['stream'], r['code']) for r in stats['resets']] == [(1, RST_CANCEL)], stats
    # ---- GOAWAY: only proven-unprocessed streams, once, on a new connection ----
    result, stats = h.run(peer, [], ['gw0'])
    query = ok(result); assert query['attempts'] == 2, query
    assert stats['connections'] == 2 and [r['conn'] for r in stats['requests']] == [1, 2], stats
    result, stats = h.run(peer, [], ['gw0all'])
    failed(result, status=EIO, attempts=2); assert stats['connections'] == 2 and len(stats['requests']) == 2, stats
    result, stats = h.run(peer, [], ['gwdone'])
    query = ok(result); assert query['attempts'] == 1 and stats['connections'] == 1 and len(stats['requests']) == 1, (query, stats)
    result, stats = h.run(peer, [], ['gwa', 'gwb'])
    assert ok(result, 0)['attempts'] == 1 and ok(result, 1)['attempts'] == 2, result
    assert stats['connections'] == 2 and sorted((r['scenario'], r['conn']) for r in stats['requests']) == [('gwa', 1), ('gwb', 1), ('gwb', 2)], stats
    result, stats = h.run(peer, [], ['gwslow:P:500'])
    query = failed(result, status=ETIMEDOUT, attempts=2)  # retry keeps the ORIGINAL deadline
    assert 450 <= query['duration_ms'] < 650, query
    result, stats = h.run(peer, [], ['gw0:G'])
    assert ok(result)['attempts'] == 2, result
    # ---- pooling, idle, admission ----
    result, stats = h.run(peer, ['sequential'], ['ok', 'ok:G', 'ok'])
    for index in range(3):
        ok(result, index)
    assert stats['connections'] == 1 and result['policy_calls'] == 1, stats
    result, stats = h.run(peer, ['sequential', 'idle=100', 'gap=500'], ['ok', 'ok'])
    ok(result, 0); ok(result, 1); assert stats['connections'] == 2 and result['policy_calls'] == 2, stats
    result, stats = h.run(peer, ['stream-limit=2'], ['slow', 'slow', 'slow'])
    ok(result, 0); ok(result, 1)
    assert q(result, 2)['start_rc'] == EAGAIN and q(result, 2)['accepted'] == 0 and stats['connections'] == 1, result
    limited = start('127.0.0.1', '-max-streams', '1')
    result, stats = h.run(limited, [], ['slow3', 'slow3', 'slow3'])
    for index in range(3):
        ok(result, index)
    assert stats['max_concurrent'] == 1 and stats['connections'] == 1 and result['queries'][2]['duration_ms'] >= 800, stats
    result, stats = h.run(limited, [], ['slow3:P:5000', 'hang:P:5000:150', 'ok'])
    ok(result, 0); failed(result, 1, status=ECANCELLED); ok(result, 2)  # a queued request can be cancelled before it is sent
    flow = start('127.0.0.1', '-window', '16')
    result, stats = h.run(flow, [], ['flow', 'flow:G'])
    ok(result, 0); ok(result, 1); assert stats['flow_violations'] == 0 and stats['connections'] == 1, stats
    # ---- keepalive ----
    result, stats = h.run(peer, ['ping-interval=50', 'ping-timeout=300'], ['pingack:P:5000'])
    ok(result); assert stats['pings'] >= 1 and stats['pings_answered'] == stats['pings'], stats
    result, stats = h.run(peer, ['ping-interval=50', 'ping-timeout=150'], ['pingdrop:P:5000'])
    query = failed(result, status=ETIMEDOUT); assert query['duration_ms'] < 1500 and stats['pings'] >= 1, (query, stats)
    # ---- TLS and policy failures; no HTTP/1.1, no cleartext, no fallback ----
    h1 = start('127.0.0.1', '-alpn', 'http1')
    result, stats = h.run(h1, [], ['ok']); failed(result)
    assert stats['http1_requests'] == 0 and stats['requests'] == [] and stats['connections'] <= 1, stats
    none = start('127.0.0.1', '-alpn', 'none')
    result, stats = h.run(none, [], ['ok']); failed(result)
    assert stats['http1_requests'] == 0 and stats['requests'] == [], stats
    cbc = start('127.0.0.1', '-cbc')
    result, stats = h.run(cbc, [], ['ok']); failed(result)
    assert stats['requests'] == [] and stats['handshake_errors'] >= 1 and result['policy_calls'] == 1, (result, stats)
    plain = start('127.0.0.1', '-plain')
    result, stats = h.run(plain, [], ['ok'], allowed_bad=('client preface missing or invalid',)); failed(result)
    assert stats['requests'] == [] and stats['plain_connections'] == 1 and result['policy_calls'] == 1, (result, stats)
    result, stats = h.run(peer, ['identity=wrong.example'], ['ok']); failed(result, status=EACCESS)
    assert stats['requests'] == [], stats
    result, stats = h.run(peer, [], ['ok'], ca=other); failed(result, status=EACCESS)
    assert stats['requests'] == [], stats
    result, stats = h.run(peer, ['deny'], ['ok', 'ok:G']); failed(result, 0, status=EACCESS); failed(result, 1, status=EACCESS)
    assert stats['connections'] == 0 and result['policy_calls'] >= 1, (result, stats)
    # ---- close, stop and admission after close ----
    for reason in (ECANCELLED, ECLOSED, ENETWORK, EACCESS):
        result, stats = h.run(peer, ['close-at=150', f'close-reason={reason}'], ['hang:P:5000', 'hang:G:5000', 'slow5:P:5000'])
        lifecycle(result)
        for index in range(3):
            failed(result, index, status=reason)
        assert result['post_close_start'] == ECLOSED, result
    result, stats = h.run(peer, ['stop-at=150'], ['hang:P:5000', 'slow5:P:5000'])
    for index in range(2):
        failed(result, index, status=ECANCELLED)
    assert result['on_close'] == 1, result
    # ---- option validation and pool-key matching ----
    result, _ = h.run(peer, ['mode=validate'], []); assert result['validations'] >= 28, result
    result, _ = h.run(peer, ['mode=keymatch'], [])
    # ---- injected allocation failures: no leak, no double completion, always closed ----
    torn = ('client preface', 'read:', 'connection error', 'write:')  # a connection torn down mid-handshake is expected here
    failures = 0
    for allocation in range(1, 70):
        result, _ = h.run(peer, [f'fail-alloc={allocation}'], ['ok'], allowed_bad=torn)
        failures += result['allocation_failures']
        assert result['on_close'] in (0, 1) and result['parent_closed'] == 1, (allocation, result)
        if result['create'] == 0:
            assert result['on_close'] == 1, (allocation, result)
    assert failures >= 25, failures
    retry_failures = 0
    for allocation in range(1, 90, 3):
        result, _ = h.run(peer, [f'fail-alloc={allocation}'], ['gw0', 'ok:G'], allowed_bad=torn)
        retry_failures += result['allocation_failures']
    assert retry_failures >= 15, retry_failures


if __name__ == '__main__':
    main()
