#!/usr/bin/env python3
"""Encrypted DNS upstreams: .conf -> public SDK host -> SOCKS5 traffic.

Independent loopback peers: an OpenSSL/Python DoT server (RFC 7858 framing,
several queries per connection), optionally the Go HTTP/2 DoH peer, a SOCKS5
node that relays to them, and TCP echo origins. Certificates are ephemeral
and created with the OpenSSL command line.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.request

from config_host import Host, Peer as EchoPeer
from runtime_proxy import assert_echo, socks_greet, socks_request
from dns_roles import proxy_endpoint
from inbound import exact


def certificate(directory, name, alt):
    openssl = shutil.which('openssl')
    if not openssl:
        raise RuntimeError('OpenSSL CLI is required for ephemeral DNS TLS fixtures')
    cert, key = directory / (name + '.pem'), directory / (name + '.key')
    subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert),
                    '-days', '1', '-subj', '/CN=' + name, '-addext', 'subjectAltName=' + alt],
                   check=True, capture_output=True, timeout=30)
    return cert, key


def answer(query, last=1):
    identifier = struct.unpack('!H', query[:2])[0]
    offset = 12
    while query[offset]:
        offset += query[offset] + 1
    end = offset + 5
    return (struct.pack('!6H', identifier, 0x8180, 1, 1, 0, 0) + query[12:end]
            + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes((127, 0, 0, last)))


def question(query):
    labels, offset = [], 12
    while query[offset]:
        labels.append(query[offset + 1:offset + 1 + query[offset]].decode().lower())
        offset += query[offset] + 1
    return '.'.join(labels)


class DotPeer:
    """DNS-over-TLS server answering every A query with 127.0.0.1."""
    def __init__(self, cert, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert, key)
        self.context.set_alpn_protocols(['dot'])
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(16)
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.lock = threading.Lock()
        self.accepted = self.handshakes = self.closed = 0
        self.names, self.stop, self.threads = [], threading.Event(), []
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            with self.lock:
                self.accepted += 1
            thread = threading.Thread(target=self.handle, args=(conn,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def handle(self, conn):
        try:
            conn.settimeout(5)
            secured = self.context.wrap_socket(conn, server_side=True)
        except (OSError, ssl.SSLError):
            conn.close()
            return  # expected for an untrusted client certificate chain
        with self.lock:
            self.handshakes += 1
        with secured:
            try:
                while not self.stop.is_set():
                    header = secured.recv(2)
                    if len(header) < 2:
                        return
                    query = exact(secured, struct.unpack('!H', header)[0])
                    with self.lock:
                        self.names.append(question(query))
                    response = answer(query)
                    secured.sendall(struct.pack('!H', len(response)) + response)
            except (OSError, ssl.SSLError, EOFError):
                return
            finally:
                with self.lock:
                    self.closed += 1

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        for thread in self.threads:
            thread.join(2)
        self.listener.close()


class PlainTcpPeer:
    """A cleartext TCP DNS server; a tls:// upstream must never talk DNS to it."""
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(4)
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.first_bytes, self.stop = [], threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    self.first_bytes.append(conn.recv(5))
                except OSError:
                    pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        self.listener.close()


class DohPeer:
    """The independent Go HTTP/2 DoH peer (tests/support/dns/doh_peer)."""
    def __init__(self, binary, cert, key):
        self.process = subprocess.Popen([binary, '-cert', str(cert), '-key', str(key)], stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE)
        ready = json.loads(self.process.stdout.readline())
        self.port, self.control = ready['port'], ready['control']

    def stats(self):
        with urllib.request.urlopen(f'http://127.0.0.1:{self.control}/stats', timeout=5) as response:
            return json.loads(response.read())

    def close(self):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{self.control}/quit', timeout=2).read()
        except OSError:
            pass
        try:
            self.process.wait(5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(5)


def dns_query(port, name, identifier=0x4242):
    labels = b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\0'
    packet = struct.pack('!6H', identifier, 0x0100, 1, 0, 0, 0) + labels + struct.pack('!HH', 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(packet, ('127.0.0.1', port))
        response = client.recv(4096)
    ident, flags, _, count, _, _ = struct.unpack('!6H', response[:12])
    answers, offset = [], 12 + len(labels) + 4
    for _ in range(count):
        offset += 2
        kind, _, ttl, size = struct.unpack('!HHIH', response[offset:offset + 10])
        answers.append((socket.inet_ntoa(response[offset + 10:offset + 14]) if kind == 1 else None, ttl))
        offset += 10 + size
    return ident, flags & 0xf, answers


def connect(port, name, echo_port, success=True):
    conn = socks_greet(port)
    try:
        socks_request(conn, name, echo_port, success=success)
    except BaseException:
        conn.close()
        raise
    return conn


def socks_port(status):
    return next(item for item in status['listeners'] if item['name'] == 'socks')['port']


def test(binary, doh_peer):
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='solaris-dns-encrypted-')))
        trusted, trusted_key = certificate(directory, 'trusted', 'DNS:dns.test,IP:127.0.0.1')
        other, _ = certificate(directory, 'other', 'DNS:dns.test,IP:127.0.0.1')
        dot = stack.enter_context(DotPeer(trusted, trusted_key))
        plain = stack.enter_context(PlainTcpPeer())
        doh = DohPeer(doh_peer, trusted, trusted_key) if doh_peer else None
        if doh:
            stack.callback(doh.close)
        relay_port, forwarded = stack.enter_context(proxy_endpoint((dot.port,) + ((doh.port,) if doh else ())))
        origin = EchoPeer()
        stack.callback(origin.socket.close)
        profile = ("[General]\nconfig-version=1\n[Listener]\nsocks=socks5,127.0.0.1,7891\n"
                   f"[Proxy]\nForward = socks5, 127.0.0.1, {relay_port}\n"
                   f"[DNS]\nenabled=true\nuse-system-hosts=false\nupstream=tcp://127.0.0.1:{plain.port}\n"
                   "[DNS Policy]\n"
                   f"DOMAIN-SUFFIX,dot.test,tls://127.0.0.1:{dot.port}?server-name=dns.test\n"
                   f"DOMAIN-SUFFIX,egress.test,tls://127.0.0.1:{dot.port}?server-name=dns.test&egress=Forward\n"
                   f"DOMAIN-SUFFIX,ip.test,tls://127.0.0.1:{dot.port}\n"
                   f"DOMAIN-SUFFIX,wrong.test,tls://127.0.0.1:{dot.port}?server-name=wrong.test\n"
                   f"DOMAIN-SUFFIX,plain.test,tls://127.0.0.1:{plain.port}?server-name=dns.test\n"
                   "[Rule]\nDOMAIN-SUFFIX,test,DIRECT\nFINAL,REJECT\n")
        path = directory / 'encrypted.conf'
        path.write_text(profile)
        host = Host(binary, path, '--trust', str(trusted))
        stack.callback(host.abort)
        port = socks_port(host.ready)

        # Pooled DoT: two lookups share one verified connection.
        for name in ('a.dot.test', 'b.dot.test'):
            with connect(port, name, origin.port) as conn:
                assert_echo(conn, name.encode())
        assert dot.handshakes == 1 and dot.names == ['a.dot.test', 'b.dot.test'], (dot.handshakes, dot.names)
        # IP identity (certificate IP SAN) is a different pool key.
        with connect(port, 'c.ip.test', origin.port) as conn:
            assert_echo(conn, b'ip identity')
        assert dot.handshakes == 2
        # Egress through the SOCKS5 node: its own connection, relayed by the node.
        with connect(port, 'd.egress.test', origin.port) as conn:
            assert_echo(conn, b'dot through node')
        assert dot.handshakes == 3 and ('127.0.0.1', dot.port) in forwarded, forwarded
        # Identity mismatch and a cleartext server both fail without fallback.
        with connect(port, 'e.wrong.test', origin.port, success=False):
            pass
        with connect(port, 'f.plain.test', origin.port, success=False):
            pass
        assert all(not data or data[0] == 0x16 for data in plain.first_bytes), plain.first_bytes  # TLS records only
        assert 'e.wrong.test' not in dot.names and 'f.plain.test' not in dot.names

        # Trust change: a new prepare gets a new trust object. New queries must
        # not reuse the connection verified with the previous CA.
        host.command('trust ' + json.dumps(str(other)))
        port = socks_port(host.command('load ' + json.dumps(str(path))))
        before, closed = len(dot.names), dot.closed
        with connect(port, 'g.dot.test', origin.port, success=False):
            pass
        assert len(dot.names) == before, dot.names
        # The superseded old-trust client was idle, so the service closed it.
        for _ in range(50):
            if dot.closed > closed:
                break
            threading.Event().wait(.05)
        assert dot.closed > closed, (dot.closed, closed)
        host.command('trust ' + json.dumps(str(trusted)))
        port = socks_port(host.command('load ' + json.dumps(str(path))))
        handshakes = dot.handshakes
        with connect(port, 'h.dot.test', origin.port) as conn:
            assert_echo(conn, b'trusted again')
        assert dot.handshakes == handshakes + 1 and dot.names[-1] == 'h.dot.test'

        if doh:
            # DoH over HTTP/2 through the DNS listener and proxied traffic.
            listening = profile.replace('[Listener]\n', '[Listener]\ndns=dns,127.0.0.1,5300\n').replace('[Rule]\n', (
                f"DOMAIN-SUFFIX,doh.test,https://127.0.0.1:{doh.port}/dns-query?server-name=dns.test\n"
                f"DOMAIN-SUFFIX,get.test,https://127.0.0.1:{doh.port}/custom?server-name=dns.test&method=get\n"
                f"DOMAIN-SUFFIX,hop.test,https://127.0.0.1:{doh.port}?server-name=dns.test&egress=Forward\n"
                "[Rule]\n"))
            path.write_text(listening)
            loaded = host.command('load ' + json.dumps(str(path)))
            port = socks_port(loaded)
            listener = next(item for item in loaded['listeners'] if item['name'] == 'dns')['port']
            assert dns_query(listener, 'ok.doh.test') == (0x4242, 0, [('127.0.0.42', 60)])
            assert dns_query(listener, 'age20.doh.test', 0x1111) == (0x1111, 0, [('127.0.0.42', 80)])
            assert dns_query(listener, 'ok.get.test')[2] == [('127.0.0.42', 60)]
            assert dns_query(listener, 's302.doh.test')[1] == 2, 'redirects are failures, never followed'
            with connect(port, 'loop.doh.test', origin.port) as conn:
                assert_echo(conn, b'resolved over DoH')
            before = doh.stats()['connections']
            assert dns_query(listener, 'ok.hop.test')[2] == [('127.0.0.42', 60)]
            assert ('127.0.0.1', doh.port) in forwarded, forwarded
            stats = doh.stats()
            requests = {item['name']: item for item in stats['requests']}
            assert stats['connections'] == before + 1 and before == 2, (before, stats['connections'])
            assert stats['http1_requests'] == 0 and stats['push_promises'] == 0, stats
            assert all(item['dns_id'] == 0 for item in stats['requests']), stats['requests']
            assert requests['ok.doh.test']['method'] == 'POST' and requests['ok.doh.test']['path'] == '/dns-query'
            assert requests['ok.doh.test']['content_type'] == 'application/dns-message'
            assert requests['ok.doh.test']['authority'] == 'dns.test:' + str(doh.port), requests['ok.doh.test']
            assert requests['ok.get.test']['method'] == 'GET' and requests['ok.get.test']['path'].startswith('/custom?dns=')
            assert len([item for item in stats['requests'] if item['name'] == 's302.doh.test']) == 1
        host.finish()
        origin.check()
    print('Encrypted DNS: pooled DoT reuse, IP and name identity, egress through a SOCKS5 node, identity/plaintext '
          'failure without fallback and trust-change isolation passed' +
          ('; DoH h2 POST/GET, ID 0, Age, no redirect, reuse, node egress and proxied traffic passed' if doh_peer else ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('host')
    parser.add_argument('--doh-peer')
    arguments = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'inbound' / 'proxy'))
    test(arguments.host, arguments.doh_peer)
