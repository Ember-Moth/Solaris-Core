#!/usr/bin/env python3
"""Proxy chains (underlying-proxy) through Solaris Conf and the public SDK
against the pinned sing-box and Xray.

Every exit is addressed by a *.chain.test name that only the hops' own
resolvers know (the host cannot resolve .test), so a chain that resolved a
server locally fails. The driver's host socket policy counts the sockets it
protects; a relay in front of the first hop counts the connections it gets."""
import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import threading
import subprocess
import tempfile

from runtime_advanced import DatagramPeer, Reservations, launch, reserve, xray_freedom
from runtime_control import HeadPeer, for_socket, probe, select, wait_for
from runtime_proxy import Runtime, Peer, assert_echo, by_name, config, echo, http_tunnel, udp_control, udp_exchange
from runtime_xhttp import Counter, refused, stop

UUID = '00112233-4455-6677-8899-aabbccddeeff'
PASSWORD = 'solaris-chain-test-password'
SS2022 = base64.b64encode(bytes(range(16))).decode()
PAYLOAD = bytes((i * 31 + 7) & 255 for i in range(65536))
NAMES = ('trojan', 'ss', 'socks', 'vless', 'anytls', 'dead')


class DnsStub:
    """The host's only DNS server: records every queried name, answers NXDOMAIN."""
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(('127.0.0.1', 0))
        self.port = self.s.getsockname()[1]
        self.names = []
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                query, peer = self.s.recvfrom(4096)
            except OSError:
                return
            labels, offset = [], 12
            while offset < len(query) and query[offset]:
                labels.append(query[offset + 1:offset + 1 + query[offset]].decode(errors='replace'))
                offset += 1 + query[offset]
            with self.lock:
                self.names.append('.'.join(labels).lower())
            end = offset + 5
            self.s.sendto(query[:2] + bytes([0x81, 0x83]) + query[4:6] + b'\0\0\0\0\0\0' + query[12:end], peer)

    def chain_queries(self):
        with self.lock:
            return [name for name in self.names if name.endswith('.chain.test')]

    def close(self):
        self.s.close()


def record(name, kind, server, port, **fields):
    parts = [kind, server, str(port)] + [f'{key}={json.dumps(value) if isinstance(value, str) else str(value).lower()}'
                                          for key, value in fields.items()]
    return f'{name} = ' + ', '.join(parts) + '\n'


class Chain:
    def __init__(self, runtime, ports, counter):
        self.runtime, self.ports, self.counter = runtime, ports, counter

    def hops(self):
        p = self.ports
        return (record('SocksHop', 'socks5', '127.0.0.1', self.counter.port, **{'udp-relay': True}) +
                record('SSHop', 'ss', '127.0.0.1', p['ss-hop'], **{'encrypt-method': 'aes-128-gcm',
                                                                     'password': PASSWORD, 'udp-relay': True}) +
                record('Mid', 'ss', 'ss.chain.test', p['ss-exit'], **{'encrypt-method': '2022-blake3-aes-128-gcm',
                       'password': SS2022, 'udp-relay': True, 'underlying-proxy': 'SocksHop'}) +
                record('DeadMid', 'ss', 'dead.chain.test', p['dead'], **{'encrypt-method': 'aes-128-gcm',
                       'password': PASSWORD, 'underlying-proxy': 'SocksHop'}))

    def exits(self):
        p = self.ports
        trojan = {'password': PASSWORD, 'tls-server-name': 'localhost', 'udp-relay': True}
        return {
            'ss-vless': record('Exit', 'vless', 'vless.chain.test', p['vless'], uuid=UUID, tls=True,
                               **{'tls-server-name': 'localhost', 'packet-encoding': 'xudp', 'udp-relay': True,
                                  'underlying-proxy': 'SSHop'}),
            'socks-trojan': record('Exit', 'trojan', 'trojan.chain.test', p['trojan'],
                                   **trojan, **{'underlying-proxy': 'SocksHop'}),
            'socks-ss-native': record('Exit', 'ss', 'ss.chain.test', p['ss-exit'],
                                      **{'encrypt-method': '2022-blake3-aes-128-gcm', 'password': SS2022,
                                         'udp-relay': True, 'underlying-proxy': 'SocksHop'}),
            'ss-socks-native': record('Exit', 'socks5', 'socks.chain.test', p['socks-exit'],
                                      **{'udp-relay': True, 'underlying-proxy': 'SSHop'}),
            'three-hop': record('Exit', 'trojan', 'trojan.chain.test', p['trojan'], **trojan, **{'underlying-proxy': 'Mid'}),
            'group': record('Exit', 'trojan', 'trojan.chain.test', p['trojan'], **trojan, **{'underlying-proxy': 'Hops'}),
            'dead-middle': record('Exit', 'trojan', 'trojan.chain.test', p['trojan'], **trojan,
                                  **{'underlying-proxy': 'DeadMid'}),
            'unchained': record('Exit', 'trojan', 'trojan.chain.test', p['trojan'], **trojan),
            # Native UDP outbounds outside a chain: their server names go through the DNS service too.
            'unchained-ss-native': record('Exit', 'ss', 'ss.chain.test', p['ss-exit'],
                                          **{'encrypt-method': '2022-blake3-aes-128-gcm', 'password': SS2022,
                                             'udp-relay': True}),
            'unchained-socks-udp': record('Exit', 'socks5', 'socks.chain.test', p['socks-exit'], **{'udp-relay': True}),
            'socks-ss-uot': record('Exit', 'ss', 'ss.chain.test', p['ss-exit'],
                                   **{'encrypt-method': '2022-blake3-aes-128-gcm', 'password': SS2022,
                                      'udp-relay': True, 'udp-over-tcp': True, 'udp-over-tcp-version': 2,
                                      'underlying-proxy': 'SocksHop'}),
            'ss-anytls': record('Exit', 'anytls', 'anytls.chain.test', p['anytls'],
                                **{'password': PASSWORD, 'tls-server-name': 'localhost', 'udp-relay': True,
                                   'underlying-proxy': 'SSHop'}),
        }

    def install(self, case, groups=''):
        extra = '[Proxy]\n' + self.hops() + self.exits()[case] + '[Proxy Group]\nHops = select, SocksHop, SSHop\n' + groups
        listeners = by_name(self.runtime.prepare(0, config(18080, 18081, route='Exit', extra=extra), ephemeral=True))
        revision = self.runtime.commit(0)['revision']
        self.runtime.command('R', b'\0')
        state = self.runtime.command('G')
        self.ids = {node['name']: node['id'] for node in state['nodes']}
        self.groups = {group['name']: group for group in state['groups']}
        exit = next(node for node in state['nodes'] if node['name'] == 'Exit')
        targets = {**self.ids, **{name: group['id'] for name, group in self.groups.items()}}
        assert (exit['underlying'] in targets.values()) == (not case.startswith('unchained')), exit
        assert not next(node for node in state['nodes'] if node['name'] == 'SocksHop')['underlying']
        return listeners['web']['port'], listeners['socks']['port'], revision

    def path(self, *names):
        return [self.ids[name] for name in names]

    def policy(self, refuse=None):
        value = self.runtime.command('Z', b'' if refuse is None else bytes([refuse]))
        return value['tcp'], value['udp']


def tcp_round(web, target, rounds=3):
    with http_tunnel(web, target) as conn:
        conn.settimeout(10)
        for _ in range(rounds):
            assert_echo(conn, PAYLOAD)


def udp_round(socks, targets, count=8, size=1200):
    control, bound = udp_control(socks)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        for target in targets:
            for i in range(count):
                udp_exchange(client, bound, target, bytes([i]) + PAYLOAD[:size])


def check_path(chain, conn, *names):
    entry = for_socket(chain.runtime, conn)
    assert entry['node'] == chain.ids['Exit'] and entry['hops'] == chain.path(*names), (entry, names)


def cases(chain, tcp, udp4, udp6):
    # Two hops: SS (sing-box) -> VLESS (Xray) with XUDP over the chained stream.
    web, socks, _ = chain.install('ss-vless')
    with http_tunnel(web, tcp) as conn:
        check_path(chain, conn, 'SSHop')
        assert_echo(conn, PAYLOAD)
    tcp_round(web, tcp)
    udp_round(socks, (udp4, udp6))
    print('SS -> VLESS: TCP and XUDP passed', flush=True)

    # Two hops: SOCKS5 -> Trojan (TCP, Trojan UDP over the chain). Only the
    # first hop's sockets reach the host policy, one per connection the
    # relay in front of that hop receives; nothing here sends UDP itself.
    web, socks, _ = chain.install('socks-trojan')
    tcp_before, udp_before = chain.policy()
    chain.counter.reset()
    with http_tunnel(web, tcp) as conn:
        check_path(chain, conn, 'SocksHop')
        assert_echo(conn, PAYLOAD)
    tcp_round(web, tcp)
    udp_round(socks, (udp4, udp6))
    tcp_after, udp_after = chain.policy()
    first_hop = chain.counter.accepted
    assert first_hop >= 3 and tcp_after - tcp_before == first_hop, (tcp_before, tcp_after, first_hop)
    assert udp_after == udp_before, (udp_before, udp_after)
    # A refused first-hop socket fails the chain before any byte leaves.
    chain.counter.reset()
    chain.policy(refuse=1)
    refused(web, tcp)
    chain.policy(refuse=0)
    assert chain.counter.accepted == 0
    tcp_round(web, tcp, rounds=1)
    print(f'SOCKS5 -> Trojan: TCP, Trojan UDP and first-hop-only socket policy passed '
          f'({tcp_after - tcp_before} protected TCP sockets, {first_hop} connections at the first hop)', flush=True)

    # Native UDP: SS datagrams through the SOCKS5 hop's UDP ASSOCIATE.
    web, socks, _ = chain.install('socks-ss-native')
    tcp_before, udp_before = chain.policy()
    chain.counter.reset()
    tcp_round(web, tcp, rounds=1)
    udp_round(socks, (udp4, udp6))
    tcp_after, udp_after = chain.policy()
    # Each family lane is one association of the hop: its control connection
    # (through the relay) and one UDP socket; the exit opens no socket itself.
    assert tcp_after - tcp_before == chain.counter.accepted and udp_after - udp_before == 2, \
        (tcp_before, tcp_after, udp_before, udp_after, chain.counter.accepted)
    print(f'SOCKS5 -> SS native UDP passed ({udp_after - udp_before} protected UDP sockets)', flush=True)

    # UoT over a chain needs only the hop's streams: SS UoT v2 and AnyTLS.
    for case, hop in (('socks-ss-uot', 'SocksHop'), ('ss-anytls', 'SSHop')):
        web, socks, _ = chain.install(case)
        tcp_before, udp_before = chain.policy()
        with http_tunnel(web, tcp) as conn:
            check_path(chain, conn, hop)
            assert_echo(conn, PAYLOAD)
        udp_round(socks, (udp4, udp6))
        assert chain.policy()[1] == udp_before
        print(f'{case}: TCP and UoT passed', flush=True)

    # Native UDP: SOCKS5 UDP ASSOCIATE (control through SS TCP, datagrams
    # through SS native UDP).
    web, socks, _ = chain.install('ss-socks-native')
    tcp_round(web, tcp, rounds=1)
    udp_round(socks, (udp4, udp6))
    print('SS -> SOCKS5 native UDP passed', flush=True)

    # Three hops: SOCKS5 -> SS -> Trojan, TCP and UDP.
    web, socks, revision = chain.install('three-hop')
    with http_tunnel(web, tcp) as conn:
        check_path(chain, conn, 'SocksHop', 'Mid')
        assert_echo(conn, PAYLOAD)
    udp_round(socks, (udp4, udp6))
    # Abrupt client closes mid-transfer drain the whole chain.
    for _ in range(3):
        conn = http_tunnel(web, tcp)
        conn.sendall(PAYLOAD)
        conn.close()
    tcp_round(web, tcp, rounds=1)
    # A reload keeps the live chained flow on its old generation.
    with http_tunnel(web, tcp) as conn:
        conn.settimeout(10)
        assert_echo(conn, PAYLOAD[:4096])
        chain.install('three-hop')
        for _ in range(3):
            assert_echo(conn, PAYLOAD[:4096])
    print('SOCKS5 -> SS -> Trojan: TCP, UDP, cancellation and reload passed', flush=True)


def group_hop(chain, tcp):
    web, socks, revision = chain.install('group')
    hops = chain.groups['Hops']
    assert hops['selected'] == chain.ids['SocksHop']
    first = http_tunnel(web, tcp)
    first.settimeout(10)
    check_path(chain, first, 'SocksHop')
    revision = select(chain.runtime, revision, hops['id'], chain.ids['SSHop'])['revision']
    with first, http_tunnel(web, tcp) as second:
        second.settimeout(10)
        check_path(chain, second, 'SSHop')
        # The selection moved new flows only: the first keeps its hop.
        check_path(chain, first, 'SocksHop')
        for conn in (first, second):
            assert_echo(conn, PAYLOAD)
    print('group hop: selection moves new flows only', flush=True)


def middle_failure(chain, tcp):
    web, _, _ = chain.install('dead-middle')
    chain.counter.reset()
    refused(web, tcp)
    assert chain.counter.accepted >= 1  # the first hop worked; the middle hop's server did not
    failed = [entry for entry in chain.runtime.command('L', b'\1')['connections']
              if entry['node'] == chain.ids['Exit'] and entry['hops'] == chain.path('SocksHop', 'DeadMid')]
    assert failed and all(entry['status'] != 0 for entry in failed), failed
    print('middle hop failure reported', flush=True)


def local_dns(chain, dns, tcp, udp):
    """No chained flow above asked the host resolver for an exit name; the
    same exit without underlying-proxy must, and fails on NXDOMAIN."""
    assert not dns.chain_queries(), dns.chain_queries()
    web, _, _ = chain.install('unchained')
    refused(web, tcp)
    assert 'trojan.chain.test' in dns.chain_queries(), dns.names
    print('exit names never resolved locally (control: unchained exit queried)', flush=True)
    # SS native UDP and SOCKS5 UDP once resolved their server with the system
    # resolver, bypassing strict DNS. Their names must reach the host's DNS now.
    for case, name in (('unchained-ss-native', 'ss.chain.test'), ('unchained-socks-udp', 'socks.chain.test')):
        assert name not in dns.chain_queries(), dns.names
        _, socks, _ = chain.install(case)
        control, bound = udp_control(socks)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            udp_exchange(client, bound, udp, b'resolve', success=False)
            try:
                wait_for(lambda: name in dns.chain_queries())
            except AssertionError:
                raise AssertionError((case, 'no DNS-service lookup', name, dns.names)) from None
    print('native UDP server names resolved through the DNS service', flush=True)


def probes(chain):
    head = HeadPeer()
    groups = f'Auto = url-test, Exit, url={head.url}, interval=1, timeout=5000\n'
    _, _, revision = chain.install('three-hop', groups)
    operation = probe(chain.runtime, revision, chain.ids['Exit'], head)
    assert operation
    result = chain.runtime.command('H')
    assert result['status'] == 0 and result['http'] == 204 and result['node'] == chain.ids['Exit'], result
    entries = [entry for entry in chain.runtime.command('L', b'\1')['connections'] if entry['purpose'] == 1]
    assert any(entry['hops'] == chain.path('SocksHop', 'Mid') for entry in entries), entries

    def healthy():
        state = chain.runtime.command('G')
        auto = next(group for group in state['groups'] if group['name'] == 'Auto')
        return auto['health'][0]['state'] == 1
    wait_for(healthy)
    print('probe and url-test health through three hops passed', flush=True)


def peers(root, cert, key, ports, args, stack):
    hosts = {f'{name}.chain.test': ['127.0.0.1'] for name in NAMES}
    tls = {'enabled': True, 'certificate_path': str(cert), 'key_path': str(key)}
    singbox = {
        'log': {'level': 'warn'},
        'dns': {'servers': [{'type': 'hosts', 'tag': 'chain', 'predefined': hosts}]},
        'inbounds': [
            {'type': 'socks', 'tag': 'socks-hop', 'listen': '127.0.0.1', 'listen_port': ports['socks-hop']},
            {'type': 'shadowsocks', 'tag': 'ss-hop', 'listen': '127.0.0.1', 'listen_port': ports['ss-hop'],
             'method': 'aes-128-gcm', 'password': PASSWORD},
            {'type': 'shadowsocks', 'tag': 'ss-exit', 'listen': '127.0.0.1', 'listen_port': ports['ss-exit'],
             'method': '2022-blake3-aes-128-gcm', 'password': SS2022},
            {'type': 'socks', 'tag': 'socks-exit', 'listen': '127.0.0.1', 'listen_port': ports['socks-exit']},
            {'type': 'trojan', 'tag': 'trojan-exit', 'listen': '127.0.0.1', 'listen_port': ports['trojan'],
             'users': [{'name': 'chain', 'password': PASSWORD}], 'tls': tls},
            {'type': 'anytls', 'tag': 'anytls-exit', 'listen': '127.0.0.1', 'listen_port': ports['anytls'],
             'users': [{'name': 'chain', 'password': PASSWORD}], 'tls': tls},
        ],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'final': 'direct', 'default_domain_resolver': {'server': 'chain'}},
    }
    outbounds, ipv6 = xray_freedom({'tag': 'direct', 'protocol': 'freedom', 'settings': {
        'finalRules': [{'action': 'allow', 'network': 'tcp,udp', 'ip': ['127.0.0.1/32', '::1/128']}]}})
    xray = {'log': {'loglevel': 'warning', 'access': 'none'},
            'inbounds': [{'tag': 'vless-exit', 'listen': '127.0.0.1', 'port': ports['vless'], 'protocol': 'vless',
                          'settings': {'clients': [{'id': UUID}], 'decryption': 'none'},
                          'streamSettings': {'network': 'raw', 'security': 'tls', 'tlsSettings': {
                              'certificates': [{'certificateFile': str(cert), 'keyFile': str(key)}]}}}],
            'outbounds': outbounds, 'routing': {'rules': [ipv6]}}
    (root / 'sing-box.json').write_text(json.dumps(singbox))
    (root / 'xray.json').write_text(json.dumps(xray))
    sing_log = stack.enter_context((root / 'sing-box.log').open('w+'))
    stack.callback(stop, launch(args.peer, root / 'sing-box.json', ports['trojan'], sing_log))
    xray_log = stack.enter_context((root / 'xray.log').open('w+'))
    stack.callback(stop, launch(args.xray, root / 'xray.json', ports['vless'], xray_log))


def test(args):
    version = subprocess.check_output([args.peer, 'version'], text=True, timeout=5).splitlines()[0]
    assert args.peer_version.removeprefix('v') in version, version
    version = subprocess.check_output([args.xray, 'version'], text=True, timeout=5).splitlines()[0]
    assert args.xray_version.removeprefix('v') in version, version
    with tempfile.TemporaryDirectory(prefix='solaris-chain-') as directory, ExitStack() as stack:
        root = Path(directory)
        cert, key = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True, timeout=10)
        tcp = Peer(echo)  # daemon accept loop; closing it early only prints a thread error
        udp4, udp6 = DatagramPeer(socket.AF_INET), DatagramPeer(socket.AF_INET6)
        for udp in (udp4, udp6):
            stack.callback(udp.close)
        reservations = Reservations()
        names = ('socks-hop', 'ss-hop', 'ss-exit', 'socks-exit', 'trojan', 'vless', 'anytls', 'dead')
        ports = {name: reserve(reservations) for name in names}
        for guard in reservations.guards:
            stack.callback(guard.close)
        for sock in reservations:
            sock.close()
        peers(root, cert, key, ports, args, stack)
        counter = Counter(ports['socks-hop'])
        stack.callback(counter.close)
        dns = DnsStub()
        stack.callback(dns.close)
        os.environ['SOLARIS_CHAIN_DNS_PORT'] = str(dns.port)
        runtime = Runtime(args.client)
        stack.callback(runtime.abort)
        runtime.command('Y', cert.read_bytes())
        chain = Chain(runtime, ports, counter)
        cases(chain, tcp, udp4, udp6)
        group_hop(chain, tcp)
        middle_failure(chain, tcp)
        probes(chain)
        local_dns(chain, dns, tcp, udp4)
        for udp in (udp4, udp6):
            udp.check()
        runtime.finish()
    print('proxy chain interop passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--client', required=True)
    parser.add_argument('--peer', required=True)
    parser.add_argument('--peer-version', required=True)
    parser.add_argument('--xray', required=True)
    parser.add_argument('--xray-version', required=True)
    test(parser.parse_args())
