#!/usr/bin/env python3
"""Global mode through the console host and independent loopback peers.

GLOBAL lists every policy group, then every proxy, then DIRECT and REJECT, and
starts on its first member. In global mode private and special destinations
stay DIRECT unless [General] global-bypass-private=false; a Fake-IP address is
judged by the name it restores to, never by its (here private-looking) pool.
Probing a group measures the path it routes to now, through nested selections
and an underlying-proxy chain.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import select
import socket
import tempfile
import time

from config_host import Host, Peer as EchoPeer
from dns_fakeip import Resolver, ask, listener
from runtime_proxy import Peer, exact, read_address, socks_greet, socks_request, assert_echo

HEALTH = '/health?token=DO-NOT-LOG'


class Relay(Peer):
    """SOCKS5 CONNECT server recording each request; names dial 127.0.0.1."""
    def __init__(self):
        self.targets = queue.Queue()
        super().__init__(self.forward)

    def forward(self, conn):
        version, count = exact(conn, 2)
        assert version == 5 and 0 in exact(conn, count)
        conn.sendall(b'\x05\x00')
        assert exact(conn, 3) == b'\x05\x01\x00'
        host, port = read_address(conn)
        self.targets.put((host, port))
        try:
            socket.inet_pton(socket.AF_INET, host)
            numeric = host
        except OSError:
            numeric = '127.0.0.1'
        with socket.create_connection((numeric, port), timeout=5) as upstream:
            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
            while True:
                readable, _, _ = select.select([conn, upstream], [], [], 10)
                if not readable:
                    return
                for source in readable:
                    body = source.recv(65536)
                    if not body:
                        return
                    (upstream if source is conn else conn).sendall(body)

    def seen(self):
        result = []
        while not self.targets.empty():
            result.append(self.targets.get())
        return result


def wait_for(predicate):
    deadline = time.monotonic() + 5
    while True:
        result = predicate()
        if result:
            return result
        assert time.monotonic() < deadline, 'condition did not become true'
        time.sleep(.02)


def through(host, socks, target, port, expected_node, payload):
    """One SOCKS5 flow; returns after asserting the node that carried it."""
    with socks_greet(socks) as conn:
        socks_request(conn, target, port)
        assert_echo(conn, payload)
        live = [entry for entry in host.command('connections')['connections']
                if entry['kind'] == 1 and entry['purpose'] == 0 and entry['state'] == 1]
        assert len(live) == 1 and live[0]['node'] == expected_node, (target, live, expected_node)
        host.command('close all')


def test(binary, chain):
    with ExitStack() as stack:
        resolver = stack.enter_context(Resolver())
        origin, health = EchoPeer(), EchoPeer(http=True)
        stack.callback(origin.socket.close)
        stack.callback(health.socket.close)
        first, second = Relay(), Relay()
        leaf = 'Hop' if chain else 'Relay'
        profile = ('[General]\nconfig-version=1\nmode=global\n{switch}'
                   '[Listener]\nsocks=socks5,127.0.0.1,7891\ndns=dns,127.0.0.1,5300\n'
                   '[DNS]\nenabled=true\nuse-system-hosts=false\n'
                   f'upstream=127.0.0.1:{resolver.port}\nmode=fake-ip\nfake-ip-range=10.233.0.0/24\n'
                   f'[Proxy]\nRelay=socks5,127.0.0.1,{first.port}\n'
                   + (f'Hop=socks5,127.0.0.1,{second.port},underlying-proxy=Relay\n' if chain else '') +
                   f'[Proxy Group]\nPick=select,Inner,Relay\nInner=select,{leaf},DIRECT\n'
                   '[Rule]\nFINAL,DIRECT\n')
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='solaris-global-')))
        path = directory / 'global.conf'
        path.write_text(profile.format(switch=''))
        host = Host(binary, path, '--fakeip-fresh')
        stack.callback(host.abort)
        socks, dns = listener(host.ready, 'socks'), listener(host.ready, 'dns')

        state = host.command('nodes')
        nodes = {entry['name']: entry['id'] for entry in state['nodes']}
        groups = {entry['name']: entry for entry in state['groups']}
        expected = ['Pick', 'Inner', 'Relay'] + (['Hop'] if chain else []) + ['DIRECT', 'REJECT']
        ids = {**nodes, **{name: entry['id'] for name, entry in groups.items()}}
        assert groups['GLOBAL']['members'] == [ids[name] for name in expected], groups['GLOBAL']
        assert groups['GLOBAL']['selected'] == ids['Pick'], groups['GLOBAL']
        # The commit reported each selectable group's selection as runtime events.
        wait_for(lambda: host.command('status')['events'] >= 3)

        # Private and special destinations stay DIRECT; nothing reaches a relay.
        through(host, socks, '127.0.0.1', origin.port, nodes['DIRECT'], b'loopback')
        through(host, socks, 'localhost', origin.port, nodes['DIRECT'], b'localhost name')
        assert not first.seen() and not second.seen()

        # Everything else follows GLOBAL -> Pick -> Inner -> its leaf.
        def via_global(target, port, payload):
            through(host, socks, target, port, nodes[leaf], payload)
            if chain:
                assert first.seen() == [('127.0.0.1', second.port)]
                return second.seen()
            return first.seen()
        assert via_global('site.test', origin.port, b'proxied name') == [('site.test', origin.port)]

        # Fake-IP: the pool is private-looking, but the restored name decides.
        fake = ask(dns, 'fake.test')[3][0][1]
        assert fake.startswith('10.233.0.'), fake
        assert via_global(fake, origin.port, b'restored name') == [('fake.test', origin.port)]
        local = ask(dns, 'nas.local')[3][0][1]
        assert local.startswith('10.233.0.') and local != fake, local
        through(host, socks, local, origin.port, nodes['DIRECT'], b'restored local name')
        assert not first.seen() and not second.seen()

        # A group probe measures the path it routes to now, through the chain.
        url = f'http://127.0.0.1:{health.port}{HEALTH}'
        for target in ('GLOBAL', 'Pick', 'Inner', leaf):
            result = host.command(f'probe {target} {url} 3000')
            assert result['http_status'] == 204 and result['node'] == nodes[leaf], (target, result)
            if chain:
                assert first.seen() == [('127.0.0.1', second.port)]
                assert second.seen() == [('127.0.0.1', health.port)]
            else:
                assert first.seen() == [('127.0.0.1', health.port)]
        host.command('select Inner DIRECT')
        assert host.command(f'probe Pick {url} 3000')['node'] == nodes['DIRECT']
        assert not first.seen() and not second.seen()

        # Switched off, private destinations follow GLOBAL like any other. The
        # manual GLOBAL selection survives the reload.
        host.command('select GLOBAL Relay')
        path.write_text(profile.format(switch='global-bypass-private=false\n'))
        reloaded = host.command('load ' + json.dumps(str(path)))
        socks = listener(reloaded, 'socks')
        wait_for(lambda: host.command('status')['events'] >= 6)
        assert host.command('nodes')['groups'][-1]['selected'] == nodes['Relay']
        through(host, socks, '127.0.0.1', origin.port, nodes['Relay'], b'no bypass')
        assert first.seen() == [('127.0.0.1', origin.port)]
        host.finish()
        for peer in (origin, health, first, second):
            peer.check()
    print('Global mode: GLOBAL members and first-member selection, private/special and Fake-IP bypass, the switch, '
          f'commit selection events and group probes{" through a proxy chain" if chain else ""} passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('host')
    parser.add_argument('--chain', action='store_true')
    arguments = parser.parse_args()
    test(arguments.host, arguments.chain)
