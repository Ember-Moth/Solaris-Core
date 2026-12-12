#!/usr/bin/env python3
"""Native policy groups through the public SDK and independent loopback peers."""
from contextlib import ExitStack
import queue
import select
import socket
import sys
import threading
from types import SimpleNamespace

from runtime_control import HeadPeer, for_socket, wait_for
from runtime_proxy import Runtime, Peer, echo, by_name, http_tunnel, exact, until, address, read_address, assert_echo


class Relay(Peer):
    def __init__(self, health, echo_peer):
        self.health = health
        self.origin = echo_peer
        self.failed = threading.Event()
        self.user_targets = queue.Queue()
        super().__init__(self.forward)

    def forward(self, conn):
        version, count = exact(conn, 2)
        assert version == 5 and 0 in exact(conn, count)
        conn.sendall(b'\x05\x00')
        assert exact(conn, 3) == b'\x05\x01\x00'
        host, port = read_address(conn)
        is_probe = (host, port) == (self.health.host, self.health.port)
        if not is_probe:
            # The two independent SOCKS peers resolve these test-only domains
            # to the same origin. The group's key must remain the original name.
            assert host.startswith('d-') and host.endswith('.test') and port == self.origin.port
            self.user_targets.put(host)
        conn.sendall(b'\x05\x00\x00' + address(self.host, 0))
        if is_probe and self.failed.is_set():
            assert until(conn).startswith(b'HEAD ')
            conn.sendall(b'HTTP/1.1 503 Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
            return
        target = self.health if is_probe else self.origin
        with socket.create_connection((target.host, target.port), timeout=5) as upstream:
            while True:
                readable, _, _ = select.select([conn, upstream], [], [], 10)
                if not readable:
                    return
                for source in readable:
                    body = source.recv(65536)
                    if not body:
                        return
                    (upstream if source is conn else conn).sendall(body)


def groups(runtime):
    return {group['name']: group for group in runtime.command('G')['groups']}


def collect_events(runtime, done):
    seen = []

    def collect():
        seen.extend(runtime.command('E')['events'])
        return done(seen)
    wait_for(collect)
    return seen


def test(binary):
    runtime = Runtime(binary)
    health = HeadPeer()
    auto, fallback, origin = Peer(echo), Peer(echo), Peer(echo)
    alpha, beta = Relay(health.peer, origin), Relay(health.peer, origin)
    with socket.socket() as offline, ExitStack() as streams:
        # A bound, non-listening port cannot accidentally become a fixture's listener.
        offline.bind(('127.0.0.1', 0))
        off_port = offline.getsockname()[1]
        check = f'url={health.url},interval=1,timeout=500'
        conf = ('[General]\nconfig-version=1\nmode=rule\n[Listener]\nWeb=http,127.0.0.1,18080\n'
                f'[Proxy]\nOffline=socks5,127.0.0.1,{off_port}\n'
                f'Alpha=socks5,127.0.0.1,{alpha.port}\nBeta=socks5,127.0.0.1,{beta.port}\n'
                f'[Proxy Group]\nAuto=url-test,Offline,DIRECT,{check}\n'
                f'Backup=fallback,Offline,DIRECT,{check}\nBalance=load-balance,Alpha,Beta,{check}\n'
                f'[Rule]\nDST-PORT,{auto.port},Auto\nDST-PORT,{fallback.port},Backup\nFINAL,Balance\n')
        port = by_name(runtime.prepare(0, conf, ephemeral=True))['Web']['port']
        revision = runtime.commit(0)['revision']
        nodes = {node['name']: node['id'] for node in runtime.command('G')['nodes']}

        def healthy():
            state = groups(runtime)
            if ([m['state'] for m in state['Auto']['health']] == [2, 1] and
                [m['state'] for m in state['Backup']['health']] == [2, 1] and
                [m['state'] for m in state['Balance']['health']] == [1, 1]):
                return state

        state = wait_for(healthy)
        # The commit reported each group that has a selection (not Balance);
        # health checks moving Auto and Backup off Offline came after it.
        events = collect_events(runtime, lambda seen: any(e['reason'] == 3 for e in seen))
        assert sorted(e['group'] for e in events if e['reason'] == 1) == \
            sorted(state[name]['id'] for name in ('Auto', 'Backup', 'GLOBAL')), events
        changed = {state[name]['id'] for name in ('Auto', 'Backup', 'Balance')} | {0}
        assert all(e['revision'] == revision and (e['reason'] == 1 or e['group'] in changed) for e in events), events
        for name, kind, destination in [('Auto', 'url-test', auto), ('Backup', 'fallback', fallback)]:
            group = state[name]
            assert group['kind'] == kind and group['selected'] == nodes['DIRECT'], group
            assert group['previous'] == nodes['Offline'] and group['reason'] == 3, group
            with http_tunnel(port, destination) as stream:
                assert_echo(stream, kind.encode())
                record = for_socket(runtime, stream)
                assert record['node'] == nodes['DIRECT'] and record['revision'] == revision

        balance = state['Balance']
        assert balance['kind'] == 'load-balance' and balance['strategy'] == 'consistent-hashing'
        assert balance['selected'] == 0 and [m['alive'] for m in balance['health']] == [1, 1]
        seen = set()
        held = None
        for i in range(32):
            endpoint = SimpleNamespace(host=f'd-{i}.test', port=origin.port)
            stream = http_tunnel(port, endpoint)
            assert_echo(stream, endpoint.host.encode())
            record = for_socket(runtime, stream)
            node = record['node']
            seen.add(node)
            relay = {nodes['Alpha']: alpha, nodes['Beta']: beta}[node]
            assert relay.user_targets.get(timeout=2) == endpoint.host
            if held is None and relay is alpha:
                held = streams.enter_context(stream)
                pinned = record['selection']
            else:
                stream.close()
        assert seen == {nodes['Alpha'], nodes['Beta']} and held is not None

        # Only probe reachability changes. The next periodic check drops Alpha
        # from the new-flow mask without moving any already admitted stream.
        alpha.failed.set()

        def alpha_excluded():
            snapshot = groups(runtime)['Balance']
            return snapshot if not snapshot['health'][0]['alive'] else None

        changed = wait_for(alpha_excluded)
        assert changed['reason_revision'] > pinned and changed['reason'] == 3
        assert_echo(held, b'alpha stream stays pinned')
        assert for_socket(runtime, held)['selection'] == pinned
        endpoint = SimpleNamespace(host='d-new.test', port=origin.port)
        with http_tunnel(port, endpoint) as stream:
            assert_echo(stream, b'new flow excludes alpha')
            assert for_socket(runtime, stream)['node'] == nodes['Beta']
        assert beta.user_targets.get(timeout=2) == endpoint.host and alpha.user_targets.empty()
    runtime.finish()
    for peer in (health.peer, auto, fallback, origin, alpha, beta):
        peer.check()
    print('M4-02: real health checks, url-test/fallback egress, hash spread and live-flow pinning passed')


if __name__ == '__main__':
    test(sys.argv[1])
