#!/usr/bin/env python3
"""Three independent numeric UDP/TCP DNS peers for the resolver policy contract.

Peer N answers every A query with 127.0.0.N. Peer 2 answers SERVFAIL for names
under fail.test, double.test and late.test and NXDOMAIN under nx.test, so
failure answers are observable per peer. Peer 2 answers names under slow.test
and peer 1 names under late.test and nx.test only after DELAY, so concurrent
upstream queries are observable: a reply sent after the core cancelled its
query is expected to find the query socket or connection gone.
"""
import argparse
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from loopback import tcp_udp_pair
from service import exact, parse_question, reply

DELAY = 0.4


class Peer:
    def __init__(self, tag):
        self.tag = tag
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.names, self.errors, self.threads = [], [], []
        self.tcp, self.udp, self.guard = tcp_udp_pair(socket.AF_INET)
        self.port = self.tcp.getsockname()[1]
        self.tcp.listen(8)
        self.refused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.refused.bind(('127.0.0.1', 0))  # Reserved without listen: connections are refused.
        self.thread = threading.Thread(target=self.run, daemon=True)

    def answer(self, query, transport):
        """Return (response, delayed)."""
        identifier, end, kind, name = parse_question(query)
        name = name.decode('ascii')
        with self.lock:
            self.names.append((transport, name))
        if self.tag == 2 and name.endswith(('fail.test', 'double.test', 'late.test', 'nx.test')):
            flags = 0x8183 if name.endswith('nx.test') else 0x8182
            return struct.pack('!6H', identifier, flags, 1, 0, 0, 0) + query[12:end], False
        delayed = name.endswith('slow.test') if self.tag == 2 else self.tag == 1 and name.endswith(('late.test', 'nx.test'))
        return reply(query, 60, self.tag), delayed

    def late(self, send, data):
        """Send after DELAY. The core may have cancelled the query meanwhile."""
        if self.stop.wait(DELAY):
            return
        try:
            send(data)
        except OSError:
            pass

    def serve_tcp(self, connection):
        with connection:
            connection.settimeout(3)
            try:
                while not self.stop.is_set():
                    header = exact(connection, 2)
                    if header is None:
                        return
                    query = exact(connection, struct.unpack('!H', header)[0])
                    response, delayed = self.answer(query, 'tcp')
                    framed = struct.pack('!H', len(response)) + response
                    if delayed:
                        self.late(connection.sendall, framed)
                        return
                    connection.sendall(framed)
            except (ConnectionResetError, ConnectionAbortedError):
                pass  # The core cancelled a query on this connection: a faster upstream answered.
            except (OSError, AssertionError) as error:
                if not self.stop.is_set():
                    self.errors.append(repr(error))

    def run(self):
        while not self.stop.is_set():
            ready, _, _ = select.select([self.tcp, self.udp], [], [], 0.05)
            for sock in ready:
                try:
                    if sock is self.udp:
                        try:
                            query, address = self.udp.recvfrom(4096)
                        except ConnectionResetError:
                            # Winsock reports a late reply to a query socket
                            # the core already closed; it is not a fault.
                            continue
                        response, delayed = self.answer(query, 'udp')
                        if delayed:
                            thread = threading.Thread(target=self.late,
                                                      args=(lambda data, to=address: self.udp.sendto(data, to), response),
                                                      daemon=True)
                            self.threads.append(thread)
                            thread.start()
                        else:
                            self.udp.sendto(response, address)
                    else:
                        connection, _ = self.tcp.accept()
                        thread = threading.Thread(target=self.serve_tcp, args=(connection,), daemon=True)
                        self.threads.append(thread)
                        thread.start()
                except (OSError, AssertionError) as error:
                    self.errors.append(repr(error))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        for thread in self.threads:
            thread.join(2)
        for sock in (self.tcp, self.udp, self.guard, self.refused):
            sock.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    args = parser.parse_args()
    with Peer(1) as one, Peer(2) as two, Peer(3) as three:
        completed = subprocess.run([args.binary, str(one.port), str(two.port), str(three.port),
                                    str(one.refused.getsockname()[1])],
                                   capture_output=True, text=True, timeout=60)
        assert completed.returncode == 0, (completed.returncode, completed.stdout, completed.stderr)
        result = json.loads(completed.stdout)
    for peer in (one, two, three):
        assert not peer.errors, (peer.tag, peer.errors)
    # Cache: the second www.corp.test query never reached a peer.
    assert two.names.count(('udp', 'www.corp.test')) == 1, two.names
    assert ('udp', 'corp.test') in two.names and ('udp', 'notcorp.test') in one.names, (one.names, two.names)
    assert ('udp', 'api.test') in three.names and ('udp', 'sub.api.test') in one.names, (one.names, three.names)
    # Role isolation: proxy-server used its own TCP list, bootstrap the base list.
    assert ('tcp', 'www.corp.test') in three.names and ('udp', 'www.corp.test') in one.names
    # Failure answers and exhaustion: every upstream of a list is queried.
    assert ('udp', 'a.fail.test') in two.names and ('tcp', 'a.fail.test') in one.names
    assert ('udp', 'b.fail.test') in two.names and ('tcp', 'b.fail.test') in one.names
    assert sorted(entry for entry in two.names if entry[1] == 'c.double.test') == [('tcp', 'c.double.test'),
                                                                                    ('udp', 'c.double.test')]
    # Concurrency: the slow peer was asked first and still lost to peer 3;
    # SERVFAIL waited for the slower answer; NXDOMAIN won.
    assert ('udp', 'a.slow.test') in two.names and ('udp', 'a.slow.test') in three.names
    assert ('udp', 'a.late.test') in two.names and ('tcp', 'a.late.test') in one.names
    assert ('udp', 'a.nx.test') in two.names
    assert all(name != 'x.dead.test' for peer in (one, two, three) for _, name in peer.names)
    # Egress: carried TCP queries reached peer 3; the refused proxy-server
    # lease and the retired egress fell over to peer 1 without touching peer 3.
    assert ('tcp', 'x.egress.test') in three.names and ('tcp', 'x.loop.test') in three.names
    assert ('udp', 'node.test') in one.names and all(name != 'node.test' for _, name in three.names)
    assert ('udp', 'x.gone.test') in one.names and all(name != 'x.gone.test' for _, name in three.names)
    print('DNS policy: name/suffix selection, role isolation, cache keys, concurrent upstreams, failure RCODEs, '
          'egress carriers and role cycle guard passed', json.dumps(result))


if __name__ == '__main__':
    main()
