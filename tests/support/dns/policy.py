#!/usr/bin/env python3
"""Three independent numeric UDP/TCP DNS peers for the resolver policy contract.

Peer N answers every A query with 127.0.0.N. Peer 2 answers SERVFAIL for names
under fail.test and double.test, so RCODE failover is observable per peer.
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


class Peer:
    def __init__(self, tag):
        self.tag = tag
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.names, self.errors, self.threads = [], [], []
        self.tcp, self.udp, self.guard = tcp_udp_pair(socket.AF_INET)
        self.port = self.tcp.getsockname()[1]
        self.tcp.listen(8)
        self.thread = threading.Thread(target=self.run, daemon=True)

    def answer(self, query, transport):
        identifier, end, kind, name = parse_question(query)
        name = name.decode('ascii')
        with self.lock:
            self.names.append((transport, name))
        if self.tag == 2 and (name.endswith('fail.test') or name.endswith('double.test')):
            return struct.pack('!6H', identifier, 0x8182, 1, 0, 0, 0) + query[12:end]
        return reply(query, 60, self.tag)

    def serve_tcp(self, connection):
        with connection:
            connection.settimeout(3)
            try:
                while not self.stop.is_set():
                    header = exact(connection, 2)
                    if header is None:
                        return
                    query = exact(connection, struct.unpack('!H', header)[0])
                    response = self.answer(query, 'tcp')
                    connection.sendall(struct.pack('!H', len(response)) + response)
            except (OSError, AssertionError) as error:
                if not self.stop.is_set():
                    self.errors.append(repr(error))

    def run(self):
        while not self.stop.is_set():
            ready, _, _ = select.select([self.tcp, self.udp], [], [], 0.05)
            for sock in ready:
                try:
                    if sock is self.udp:
                        query, address = self.udp.recvfrom(4096)
                        self.udp.sendto(self.answer(query, 'udp'), address)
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
        for sock in (self.tcp, self.udp, self.guard):
            sock.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    args = parser.parse_args()
    with Peer(1) as one, Peer(2) as two, Peer(3) as three:
        completed = subprocess.run([args.binary, str(one.port), str(two.port), str(three.port)],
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
    # RCODE failover and exhaustion.
    assert ('udp', 'a.fail.test') in two.names and ('tcp', 'a.fail.test') in one.names
    assert ('udp', 'b.fail.test') in two.names and all(name != 'b.fail.test' for _, name in one.names)
    assert [entry for entry in two.names if entry[1] == 'c.double.test'] == [('udp', 'c.double.test'), ('tcp', 'c.double.test')]
    # Egress: carried TCP queries reached peer 3; the refused proxy-server
    # lease and the retired egress fell over to peer 1 without touching peer 3.
    assert ('tcp', 'x.egress.test') in three.names and ('tcp', 'x.loop.test') in three.names
    assert ('udp', 'node.test') in one.names and all(name != 'node.test' for _, name in three.names)
    assert ('udp', 'x.gone.test') in one.names and all(name != 'x.gone.test' for _, name in three.names)
    print('DNS policy: name/suffix selection, role isolation, cache keys, RCODE failover, egress carriers and '
          'role cycle guard passed', json.dumps(result))


if __name__ == '__main__':
    main()
