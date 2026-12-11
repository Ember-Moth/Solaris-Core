#!/usr/bin/env python3
"""TUN sniffing through a two-worker SDK host and independent TCP peers."""
import socket
import struct
import sys
import time

from inbound import take_udp, udp
from lwip import Harness
from sdk import CLIENT, DNS, QUERY, Client, answer, metadata, profile

LOOPBACK = '127.0.0.1'
REMOTE = '198.19.1.42'
HOST = 'route.test'


def tls_hello(name):
    encoded = name.encode('ascii')
    sni = b'\0' + struct.pack('!H', len(encoded)) + encoded
    ext = struct.pack('!HHH', 0, len(sni) + 2, len(sni)) + sni
    body = b'\x03\x03' + bytes(32) + b'\x00\x00\x02\x13\x01\x01\x00' + struct.pack('!H', len(ext)) + ext
    return b'\x01' + len(body).to_bytes(3, 'big') + body


def tls_records(name):
    hello = tls_hello(name)
    def record(payload):
        return b'\x16\x03\x01' + struct.pack('!H', len(payload)) + payload
    return record(hello[:3]) + record(hello[3:-2]) + record(hello[-2:])


def config(params='', enable=True):
    original = profile('lwip', route=False)
    options = ', sniff=true, sniff-http-ports=*, sniff-tls-ports=*' if enable else ''
    if params:
        options += ', ' + params
    return original.replace(b'mtu=1500,', b'mtu=1500' + options.encode() + b',').replace(
        b'[Host]\n', b'[Host]\nroute.test=127.0.0.1\n').replace(
        b'FINAL,REJECT', b'DOMAIN,echo.test,DIRECT\nDOMAIN,route.test,DIRECT\nIP-CIDR,127.0.0.1/32,DIRECT,no-resolve\nFINAL,REJECT')


def snapshot(h, client):
    h.command('M', struct.pack('!I', client.sport))
    wire = h.take('M')
    assert len(wire) == 8 + 4 * 256
    source, rule = struct.unpack_from('!II', wire)
    endpoints = [wire[i:i + 256].split(b'\0', 1)[0].decode() for i in range(8, len(wire), 256)]
    return source, rule, *endpoints


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk
        data.extend(chunk)
    return bytes(data)


def connect(h, listener, sport, target):
    flow = Client(h, sport=sport)
    flow.destination, flow.dport = target, listener.getsockname()[1]
    flow.connect()
    return flow


def exchange(h, listener, flow, chunks, expected):
    for chunk in chunks:
        flow.send(0x18, chunk)
    with listener.accept()[0] as peer:
        peer.settimeout(5)
        payload = b''.join(chunks)
        assert read_exact(peer, len(payload)) == payload
        peer.sendall(payload)
        assert flow.receive(len(payload)) == payload
        assert snapshot(h, flow) == expected, snapshot(h, flow)
        flow.send(0x11)
        assert peer.recv(1) == b''  # No duplicate prefix and ordered FIN.
        peer.shutdown(socket.SHUT_WR)
        assert flow.receive(len(payload), fin=True) == payload


def run(binary):
    h = Harness(binary)
    try:
        h.command('B', config('sniff-timeout-ms=0'), expected=-1)
        h.take('E')
        h.command('B', config('sniff-skip="f..test"'), expected=-1)
        h.take('E')
        h.command('B', config('sniff-http-ports="80,0"', enable=False), expected=-1)
        h.take('E')
        h.command('N', config())
        generation, _, _ = metadata(h)
        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen()
            listener.settimeout(5)
            http = [b'GET / HTTP/1.', b'1\r\nHo', b'sT: ROUTE.Test.:8080\r\n', b'\r\n\0suffix']
            # Both affinity choices: one candidate starts on the local relay,
            # the other receives (and later replays) its prefix over the bridge.
            for sport in (42000, 42001):
                exchange(h, listener, connect(h, listener, sport, LOOPBACK), http,
                         (3, 1, LOOPBACK, HOST, HOST, LOOPBACK))
            h.command('N', config('sniff-override-destination=true'))
            assert metadata(h)[0] == generation
            wire = tls_records(HOST)
            for sport in (42002, 42003):
                exchange(h, listener, connect(h, listener, sport, REMOTE), [wire[:2], wire[2:14], wire[14:]],
                         (3, 1, REMOTE, HOST, HOST, HOST))
            h.command('N', config('sniff-prefix-limit=25'))
            assert metadata(h)[0] == generation
            exchange(h, listener, connect(h, listener, 42004, LOOPBACK), [http[0], b''.join(http[1:])],
                     (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK))
            h.command('N', config('sniff-skip="no.test, +.TEST"'))
            assert metadata(h)[0] == generation
            exchange(h, listener, connect(h, listener, 42005, LOOPBACK), http,
                     (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK))
            h.command('N', config('sniff=true, sniff-http-ports=1, sniff-tls-ports=2', enable=False))
            metadata(h)
            exchange(h, listener, connect(h, listener, 42006, LOOPBACK), http,
                     (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK))
            h.command('N', config('sniff-timeout-ms=150'))
            metadata(h)
            start = time.monotonic()
            idle = connect(h, listener, 42007, LOOPBACK)
            with listener.accept()[0] as peer:
                assert time.monotonic() - start >= .1  # No client data; bounded timeout.
                peer.sendall(b'server first')
                assert idle.receive(12) == b'server first'
                assert snapshot(h, idle) == (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK)
            h.command('P', udp(CLIENT, DNS, 42008, 53, QUERY))
            fake = answer(take_udp(h, 4, 53, 42008, DNS))
            exchange(h, listener, connect(h, listener, 42009, fake), http,
                     (2, 0, fake, 'echo.test', '', 'echo.test'))
        h.stop()
    except BaseException:
        h.process.kill()
        h.process.wait()
        print(h.process.stderr.read().decode(), file=sys.stderr)
        raise


if __name__ == '__main__':
    run(sys.argv[1])
