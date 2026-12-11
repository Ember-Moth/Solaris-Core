#!/usr/bin/env python3
"""QUIC Initial sniff through the public multi-owner TUN SDK."""
from pathlib import Path
import socket
import sys
from types import SimpleNamespace

from lwip import Harness
from sdk import metadata, udp_echo
from sniff import LOOPBACK, REMOTE, config, snapshot

HOST = 'example.com'
VECTORS = Path(__file__).with_name('quic_vectors')


def vector(name):
    return bytes.fromhex((VECTORS / f'{name}.hex').read_text())


def profile(override=False):
    params = 'sniff=true, sniff-quic-ports=*'
    if override:
        params += ', sniff-override-destination=true'
    return config(params, enable=False).replace(b'route.test', HOST.encode())


def run(binary):
    h = Harness(binary)
    try:
        h.command('N', profile(True))
        generation = metadata(h)[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.bind((LOOPBACK, 0))
            peer.settimeout(4)
            # Adjacent source ports exercise both stack-local and cross-owner
            # admission. The reply source must remain the original numeric IP.
            for i, name in enumerate(('v1', 'v2', 'split')):
                flow = SimpleNamespace(sport=43000 + i)
                endpoint = udp_echo(h, peer, REMOTE, vector(name), flow.sport)
                assert snapshot(h, flow) == (3, 1, REMOTE, HOST, HOST, HOST)
                assert udp_echo(h, peer, REMOTE, b'not another QUIC Initial', flow.sport) == endpoint
                assert snapshot(h, flow) == (3, 1, REMOTE, HOST, HOST, HOST)

            # A deliberately unrecognized first packet pins the numeric plan;
            # the valid Initial on the same association never reselects it.
            normal = SimpleNamespace(sport=43004)
            payload = vector('v1')
            invalid = payload[:-1] + bytes([payload[-1] ^ 1])
            endpoint = udp_echo(h, peer, LOOPBACK, invalid, normal.sport)
            assert snapshot(h, normal) == (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK)
            assert udp_echo(h, peer, LOOPBACK, vector('v2'), normal.sport) == endpoint
            assert snapshot(h, normal) == (0, 2, LOOPBACK, LOOPBACK, '', LOOPBACK)

            h.command('N', profile())
            assert metadata(h)[0] == generation
            no_override = SimpleNamespace(sport=43005)
            udp_echo(h, peer, LOOPBACK, vector('v1'), no_override.sport)
            assert snapshot(h, no_override) == (3, 1, LOOPBACK, HOST, HOST, LOOPBACK)
        h.stop()
    except BaseException:
        h.process.kill()
        h.process.wait()
        print(h.process.stderr.read().decode(), file=sys.stderr)
        raise


if __name__ == '__main__':
    run(sys.argv[1])
