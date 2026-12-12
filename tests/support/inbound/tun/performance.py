#!/usr/bin/env python3
"""Public packet-input contract for jumbo MSS, the initial flight and local RTO."""
import socket
import struct
import sys
import time

from lwip import Harness, Peer, decode, packet


def configure(h, mtu, ipv6):
    interface = 'inet6=fd00::1/64' if ipv6 else 'inet4=198.19.0.1/16'
    option = f', mtu={mtu}' if mtu is not None else ''
    h.command('N', (f'[General]\nconfig-version=1\n[Listener]\ntun = tun, stack=lwip, {interface}{option}\n'
                    '[Rule]\nFINAL,DIRECT\n').encode())


def establish(h, ipv6, expected_mss, window=65535):
    peer = Peer(h, ipv6)
    peer.destination = '::1' if ipv6 else '127.0.0.1'
    listener = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET)
    listener.settimeout(5)
    listener.bind((peer.destination, 0))
    listener.listen()
    peer.dport = listener.getsockname()[1]
    try:
        h.command('P', packet(peer.source, peer.destination, peer.sport, peer.dport,
                              peer.seq, 0, 2, mss=16000, window=window))
        syn = h.take('P', peer.matching)
        _, _, _, _, seq, ack, flags, _ = decode(syn)
        assert flags & 0x12 == 0x12 and ack == peer.seq + 1
        offset = (40 if ipv6 else 20) + 20
        assert struct.unpack_from('!BBH', syn, offset) == (2, 4, expected_mss)
        peer.seq += 1
        peer.ack = seq + 1
        h.command('P', packet(peer.source, peer.destination, peer.sport, peer.dport,
                              peer.seq, peer.ack, 0x10, window=window))
        conn, _ = listener.accept()
        conn.settimeout(5)
        return peer, conn
    finally:
        listener.close()


def next_data(peer, timeout):
    return decode(peer.h.take('P', lambda wire: peer.matching(wire) and bool(decode(wire)[7]), timeout))


def jumbo(binary, mtu, ipv6, mss):
    h = Harness(binary)
    try:
        configure(h, mtu, ipv6)
        peer, conn = establish(h, ipv6, mss)
        with conn:
            if mtu is None:
                too_big = packet(peer.source, peer.destination, peer.sport, peer.dport,
                                 peer.seq, peer.ack, 0x18, bytes(mss + 1))
                h.command('P', too_big, expected=-14)  # default MTU is exactly 9000
            # Keep all three segments outstanding. Stock initial cwnd at this
            # MSS allows only two; acks here would hide a lost cwnd seed.
            payload = bytes((i * 29) & 255 for i in range(3 * mss))
            conn.sendall(payload)
            parts = bytearray()
            deadline = time.monotonic() + 0.18  # before any local RTO can fire
            largest = 0
            while len(parts) < len(payload):
                segment = next_data(peer, deadline - time.monotonic())
                assert segment[4] == peer.ack + len(parts) and len(segment[7]) <= mss
                largest = max(largest, len(segment[7]))
                parts.extend(segment[7])
            assert parts == payload and largest == mss
            peer.ack += len(parts)
            peer.send(0x10)
        h.stop()
    finally:
        if h.process.poll() is None:
            h.process.kill()
            h.process.wait()


def recovery(binary):
    h = Harness(binary)
    try:
        configure(h, 1500, False)
        peer, conn = establish(h, False, 1460)
        with conn:
            bad = bytearray(packet(peer.source, peer.destination, peer.sport, peer.dport,
                                   peer.seq, peer.ack, 0x18, b'bad checksum'))
            bad[-1] ^= 1
            h.command('P', bad, expected=-1)
            payload = b'x' * 1200
            conn.sendall(payload)
            first = next_data(peer, 2)
            started = time.monotonic()
            assert first[4] == peer.ack and first[7] == payload
            # Intentionally omit the ACK to model a dropped SDK emit. No other
            # data or FIN is sent, so dup-ACK fast retransmit cannot help.
            resent = next_data(peer, .30)
            elapsed = time.monotonic() - started
            assert resent[4] == first[4] and resent[7] == payload
            assert elapsed < .30, elapsed
            peer.ack += len(payload)
            peer.send(0x10)
        h.stop()
        print(f'first retry after {elapsed * 1000:.1f} ms')
    finally:
        if h.process.poll() is None:
            h.process.kill()
            h.process.wait()


def zero_window(binary):
    h = Harness(binary)
    try:
        configure(h, 1500, False)
        peer, conn = establish(h, False, 1460, window=0)
        with conn:
            payload = b'w' * 1200
            conn.sendall(payload)
            h.drain(.04)
            assert not any(kind == 'P' and peer.matching(wire) and decode(wire)[7] for kind, wire in h.events)
            peer.send(0x10)  # Advertise an open window without acknowledging more data.
            segment = next_data(peer, .30)
            assert segment[4] == peer.ack and segment[7] == payload
            peer.ack += len(payload)
            peer.send(0x10)
        h.stop()
    finally:
        if h.process.poll() is None:
            h.process.kill()
            h.process.wait()


if __name__ == '__main__':
    jumbo(sys.argv[1], None, False, 8960)
    jumbo(sys.argv[1], 9000, True, 8940)
    jumbo(sys.argv[1], 65535, False, 8960)
    zero_window(sys.argv[1])
    recovery(sys.argv[1])
