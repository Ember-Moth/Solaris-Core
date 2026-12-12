#!/usr/bin/env python3
"""Check public FD ownership, framing and TCP recovery from a full device queue."""
import ipaddress
import socket
import struct
import sys

from inbound import udp
from lwip import Harness, checksum, decode, packet as tcp_packet
from sdk import CLIENT, DNS, QUERY, answer, metadata, profile


def backpressure(binary):
    device, host = socket.socketpair(type=socket.SOCK_DGRAM)
    with device, host, socket.socket() as listener:
        device.setblocking(False)
        host.settimeout(5)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(5)
        config = (b'[General]\nconfig-version=1\n[Listener]\n'
                  b'tun = tun, stack=lwip, inet4=198.19.0.1/16, mtu=1500, '
                  b'pending-byte-limit=65536, pending-packet-limit=1\n'
                  b'[Rule]\nFINAL,DIRECT\n')
        fd, port = device.fileno(), listener.getsockname()[1]
        h = Harness(binary, (str(fd), 'ip'), (fd,))
        device.close()
        try:
            h.command('N', config)
            metadata(h)

            def send(flags, seq, ack):
                host.send(tcp_packet(CLIENT, '127.0.0.1', 41001, port, seq, ack, flags, mss=1460))

            send(2, 1000, 0)
            syn = decode(host.recv(1500))
            assert syn[5] == 1001 and syn[6] & 0x12 == 0x12
            first = (syn[4] + 1) & 0xffffffff
            send(0x10, 1001, first)
            conn, _ = listener.accept()
            with conn:
                # This flight exceeds the one-packet device queue. No ACKs or
                # additional app writes can wake lwIP after the queue drains.
                body = b'a' * 1460 + b'b' * 1460
                conn.sendall(body)
                host.settimeout(.18)  # Must not wait for the 200 ms local RTO.
                for offset in range(0, len(body), 1460):
                    segment = decode(host.recv(1500))
                    assert segment[4] == (first + offset) & 0xffffffff
                    assert segment[7] == body[offset:offset + 1460]
                send(0x10, 1001, (first + len(body)) & 0xffffffff)
            h.stop()
        finally:
            if h.process.poll() is None:
                h.process.kill()
                h.process.wait()


def main(binary):
    for framing, prefix in (('ip', b''), ('darwin', b'\0\0\0\x02')):
        device, host = socket.socketpair(type=socket.SOCK_DGRAM)
        with device, host:
            device.setblocking(False)
            host.settimeout(5)
            fd = device.fileno()
            h = Harness(binary, (str(fd), framing), (fd,))
            device.close()
            try:
                h.command('N', profile('lwip'))
                metadata(h)
                query = udp(CLIENT, DNS, 41001, 53, QUERY)
                h.command('P', query, expected=-3)  # Public injection is callback-I/O only.
                assert host.send(prefix + query) == len(prefix) + len(query)
                wire = host.recv(1504)
                assert wire.startswith(prefix)
                packet = wire[len(prefix):]
                assert packet[0] == 0x45 and packet[9] == 17 and checksum(packet[:20]) == 0
                assert packet[12:16] == ipaddress.IPv4Address(DNS).packed
                assert packet[16:20] == ipaddress.IPv4Address(CLIENT).packed
                assert struct.unpack_from('!HH', packet, 20) == (53, 41001)
                assert checksum(packet[12:20] + struct.pack('!BBH', 0, 17, len(packet) - 20) + packet[20:]) == 0
                answer(packet[28:])
                h.stop()
            except BaseException:
                h.process.kill()
                h.process.wait()
                print(h.process.stderr.read().decode(), file=sys.stderr)
                raise


if __name__ == '__main__':
    main(sys.argv[1])
    backpressure(sys.argv[1])
