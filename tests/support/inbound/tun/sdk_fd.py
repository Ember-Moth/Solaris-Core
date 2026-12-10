#!/usr/bin/env python3
"""Check the public prepare takes a duplicate before the callback, for each framing."""
import ipaddress
import socket
import struct
import sys

from inbound import udp
from lwip import Harness, checksum
from sdk import CLIENT, DNS, QUERY, answer, metadata, profile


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
