#!/usr/bin/env python3
"""Native Fake-IP: .conf -> public SDK host -> DNS listener and SOCKS5 traffic.

The upstream resolver, TCP/UDP echo origins and DNS/SOCKS clients are
independent loopback peers. Synthetic answers must come from the engine pool,
and proxied flows to synthetic addresses must be restored to their names,
dialled by name, pinned, and reported back with the synthetic source.
"""
import argparse
from contextlib import ExitStack
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading

from config_host import Host, Peer as EchoPeer
from runtime_proxy import assert_echo, socks_greet, socks_request, udp_control, udp_exchange

A, AAAA, MX = 1, 28, 15


def encode_name(name):
    return b''.join(bytes([len(label)]) + label.encode() for label in name.rstrip('.').split('.')) + b'\0'


def query(name, kind, identifier=0x4242):
    return struct.pack('!6H', identifier, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack('!HH', kind, 1)


def skip_name(packet, offset):
    while True:
        size = packet[offset]
        if size & 0xc0 == 0xc0:
            return offset + 2
        offset += 1 + size
        if not size:
            return offset


def parse(packet):
    identifier, flags, qd, an, _, _ = struct.unpack('!6H', packet[:12])
    offset = 12
    for _ in range(qd):
        offset = skip_name(packet, offset) + 4
    answers = []
    for _ in range(an):
        offset = skip_name(packet, offset)
        kind, _, ttl, size = struct.unpack('!HHIH', packet[offset:offset + 10])
        offset += 10
        data = packet[offset:offset + size]
        offset += size
        if kind in (A, AAAA):
            answers.append((kind, str(ipaddress.ip_address(data)), ttl))
    return identifier, flags, flags & 0xf, answers


def ask(port, name, kind=A):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(query(name, kind), ('127.0.0.1', port))
        return parse(client.recv(4096))


class Resolver:
    """Upstream: every A is 127.0.0.1, AAAA ::1, other types NOERROR/empty."""
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 0))
        self.socket.settimeout(.1)
        self.port = self.socket.getsockname()[1]
        self.asked, self.stop = [], threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                packet, address = self.socket.recvfrom(4096)
            except socket.timeout:
                continue
            offset = skip_name(packet, 12)
            name = []
            index = 12
            while packet[index]:
                name.append(packet[index + 1:index + 1 + packet[index]].decode().lower())
                index += 1 + packet[index]
            kind = struct.unpack('!H', packet[offset:offset + 2])[0]
            self.asked.append(('.'.join(name), kind))
            question = packet[12:offset + 4]
            answer = b''
            if kind in (A, AAAA):
                data = socket.inet_pton(socket.AF_INET if kind == A else socket.AF_INET6,
                                        '127.0.0.1' if kind == A else '::1')
                answer = b'\xc0\x0c' + struct.pack('!HHIH', kind, 1, 60, len(data)) + data
            header = struct.pack('!6H', struct.unpack('!H', packet[:2])[0], 0x8180, 1, 1 if answer else 0, 0, 0)
            self.socket.sendto(header + question + answer, address)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        self.socket.close()


class UdpEcho:
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 0))
        self.socket.settimeout(.1)
        self.port = self.socket.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                data, address = self.socket.recvfrom(65536)
            except socket.timeout:
                continue
            self.socket.sendto(data, address)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        self.socket.close()


class Target:
    def __init__(self, host, port):
        self.host, self.port = host, port


def listener(status, name):
    return next(item for item in status['listeners'] if item['name'] == name)['port']


def test(binary):
    with ExitStack() as stack:
        resolver = stack.enter_context(Resolver())
        udp_echo = stack.enter_context(UdpEcho())
        origin = EchoPeer()
        stack.callback(origin.socket.close)
        profile = ("[General]\nconfig-version=1\n[Listener]\nsocks=socks5,127.0.0.1,7891\ndns=dns,127.0.0.1,5300\n"
                   "[DNS]\nenabled=true\nuse-system-hosts=false\nipv6=true\n"
                   f"upstream=127.0.0.1:{resolver.port}\nmode=fake-ip\nfake-ip-range=198.18.0.0/24\n"
                   "fake-ip6-range=fdfe:dcba:9876::/120\nfake-ip-filter=+.real.test, exact.test\nfake-ip-ttl=2\n"
                   "[Host]\nhosted.test=127.0.0.1\n"
                   "[Rule]\nDOMAIN-SUFFIX,test,DIRECT\nFINAL,REJECT\n")
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="solaris-fakeip-")))
        path = directory / "fakeip.conf"
        path.write_text(profile)

        # The host must attest durable state before the pool may start.
        denied = subprocess.run([binary, str(path), '--ephemeral'], input=b'', capture_output=True, timeout=30)
        first = json.loads(denied.stdout.splitlines()[0])
        assert first['status'] == -13, first
        denied = subprocess.run([binary, str(path), '--ephemeral', '--fakeip-dirty'], input=b'', capture_output=True,
                                timeout=30)
        assert json.loads(denied.stdout.splitlines()[0])['status'] == -13

        host = Host(binary, path, '--fakeip-fresh')
        stack.callback(host.abort)
        dns, socks = listener(host.ready, 'dns'), listener(host.ready, 'socks')

        _, flags, rcode, answers = ask(dns, 'Fake.Test')
        assert rcode == 0 and answers == [(A, '198.18.0.1', 2)] and flags & 0x0080 and not flags & 0x0420, (flags, answers)
        assert ask(dns, 'fake.test', AAAA)[3] == [(AAAA, 'fdfe:dcba:9876::1', 2)]
        assert ask(dns, 'fake.test')[3] == [(A, '198.18.0.1', 2)], 'stable mapping'
        assert ask(dns, 'x.real.test')[3] == [(A, '127.0.0.1', 60)], 'filtered suffix resolves upstream'
        assert ask(dns, 'exact.test')[3] == [(A, '127.0.0.1', 60)]
        assert ask(dns, 'sub.exact.test')[3][0][1].startswith('198.18.0.'), 'exact filter does not cover subdomains'
        assert ask(dns, 'hosted.test')[3] == [(A, '127.0.0.1', 10)], 'Host precedes Fake-IP'
        assert ask(dns, 'fake.test', MX)[2] == 0 and ('fake.test', MX) in resolver.asked
        assert ('fake.test', A) not in resolver.asked and ('fake.test', AAAA) not in resolver.asked

        # TCP: restored to the name, routed by DOMAIN rules, dialled by name.
        with socks_greet(socks) as conn:
            socks_request(conn, '198.18.0.1', origin.port)
            assert_echo(conn, b'restored tcp')
            assert ('fake.test', A) in resolver.asked
            # Unknown synthetic address in the pool: fail closed, never dialled.
            with socks_greet(socks) as refused:
                socks_request(refused, '198.18.0.200', origin.port, success=False)

            # UDP: every destination mapping is restored and pinned; replies carry
            # the synthetic source. ua/ub/real share one real endpoint on Direct's
            # shared lane, so the later ones are isolated before their first send.
            fake_a, fake_b = ask(dns, 'ua.test')[3][0][1], ask(dns, 'ub.test')[3][0][1]
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            stack.callback(client.close)
            control, bound = udp_control(socks)
            stack.callback(control.close)
            bound = (bound[0], bound[1])
            for target, payload in ((fake_a, b'one'), ('127.0.0.1', b'real'), (fake_b, b'two'), (fake_a, b'again')):
                udp_exchange(client, bound, Target(target, udp_echo.port), payload)
            assert ('ua.test', A) in resolver.asked and ('ub.test', A) in resolver.asked
            udp_exchange(client, bound, Target('198.18.0.201', udp_echo.port), b'unknown', success=False)

            # Reload to normal DNS: new answers are real, old mappings still restore.
            path.write_text(profile.replace("mode=fake-ip\nfake-ip-range=198.18.0.0/24\n"
                                            "fake-ip6-range=fdfe:dcba:9876::/120\n"
                                            "fake-ip-filter=+.real.test, exact.test\nfake-ip-ttl=2\n", ""))
            reloaded = host.command("load " + json.dumps(str(path)))
            dns = listener(reloaded, 'dns')
            assert ask(dns, 'fake.test')[3] == [(A, '127.0.0.1', 60)]
            with socks_greet(listener(reloaded, 'socks')) as again:
                socks_request(again, '198.18.0.1', origin.port)
                assert_echo(again, b'old mapping after reload')
            udp_exchange(client, bound, Target(fake_b, udp_echo.port), b'old association')
            assert_echo(conn, b'retained restored stream')

        # Pool ranges are fixed for the engine.
        path.write_text(profile.replace("198.18.0.0/24", "198.19.0.0/24"))
        host.command("load " + json.dumps(str(path)), expected=-3)
        path.write_text(profile)
        reloaded = host.command("load " + json.dumps(str(path)))
        assert ask(listener(reloaded, 'dns'), 'fake.test')[3] == [(A, '198.18.0.1', 2)]
        before = ask(listener(reloaded, 'dns'), 'before-stop.test')[3][0][1]

        # Same-engine stop/start keeps mappings and continues allocation.
        host.command("stop")
        restarted = host.command("start")
        dns = listener(restarted, 'dns')
        assert ask(dns, 'fake.test')[3] == [(A, '198.18.0.1', 2)]
        assert ask(dns, 'before-stop.test')[3][0][1] == before
        after = ask(dns, 'after-start.test')[3][0][1]
        assert ipaddress.ip_address(after) > ipaddress.ip_address(before), (before, after)
        with socks_greet(listener(restarted, 'socks')) as conn:
            socks_request(conn, '198.18.0.1', origin.port)
            assert_echo(conn, b'restored after restart')
        host.finish()
        origin.check()
    print("Native Fake-IP: pool answers, filters/Host/other types, attestation, TCP/UDP restore with synthetic reply "
          "sources and shared-lane isolation, fail-closed, reload, fixed ranges and stop/start passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    test(parser.parse_args().host)
