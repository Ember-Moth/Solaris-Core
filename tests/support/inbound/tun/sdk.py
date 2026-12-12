#!/usr/bin/env python3
"""Public SDK .conf -> packet source -> DNS/Fake-IP -> routed TCP and UDP."""
import ipaddress
import socket
import struct
import sys
import threading
import time

from inbound import take_udp, udp
from lwip import Harness, Peer, checksum, decode

CLIENT = '10.12.0.2'
DNS = '198.19.0.2'
NAME = b'\x04echo\x04test\0'
QUERY = struct.pack('!6H', 0x8543, 0x0100, 1, 0, 0, 0) + NAME + struct.pack('!HH', 1, 1)


def answer(wire, version=4):
    ident, flags, questions, answers, *_ = struct.unpack_from('!6H', wire)
    assert ident == 0x8543 and flags & 0x8000 and not flags & 0x20 and flags & 15 == 0
    assert questions == answers == 1
    length = 4 if version == 4 else 16
    assert struct.unpack_from('!H', wire, len(wire) - length - 2)[0] == length  # RDLENGTH
    result = ipaddress.ip_address(wire[-length:])
    network = '198.18.10.0/24' if version == 4 else 'fd84::/120'
    assert result in ipaddress.ip_network(network)
    return str(result)


class Client(Peer):
    def connect(self, send_syn=True):
        if send_syn:
            self.send(2)
        segment = decode(self.h.take('P', self.matching))
        assert segment[6] & 0x12 == 0x12 and segment[5] == self.seq
        self.ack = segment[4] + 1
        self.send(0x10)
        return self

    def exchange(self, payload):
        size = len(self.received)
        self.send(0x18, payload)
        assert self.receive(size + len(payload))[size:] == payload


def tcp_echo(listener, errors):
    try:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            while data := conn.recv(4096):
                conn.sendall(data)
    except BaseException as exc:
        errors.append(exc)


def profile(stack, route=True, mtu=1500):
    local = '198.19.0.1/16' if stack == 'lwip' else '127.0.0.1/8'
    interfaces = f'inet4={local}, inet6=fd00::1/64' if stack == 'lwip' else f'inet4={local}'
    targets = f'"{DNS}:53,[fd00::53]:53"' if stack == 'lwip' else f'{DNS}:53'
    rules = 'DOMAIN,echo.test,DIRECT\n' if route else ''
    mtu_option = f', mtu={mtu}' if mtu is not None else ''
    return (f'[General]\nconfig-version = 1\n[Listener]\n'
            f'tun0 = tun, stack={stack}, {interfaces}{mtu_option}, dns-hijack={targets}\n'
            '[DNS]\nenabled=true\nuse-system-hosts=false\nuse-hosts=false\nupstream=udp://127.0.0.1:9\n'
            'mode=fake-ip\nfake-ip-range=198.18.10.0/24\n'
            'ipv6=true\nfake-ip6-range=fd84::/120\nfake-ip-ttl=60\n'
            '[Host]\necho.test=127.0.0.1\n'
            f'[Rule]\n{rules}FINAL,REJECT\n').encode()


def udp_echo(h, endpoint, ip, payload=b'udp echo', sport=41000):
    port = endpoint.getsockname()[1]
    h.command('P', udp(CLIENT, ip, sport, port, payload))
    received, peer = endpoint.recvfrom(65536)
    assert received == payload
    endpoint.sendto(payload, peer)
    assert take_udp(h, 4, port, sport, ip) == payload
    return peer


def expect_rejection(h, port):
    deadline = time.monotonic() + 5
    while True:
        h.command('X', struct.pack('!I', port))
        if h.take('X') == b'\x01':
            return
        assert time.monotonic() < deadline, f'flow from {port} was not rejected before routing'
        time.sleep(.01)


def icmp(local, ident):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28, 0, 0, 64, 1, 0,
                     socket.inet_aton(CLIENT), socket.inet_aton(local))
    echo = struct.pack('!BBHHH', 8, 0, 0, ident, 1)
    return ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:] + echo[:2] + struct.pack('!H', checksum(echo)) + echo[4:]


def batch_wire(generation, packets):
    return struct.pack('!Q', generation) + b''.join(struct.pack('!I', len(p)) + p for p in packets)


def submit_batch(h, generation, packets, accepted, expected=0):
    h.command('V', batch_wire(generation, packets), expected)
    assert h.take('V') == struct.pack('!I', accepted)


def metadata(h, kind='G'):
    return struct.unpack('!QQI', h.take(kind))


def main(binary, stack, system_enabled='0'):
    h = Harness(binary)
    try:
        if stack == 'off':
            h.command('N', profile('lwip'), expected=-3)
            assert b'unknown or disabled' in h.take('E')
            h.stop()
            return
        config = profile(stack)
        h.command('B', config, expected=-1)
        assert b'no host device' in h.take('E')
        for original, replacement in ((b'inet4=', b'peer4='), (b'/16', b'/33'), (b'1500', b'0'),
                                      (b':53', b':0'), (b'stack=' + stack.encode(), b'stack=invalid')):
            if original in config:
                h.command('B', config.replace(original, replacement), expected=-1)
                assert b'no host device' not in h.take('E')
        h.command('N', config)
        generation, revision, interrupted = metadata(h)
        assert not interrupted
        h.command('p', struct.pack('!Q', generation + 1) + b'invalid', expected=-11)
        local = '198.19.0.1' if stack == 'lwip' else '127.0.0.1'
        probes = [icmp(local, i) for i in (1, 0xcafe, 2)]
        submit_batch(h, generation + 1, probes, 0, -11)  # stale generation
        submit_batch(h, generation, [], 0, -1)           # count validation
        submit_batch(h, generation, [probes[0], b'', probes[2]], 1, -1)
        submit_batch(h, generation, probes, 1, -11)      # output backpressure
        submit_batch(h, generation, [probes[2], probes[0]], 2)
        for ident in (1, 1, 2, 1):
            reply = h.take('P')
            assert len(reply) == 28 and reply[20] == 0 and struct.unpack_from('!H', reply, 24)[0] == ident
        h.command('P', udp(CLIENT, DNS, 41001, 53, QUERY))
        ip = answer(take_udp(h, 4, 53, 41001, DNS))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alternate:
            echo.bind(('127.0.0.1', 0)); echo.settimeout(5)
            alternate.bind(('127.0.0.1', 0)); alternate.settimeout(5)
            # Two adjacent source ports distribute over both workers. Each
            # source uses one fixed owner and one lane for A/B/A destinations.
            for sport in (41000, 41007):
                a = udp_echo(h, echo, ip, b'', sport)
                assert udp_echo(h, alternate, ip, b'B', sport) == a
                assert udp_echo(h, echo, ip, b'A', sport) == a
            # No DOMAIN match or real dial for an unallocated synthetic target.
            h.command('P', udp(CLIENT, '198.18.10.222', 41010, echo.getsockname()[1], b'must not escape'))
            expect_rejection(h, 41010)
            if stack == 'lwip':
                dns = Client(h, sport=41002)
                dns.destination, dns.dport = DNS, 53
                dns.connect()
                dns.send(0x18, struct.pack('!H', len(QUERY)) + QUERY)
                length = struct.unpack_from('!H', dns.receive(2))[0]
                assert answer(dns.receive(length + 2)[2:]) == ip
                with socket.socket() as tcp:
                    tcp.bind(('127.0.0.1', 0)); tcp.listen(); tcp.settimeout(5)
                    errors = []
                    threads = [threading.Thread(target=tcp_echo, args=(tcp, errors), daemon=True) for _ in range(2)]
                    for thread in threads:
                        thread.start()
                    client = Client(h)
                    client.destination, client.dport = ip, tcp.getsockname()[1]
                    client.connect()
                    client.exchange(b'before commit')
                    during = Client(h, sport=client.sport + 1)
                    during.destination, during.dport = ip, client.dport
                    during.send(2)  # Capture at SYN; route after publishing a rejecting policy.
                    h.command('N', profile(stack, route=False))
                    new_generation, new_revision, interruption = metadata(h)
                    assert new_generation == generation and new_revision > revision and not interruption
                    during.connect(send_syn=False)
                    during.exchange(b'admission pinned across handshake')
                    client.exchange(b'after commit on original stream')
                    udp_echo(h, echo, ip, b'old UDP plan')
                    h.command('Q')
                    assert struct.unpack('!4I', h.take('Q')) == (2, 2, 1, 1)
                    resize = profile(stack, mtu=1400)
                    h.command('S', resize)
                    staged_generation, _, staged_interruption = metadata(h, 'S')
                    assert staged_generation != generation and staged_interruption == 1
                    client.exchange(b'prepare never interrupts active flow')
                    h.command('D')
                    client.exchange(b'abandoned structural candidate')
                    h.command('S', resize)
                    metadata(h, 'S')
                    h.command('N', profile(stack, route=False))
                    assert metadata(h)[0] == generation
                    h.command('K', expected=-11)
                    assert b'stale' in h.take('E')
                    during.exchange(b'stale structural candidate')
                    h.command('N', resize)
                    resized_generation, _, resized_interruption = metadata(h)
                    assert resized_generation != generation and resized_interruption == 1
                    submit_batch(h, generation, probes, 0, -11)
                    for thread in threads:
                        thread.join(5)  # No peer FIN: rebuilding interrupts both live flows.
                    assert not any(thread.is_alive() for thread in threads) and not errors, errors
                    udp_echo(h, echo, ip, b'fresh association after structural commit')
                    # Data and orderly half-close through both owner choices.
                    for sport in (42010, 42011):
                        peer = threading.Thread(target=tcp_echo, args=(tcp, errors), daemon=True)
                        peer.start()
                        fresh = Client(h, sport=sport)
                        fresh.destination, fresh.dport = ip, tcp.getsockname()[1]
                        fresh.connect()
                        payloads = [bytes([i]) * 1000 for i in range(12)]
                        for chunk in payloads:
                            fresh.send(0x18, chunk)
                        fresh.send(0x11)
                        assert fresh.receive(12000, fin=True) == b''.join(payloads)
                        peer.join(5)
                        assert not peer.is_alive() and not errors, errors
                    if system_enabled == '1':
                        # Binding a deliberately unconfigured system-stack address fails
                        # only at commit, after old lwIP has closed. Restore old lwIP.
                        unavailable = profile('system').replace(b'127.0.0.1/8', b'198.19.67.42/16')
                        h.command('S', unavailable)
                        assert metadata(h, 'S')[2] == 1
                        h.command('K', expected=-8)
                        assert b'previous device restored' in h.take('E')
                        udp_echo(h, echo, ip, b'old source after failed replacement')
                    h.command('P', udp('fd12::2', 'fd00::53', 41004, 53, QUERY[:-4] + struct.pack('!HH', 28, 1)))
                    fake6 = answer(take_udp(h, 6, 53, 41004, 'fd00::53'), version=6)
                    port = echo.getsockname()[1]
                    h.command('P', udp('fd12::2', fake6, 41005, port, b'IPv6 Fake-IP'))
                    payload, peer = echo.recvfrom(65536)
                    assert payload == b'IPv6 Fake-IP'
                    echo.sendto(payload, peer)
                    assert take_udp(h, 6, port, 41005, fake6) == payload
            else:
                h.command('Q')
                assert struct.unpack('!4I', h.take('Q')) == (0, 2, 0, 1)
                h.command('N', profile(stack, mtu=1400))
                new_generation, _, new_interruption = metadata(h)
                assert new_generation != generation and new_interruption == 1
                h.command('p', struct.pack('!Q', generation) + udp(CLIENT, DNS, 41001, 53, QUERY), expected=-11)
                udp_echo(h, echo, ip, b'fresh system association after structural commit')
                print('SKIP system synthetic TCP: requires a host peer reinjection route')
            h.command('N', profile(stack, mtu=1400).replace(b'fake-ip-ttl=60', b'fake-ip-ttl=1'))
            assert metadata(h)[2] == 0
            h.command('P', udp(CLIENT, DNS, 41003, 53, QUERY.replace(NAME, b'\x05stale\x04test\0')))
            expired = answer(take_udp(h, 4, 53, 41003, DNS))
            time.sleep(1.1)
            h.command('P', udp(CLIENT, expired, 41011, echo.getsockname()[1], b'unpinned and expired'))
            expect_rejection(h, 41011)
            h.command('S', profile(stack, mtu=1300))
            assert metadata(h, 'S')[2] == 1
            # Race one full batch against both structural commit and stop.
            current_generation = resized_generation if stack == 'lwip' else new_generation
            ids = list(range(100, 132))
            h.command('J', batch_wire(current_generation, [icmp(local, ident) for ident in ids]))
            accepted, = struct.unpack('!I', h.take('V'))
            replies = [struct.unpack_from('!H', wire, 24)[0] for kind, wire in h.events
                       if kind == 'P' and len(wire) == 28 and wire[0] == 0x45 and wire[9] == 1 and wire[20] == 0]
            assert replies == ids[:accepted], (replies, accepted)
            submit_batch(h, current_generation, probes, 0, -5)
        h.stop()
    except BaseException:
        h.process.kill()
        h.process.wait()
        print(h.process.stderr.read().decode(), file=sys.stderr)
        raise


if __name__ == '__main__':
    main(*sys.argv[1:])
