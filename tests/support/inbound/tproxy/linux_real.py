#!/usr/bin/env python3
"""Opt-in Linux TPROXY integration, with the SDK host and client in separate netns."""
import contextlib
import ipaddress
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading

A4, B4, FAKE4 = '198.18.1.10', '198.18.1.11', '198.18.10.0/24'
A6, B6, FAKE6 = 'fd2a::a', 'fd2a::b', 'fd84::/120'
GATE4, GATE6 = '10.29.0.1', 'fd29::1'
# Echo targets live in their own namespace, as remote servers do in practice:
# a transparent UDP reply socket must bind the original destination, which
# collides with a server bound to the same local address:port.
UP4, UP6, REMOTE4, REMOTE6 = '10.30.0.1', 'fd30::1', '10.30.0.2', 'fd30::2'
PORT, DNS_PORT, REDIR = 10001, 1053, 7893


def ip(*args):
    subprocess.run(['ip', *args], check=True)


def configure():
    ip('link', 'set', 'lo', 'up')
    for family, local in [('-4', '0.0.0.0/0'), ('-6', '::/0')]:
        ip(family, 'rule', 'add', 'pref', '100', 'fwmark', '0x1', 'lookup', '100')
        ip(family, 'route', 'add', 'local', local, 'dev', 'lo', 'table', '100')
    # The OUTPUT leg would reroute unprotected upstream traffic through lo
    # into PREROUTING, where it would be intercepted again. Restrict the trap
    # to echo targets/port, so neither DNS nor client-facing replies match it.
    subprocess.run(['nft', '-f', '-'], text=True, check=True, input=f'''
        table inet tp_test {{
            chain ingress {{
                type filter hook prerouting priority mangle; policy accept;
                meta mark 0x2 return
                iifname "tp-lan" meta l4proto {{ tcp, udp }} th dport {PORT} tproxy to :{REDIR} meta mark set 0x1 accept
                iifname "lo" meta mark 0x1 meta l4proto {{ tcp, udp }} tproxy to :{REDIR} accept
            }}
        }}
    ''' + ''.join(f'''
        table {family} tp_test {{
            counter bypass {{}}
            counter loop {{}}
            chain egress {{
                type route hook output priority mangle; policy accept;
                meta mark 0x2 counter name bypass return
                {family} daddr {{ {a}, {b} }} meta l4proto {{ tcp, udp }} th dport {PORT} counter name loop meta mark set 0x1
            }}
        }}
    ''' for family, a, b in [('ip', A4, B4), ('ip6', A6, B6)]))


def config():
    return f'''[General]
config-version=1
[Listener]
Tp4=tproxy,0.0.0.0,{REDIR},udp-relay=true
Tp6=tproxy,::,{REDIR},udp-relay=true
Resolver=dns,{GATE4},{DNS_PORT}
[DNS]
enabled=true
ipv6=true
use-system-hosts=false
use-hosts=false
upstream=udp://127.0.0.1:9
mode=fake-ip
fake-ip-range={FAKE4}
fake-ip6-range={FAKE6}
fake-ip-ttl=60
[Host]
echo4.test={A4}
echo6.test={A6}
[Rule]
DOMAIN,echo4.test,DIRECT
DOMAIN,echo6.test,DIRECT
IP-CIDR,198.18.1.0/24,DIRECT,no-resolve
IP-CIDR6,fd2a::/64,DIRECT,no-resolve
FINAL,REJECT
'''


def read_exact(conn, size):
    result = bytearray()
    while len(result) < size:
        data = conn.recv(size - len(result))
        assert data, 'TCP closed before echo completed'
        result += data
    return bytes(result)


def echo(sock, udp):
    try:
        while True:
            if udp:
                payload, peer = sock.recvfrom(65536)
                sock.sendto(f'{peer[1]} '.encode() + payload, peer)
            else:
                conn, _ = sock.accept()
                with conn:
                    conn.settimeout(5)
                    while data := conn.recv(4096):
                        conn.sendall(data)
    except OSError as exc:
        if sock.fileno() >= 0:
            raise exc


def get_fake(version):
    query = struct.pack('!6H', 0x8543, 0x0100, 1, 0, 0, 0)
    query += f'\x05echo{version}\x04test\x00'.encode() + struct.pack('!2H', 1 if version == 4 else 28, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(5)
        dns.sendto(query, (GATE4, DNS_PORT))
        wire, peer = dns.recvfrom(4096)
    assert peer == (GATE4, DNS_PORT), peer
    ident, flags, questions, answers, *_ = struct.unpack_from('!6H', wire)
    assert ident == 0x8543 and flags & 0x8000 and flags & 15 == 0 and questions == answers == 1, wire
    length = 4 if version == 4 else 16
    addr = ipaddress.ip_address(wire[-length:])
    assert addr in ipaddress.ip_network(FAKE4 if version == 4 else FAKE6), addr
    return str(addr)


def tcp(target):
    with socket.create_connection((target, PORT), timeout=5) as conn:
        payload = f'TCP to {target}'.encode() * 230
        conn.sendall(payload)
        assert read_exact(conn, len(payload)) == payload
        conn.shutdown(socket.SHUT_WR)
        assert conn.recv(1) == b''


def udp(client, target, payload):
    client.sendto(payload, (target, PORT))
    wire, origin = client.recvfrom(65536)
    assert (origin[0], origin[1]) == (target, PORT), (origin, target, PORT)
    port, data = wire.split(b' ', 1)
    assert port.isdigit() and data == payload, wire
    return port


def remote():
    print('REMOTE', flush=True)
    assert sys.stdin.readline() == 'START\n'
    ip('link', 'set', 'lo', 'up')
    ip('link', 'set', 'tp-remote', 'up')
    ip('-4', 'addr', 'add', REMOTE4 + '/30', 'dev', 'tp-remote')
    ip('-6', 'addr', 'add', REMOTE6 + '/64', 'dev', 'tp-remote', 'nodad')
    for target in (A4, B4):
        ip('-4', 'addr', 'add', target + '/32', 'dev', 'lo')
    for target in (A6, B6):
        ip('-6', 'addr', 'add', target + '/128', 'dev', 'lo', 'nodad')
    ip('-4', 'route', 'add', 'default', 'via', UP4)
    ip('-6', 'route', 'add', 'default', 'via', UP6)
    servers = []
    for family, targets in [(socket.AF_INET, (A4, B4)), (socket.AF_INET6, (A6, B6))]:
        for target in targets:
            for udp_server in (False, True):
                server = socket.socket(family, socket.SOCK_DGRAM if udp_server else socket.SOCK_STREAM)
                server.bind((target, PORT))
                if not udp_server:
                    server.listen()
                servers.append(server)
                threading.Thread(target=echo, args=(server, udp_server), daemon=True).start()
    print('READY', flush=True)
    sys.stdin.readline()  # Runs until the parent closes stdin.
    for server in servers:
        server.close()


def client():
    print('CLIENT', flush=True)
    assert sys.stdin.readline() == 'START\n'
    ip('link', 'set', 'lo', 'up')
    ip('link', 'set', 'tp-client', 'up')
    ip('-4', 'addr', 'add', '10.29.0.2/30', 'dev', 'tp-client')
    ip('-6', 'addr', 'add', 'fd29::2/64', 'dev', 'tp-client', 'nodad')
    ip('-4', 'route', 'add', 'default', 'via', GATE4)
    ip('-6', 'route', 'add', 'default', 'via', GATE6)
    for version, family, a, b in [(4, socket.AF_INET, A4, B4), (6, socket.AF_INET6, A6, B6)]:
        tcp(a)
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            port = udp(sock, a, b'A')
            assert udp(sock, b, b'B') == port and udp(sock, a, b'') == port
            print(f'PASS: IPv{version} TCP and UDP A/B/A, one outbound UDP lane, original reply sources', flush=True)
            fake = get_fake(version)
            tcp(fake)
            udp(sock, fake, b'Fake-IP on an existing association')
            print(f'PASS: IPv{version} DNS generated {fake}; TCP and UDP restored it, UDP replied from {fake}', flush=True)


def launch(function, *argv):
    return ['unshare', '--net', '--', sys.executable, '-c',
            f'import sys; from linux_real import {function}; {function}(*sys.argv[1:])', *argv]


def ready(proc, message):
    assert select.select([proc.stdout], [], [], 10)[0], f'timed out waiting for {message}'
    line = proc.stdout.readline().strip()
    assert line == message, f'expected {message}, got {line!r} (status {proc.poll()})'


def run(binary):
    configure()
    with tempfile.TemporaryDirectory(prefix='solaris-tproxy-') as directory, contextlib.ExitStack() as cleanup:
        # The SDK DNS listener binds GATE4, so configure the link before prepare.
        peer = subprocess.Popen(launch('client'), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        cleanup.callback(lambda: (peer.kill(), peer.wait()) if peer.poll() is None else None)
        ready(peer, 'CLIENT')
        far = subprocess.Popen(launch('remote'), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        cleanup.callback(lambda: (far.kill(), far.wait()) if far.poll() is None else None)
        ready(far, 'REMOTE')
        ip('link', 'add', 'tp-up', 'type', 'veth', 'peer', 'name', 'tp-remote')
        ip('link', 'set', 'tp-remote', 'netns', str(far.pid))
        ip('link', 'set', 'tp-up', 'up')
        ip('-4', 'addr', 'add', UP4 + '/30', 'dev', 'tp-up')
        ip('-6', 'addr', 'add', UP6 + '/64', 'dev', 'tp-up', 'nodad')
        far.stdin.write('START\n')
        far.stdin.flush()
        ready(far, 'READY')
        for target in (A4, B4):
            ip('-4', 'route', 'add', target + '/32', 'via', REMOTE4)
        for target in (A6, B6):
            ip('-6', 'route', 'add', target + '/128', 'via', REMOTE6)
        ip('link', 'add', 'tp-lan', 'type', 'veth', 'peer', 'name', 'tp-client')
        ip('link', 'set', 'tp-client', 'netns', str(peer.pid))
        ip('link', 'set', 'tp-lan', 'up')
        ip('-4', 'addr', 'add', GATE4 + '/30', 'dev', 'tp-lan')
        ip('-6', 'addr', 'add', GATE6 + '/64', 'dev', 'tp-lan', 'nodad')
        profile = Path(directory) / 'tproxy.conf'
        profile.write_text(config(), encoding='ascii')
        host = subprocess.Popen([binary, str(profile)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        cleanup.callback(lambda: (host.kill(), host.wait()) if host.poll() is None else None)
        ready(host, 'READY')
        print('PASS: SDK prepared and committed IPv4/IPv6 TPROXY listeners', flush=True)
        output, _ = peer.communicate('START\n', timeout=40)
        print(output, end='', flush=True)
        assert peer.returncode == 0, f'client failed ({peer.returncode})'
        for family in ('ip', 'ip6'):
            for name, should_hit in [('bypass', True), ('loop', False)]:
                report = subprocess.check_output(['nft', 'list', 'counter', family, 'tp_test', name], text=True)
                assert (int(re.search(r'packets (\d+)', report)[1]) > 0) == should_hit, report
        print('PASS: nftables observed SO_MARK bypass; no unmarked upstream packets entered the loop', flush=True)
        output, _ = host.communicate('\n', timeout=10)
        print(output, end='', flush=True)
        assert host.returncode == 0, f'SDK host failed ({host.returncode})'


def main(binary):
    if sys.platform != 'linux' or os.getenv('SOLARIS_TEST_REAL_TPROXY') != '1' or os.geteuid() != 0:
        print('SKIP real TPROXY: opt-in SOLARIS_TEST_REAL_TPROXY=1 requires Linux root')
        return 77
    for tool in ('unshare', 'ip', 'nft'):
        if not shutil.which(tool):
            raise SystemExit(f'real TPROXY: required tool {tool!r} not found')
    # Do not accept a worker flag from the external CLI: system setup is
    # only called after unshare, and namespace lifetime owns all rules/links.
    return subprocess.run(launch('run', str(Path(binary).resolve())),
                          cwd=Path(__file__).resolve().parent, check=False).returncode


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
