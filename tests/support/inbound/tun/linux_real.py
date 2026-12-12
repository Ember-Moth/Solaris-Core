#!/usr/bin/env python3
"""Opt-in Linux test: native TUN, isolated routes, public SDK fd, and real TCP/UDP."""
import os
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

from lwip import Harness
from sdk import DNS, QUERY, answer, metadata, profile, tcp_echo
from sniff import HOST as SNI, REMOTE as SNI_TARGET, tls_records

DEVICE = 'solaris0'
LOCAL = '198.19.0.1/30'  # The system stack's default peer, .2, uses this route.
REACHABLE_DNS = '198.19.1.53'


def ip(*args):
    subprocess.run(['ip', *args], check=True)


def open_tun():
    import fcntl  # Linux only.
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        # Linux TUNSETIFF, IFF_TUN | IFF_NO_PI; create only in our namespace.
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', DEVICE.encode(), 0x1001))
        ip('link', 'set', 'dev', DEVICE, 'mtu', '9000', 'up')
        ip('addr', 'add', LOCAL, 'dev', DEVICE)
        ip('route', 'add', '198.18.10.0/24', 'dev', DEVICE)
        ip('route', 'add', f'{REACHABLE_DNS}/32', 'dev', DEVICE)
        ip('route', 'add', f'{SNI_TARGET}/32', 'dev', DEVICE)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_exact(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        data = sock.recv(length - len(chunks))
        assert data, 'TCP closed before the reply completed'
        chunks.extend(data)
    return bytes(chunks)


def traffic():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.sendto(QUERY, (REACHABLE_DNS, 53))
        wire, origin = client.recvfrom(4096)
        assert origin == (REACHABLE_DNS, 53)
        fake = answer(wire)
    with socket.create_connection((REACHABLE_DNS, 53), timeout=5) as client:
        client.sendall(struct.pack('!H', len(QUERY)) + QUERY)
        length = struct.unpack('!H', read_exact(client, 2))[0]
        assert answer(read_exact(client, length)) == fake
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        listener.settimeout(5)
        client.settimeout(5)
        for payload in (b'', b'Linux TUN UDP echo'):
            client.sendto(payload, (fake, port))
            data, peer = listener.recvfrom(65536)
            assert data == payload
            listener.sendto(data, peer)
            received, origin = client.recvfrom(65536)
            assert received == payload and origin == (fake, port)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(5)
        errors = []
        echo = threading.Thread(target=tcp_echo, args=(listener, errors), daemon=True)
        echo.start()
        with socket.create_connection((fake, listener.getsockname()[1]), timeout=5) as client:
            payload = b'Linux TUN TCP echo' * 180
            client.sendall(payload)
            assert read_exact(client, len(payload)) == payload
            client.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b''
        echo.join(5)
        assert not echo.is_alive() and not errors, errors


def sniff_traffic():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(5)
        wire = tls_records(SNI)
        errors = []
        # Adjacent local ports exercise both affinity choices in the SDK's
        # two-worker engine. Only domain routing can reach this echo peer.
        for sport in (45000, 45001):
            echo = threading.Thread(target=tcp_echo, args=(listener, errors), daemon=True)
            echo.start()
            # Both stacks run in one namespace: the previous stack's close
            # leaves these fixed ports in TIME_WAIT.
            with socket.socket() as client:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                client.settimeout(5)
                client.bind((LOCAL.split('/')[0], sport))
                client.connect((SNI_TARGET, listener.getsockname()[1]))
                client.sendall(wire[:11])
                client.sendall(wire[11:])
                assert read_exact(client, len(wire)) == wire
                client.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b''
            echo.join(5)
            assert not echo.is_alive() and not errors, errors


def run(binary, stack, sniff):
    fd = open_tun()
    try:
        h = Harness(binary, (str(fd), 'ip'), (fd,))
    finally:
        os.close(fd)
    try:
        config = profile(stack, mtu=None).replace(b'198.19.0.1/16', LOCAL.encode()).replace(b'127.0.0.1/8', LOCAL.encode())
        config = config.replace(DNS.encode(), REACHABLE_DNS.encode())
        if sniff:
            config = config.replace(b'dns-hijack=', b'sniff=true, sniff-tls-ports=*, sniff-override-destination=true, dns-hijack=')
            config = config.replace(b'[Host]\n', f'[Host]\n{SNI}=127.0.0.1\n'.encode())
            config = config.replace(b'FINAL,REJECT', f'DOMAIN,{SNI},DIRECT\nFINAL,REJECT'.encode())
        h.command('N', config)
        metadata(h)
        traffic()
        if sniff:
            sniff_traffic()
        h.stop()
    except BaseException:
        h.process.kill()
        h.process.wait()
        print(h.process.stderr.read().decode(), file=sys.stderr)
        raise
    suffix = ', numeric TCP with TLS SNI routing' if sniff else ''
    print(f'{stack}: two-worker Linux TUN fd, TCP/UDP DNS hijack, Fake-IP and real TCP/UDP echo{suffix} passed', flush=True)


def main(binary, sniff='1'):
    if (sys.platform != 'linux' or os.getenv('SOLARIS_TEST_REAL_TUN') != '1' or
            os.geteuid() != 0 or not Path('/dev/net/tun').is_char_device()):
        print('SKIP real TUN: opt-in SOLARIS_TEST_REAL_TUN=1 requires Linux root and /dev/net/tun')
        return 0
    # Always create the network namespace from this entry point; never accept
    # an internal flag that could apply interface settings in the caller's ns.
    script = ('import sys; from linux_real import ip, run; '
              'ip("link", "set", "lo", "up"); run(sys.argv[1], "lwip", sys.argv[2] == "1"); '
              'run(sys.argv[1], "system", sys.argv[2] == "1")')
    directory = str(Path(__file__).resolve().parent)
    return subprocess.run(['unshare', '--net', '--', sys.executable, '-c', script, str(Path(binary).resolve()), sniff],
                          cwd=directory, check=False).returncode


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
