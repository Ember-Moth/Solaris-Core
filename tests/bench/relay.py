#!/usr/bin/env python3
"""Loopback workloads for solaris_bench_host (Python 3.9+, no third-party modules)."""
import argparse
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import queue
import socket
import socketserver
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

SUPPORT = Path(__file__).resolve().parents[1] / 'support'
sys.path.insert(0, str(SUPPORT / 'inbound' / 'tun'))
from lwip import checksum, decode, packet as tcp_packet
from inbound import udp as udp_packet
sys.path.insert(0, str(SUPPORT / 'outbound'))
from vless_peers import UUID
from shadowsocks.peers import password

# Xray-served VLESS over TLS: raw baseline, then each XHTTP uplink mode on HTTP/2.
# Xray network, its server settings and the Solaris node fields; None is raw TLS.
XRAY_CASES = {
    'vless-xray-tls': None,
    'vless-xhttp-packet': ('xhttp', {'path': '/bench', 'mode': 'auto'}, 'xhttp-path=/bench, xhttp-mode=packet-up'),
    'vless-xhttp-up': ('xhttp', {'path': '/bench', 'mode': 'auto'}, 'xhttp-path=/bench, xhttp-mode=stream-up'),
    'vless-xhttp-one': ('xhttp', {'path': '/bench', 'mode': 'auto'}, 'xhttp-path=/bench, xhttp-mode=stream-one'),
    'vless-ws': ('ws', {'path': '/bench'}, 'ws-path=/bench'),
    'vless-httpupgrade': ('httpupgrade', {'path': '/bench'}, 'httpupgrade-path=/bench'),
    'vless-grpc': ('grpc', {'serviceName': 'bench'}, 'grpc-service-name=bench'),
}
XRAY_SETTINGS = {'xhttp': 'xhttpSettings', 'ws': 'wsSettings', 'httpupgrade': 'httpupgradeSettings',
                 'grpc': 'grpcSettings'}
CASES = ('tcp', 'tcp-bulk', 'udp', 'ss', 'ss2022', 'vless-tls', 'vless-vision', *XRAY_CASES, 'tun-tcp', 'tun-udp',
         'dns')
TLS_CASES = {'vless-tls', 'vless-vision', *XRAY_CASES}
LOCAL = '127.0.0.1'
CLIENT_IP = '10.12.0.2'
MIB = 1024 * 1024
SS_METHODS = {'ss': 'aes-128-gcm', 'ss2022': '2022-blake3-aes-128-gcm'}
QUESTION = b'\x06bench0\x04test\0\0\1\0\1'

def dns_record(index):
    return b'\xc0\x0c' + struct.pack('!HHIH4B', 1, 1, 3600, 4, 127, 0, 0, index + 1)


def exact(stream, n):
    chunks = bytearray(n)
    view = memoryview(chunks)
    while view:
        size = stream.recv_into(view) if isinstance(stream, socket.socket) else stream.readinto(view)
        if not size:
            raise EOFError(f'expected {len(view)} more bytes')
        view = view[size:]
    return chunks


class Host:
    def __init__(self, args, workers, config, cert, root, native_fd):
        path = root / 'solaris.conf'
        path.write_text(config)
        env = os.environ.copy()
        if args.counts:
            env['DYLD_INSERT_LIBRARIES'] = str(Path(args.counts).resolve())
        command = [args.host, str(workers), str(path)] + ([str(cert)] if cert else [])
        self.native = None
        self.sent_packets = 0
        self.loopback_packets = args.loopback_packets
        with contextlib.ExitStack() as stack:
            pass_fds = ()
            if native_fd:
                peer, device = socket.socketpair(type=socket.SOCK_DGRAM)
                stack.enter_context(peer)
                stack.enter_context(device)
                device.setblocking(False)
                peer.settimeout(10)
                for sock in (peer, device):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
                pass_fds = (device.fileno(),)
                env['SOLARIS_BENCH_TUN_FD'] = str(device.fileno())
            self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, pass_fds=pass_fds)
            if native_fd:
                self.native = socket.socket(fileno=peer.detach())
                self.native.settimeout(10)
        self.events = queue.Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        try:
            while True:
                header = exact(self.proc.stdout, 5)
                size, = struct.unpack_from('!I', header, 1)
                self.events.put((chr(header[0]), bytes(exact(self.proc.stdout, size))))
        except EOFError as error:
            self.events.put(('E', error))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            if exc[0] is None:
                self.send('Q')
                assert self.take('Z') == b''
                assert self.proc.wait(timeout=10) == 0
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
            self.reader.join(timeout=10)
            self.proc.stdin.close()
            self.proc.stdout.close()
            if self.native:
                self.native.close()

    def listeners(self):
        ports = []
        while True:
            kind, value = self.events.get(timeout=20)
            if kind == 'R':
                return ports
            assert kind == 'L', (kind, value)
            ports.append(tuple(map(int, value.split(b','))))

    def take(self, expected):
        try:
            kind, value = self.events.get(timeout=15)
        except queue.Empty:
            raise TimeoutError(f'host {self.proc.pid}: no {expected} frame within 15 s') from None
        assert kind == expected, (expected, kind, value)
        return value

    def send(self, kind, value=b''):
        self.proc.stdin.write(kind.encode() + struct.pack('!I', len(value)) + value)
        self.proc.stdin.flush()

    def send_packet(self, packet):
        if self.native:
            assert self.native.send(packet) == len(packet)
            self.sent_packets += 1
        else:
            self.send('P', packet)

    def take_packet(self):
        return self.native.recv(65535) if self.native else self.take('P')

    def send_packets(self, packets, limit):
        if self.native:
            for packet in packets:
                self.send_packet(packet)
            return
        for offset in range(0, len(packets), limit):
            group = packets[offset:offset + limit]
            if len(group) == 1:
                self.send('P', group[0])
            else:
                self.send('B', b''.join(struct.pack('!H', len(packet)) + packet for packet in group))

    def measure(self):
        self.send('M')
        values = list(map(int, self.take('M').split(b',')))
        if self.native:
            values[11:] = [0, self.sent_packets]
        if self.loopback_packets:
            row = next(line.split(':')[1] for line in Path('/proc/net/dev').read_text().splitlines()
                       if line.split(':')[0].strip() == 'lo')
            # TX packets (all protocols on lo): run in an isolated Linux network namespace.
            values[13:] = [int(row.split()[9])]
        return values


class TCPServer(socketserver.ThreadingTCPServer):
    request_queue_size = 128
    daemon_threads = True
    tls = None


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        channel = self.server.tls.wrap_socket(self.request, server_side=True) if self.server.tls else self.request
        with channel:
            while data := channel.recv(65536):
                channel.sendall(data)


class UDPServer(socketserver.UDPServer):
    upstream_queries = 0


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if self.server.dns:
            assert data[12:] == QUESTION
            self.server.upstream_queries += 1
            data = data[:2] + struct.pack('!5H', 0x8180, 1, self.server.dns, 0, 0) + QUESTION
            data += b''.join(dns_record(i) for i in range(self.server.dns))
        sock.sendto(data, self.client_address)


@contextlib.contextmanager
def server(cls, handler, tls=None, dns=False):
    with cls((LOCAL, 0), handler) as instance:
        instance.tls, instance.dns = tls, dns
        worker = threading.Thread(target=instance.serve_forever, args=(.05,), daemon=True)
        worker.start()
        try:
            yield instance
        finally:
            instance.shutdown()
            worker.join()


def reserved(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind((LOCAL, 0))
    return sock


def reference_version(binary, version):
    line = subprocess.check_output([binary, 'version'], text=True, timeout=5).splitlines()[0]
    if version.removeprefix('v') not in line:
        raise ValueError(f'expected {version}, got {line}')
    return line


@contextlib.contextmanager
def reference_peer(binary, root, config, reservations):
    root.mkdir()
    config_path = root / 'peer.json'
    config_path.write_text(json.dumps(config))
    addresses = [sock.getsockname() for sock in reservations]
    for sock in reservations:
        sock.close()
    with (root / 'peer.log').open('w+') as log:
        process = subprocess.Popen([binary, 'run', '-c', str(config_path)], stdout=log, stderr=log)
        try:
            for address in addresses:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with socket.create_connection(address, timeout=.1):
                            break
                    except OSError:
                        if process.poll() is not None or time.monotonic() >= deadline:
                            log.seek(0)
                            raise RuntimeError(f'peer failed: {log.read()}')
                        time.sleep(.02)
            yield [port for _, port in addresses]
        except BaseException:
            log.seek(0)
            print(log.read()[-8000:], file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def peers(args, root, stack, selected):
    nodes, tls_client = {}, None
    if selected & TLS_CASES:
        key, cert, conf = (root / name for name in ('key.pem', 'cert.pem', 'cert.cnf'))
        conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n'
                        '[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                        '-out', str(cert), '-days', '1', '-config', str(conf)], check=True, capture_output=True)
    else:
        cert = None
    if 'vless-vision' in selected:
        tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_server.minimum_version = tls_server.maximum_version = ssl.TLSVersion.TLSv1_3
        tls_server.load_cert_chain(cert, key)
        tls_client = ssl.create_default_context(cafile=str(cert))
        tls_client.minimum_version = tls_client.maximum_version = ssl.TLSVersion.TLSv1_3
        inner = stack.enter_context(server(TCPServer, TCPHandler, tls=tls_server))
        reservation = reserved(stack)
        port = reservation.getsockname()[1]
        config = {'log': {'loglevel': 'warning'}, 'inbounds': [{'listen': LOCAL, 'port': port, 'protocol': 'vless',
                  'settings': {'clients': [{'id': UUID, 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
                  'streamSettings': {'network': 'raw', 'security': 'tls', 'tlsSettings': {'minVersion': '1.3',
                  'maxVersion': '1.3', 'certificates': [{'certificateFile': str(cert), 'keyFile': str(key)}]}}}],
                  'outbounds': [{'protocol': 'freedom', 'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4'}},
                                 'settings': {'finalRules': [{'action': 'allow', 'network': 'tcp',
                                 'ip': ['127.0.0.1/32'], 'port': str(inner.server_address[1])}]}}]}
        stack.enter_context(reference_peer(args.xray, root / 'xray', config, [reservation]))
        nodes['vless-vision'] = (f'vless, {LOCAL}, {port}, uuid={UUID}, tls=true, tls-server-name=localhost, '
                                 'flow=xtls-rprx-vision')
    else:
        inner = None
    xray = sorted(selected & set(XRAY_CASES))
    if xray:
        inbounds, reservations = [], []
        for case in xray:
            reservation = reserved(stack)
            reservations.append(reservation)
            port = reservation.getsockname()[1]
            spec = XRAY_CASES[case]
            stream = {'network': spec[0] if spec else 'raw', 'security': 'tls',
                      'tlsSettings': {'certificates': [{'certificateFile': str(cert), 'keyFile': str(key)}]}}
            nodes[case] = f'vless, {LOCAL}, {port}, uuid={UUID}, tls=true, tls-server-name=localhost'
            if spec:
                stream[XRAY_SETTINGS[spec[0]]] = spec[1]
                nodes[case] += f', network={spec[0]}, {spec[2]}'
            inbounds.append({'listen': LOCAL, 'port': port, 'protocol': 'vless', 'streamSettings': stream,
                             'settings': {'clients': [{'id': UUID}], 'decryption': 'none'}})
        config = {'log': {'loglevel': 'warning'}, 'inbounds': inbounds,
                  'outbounds': [{'protocol': 'freedom', 'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4'}},
                                 'settings': {'finalRules': [{'action': 'allow', 'network': 'tcp',
                                                              'ip': ['127.0.0.1/32']}]}}]}
        stack.enter_context(reference_peer(args.xray, root / 'xray-network', config, reservations))
    inbounds, reservations = [], []
    for case in sorted(selected & {'ss', 'ss2022', 'vless-tls'}):
        reservation = reserved(stack)
        reservations.append(reservation)
        port = reservation.getsockname()[1]
        inbound = {'tag': case, 'listen': LOCAL, 'listen_port': port}
        if case == 'vless-tls':
            inbound.update(type='vless', users=[{'uuid': UUID}], tls={'enabled': True,
                           'certificate_path': str(cert), 'key_path': str(key)})
            nodes[case] = f'vless, {LOCAL}, {port}, uuid={UUID}, tls=true, tls-server-name=localhost'
        else:
            method = SS_METHODS[case]
            inbound.update(type='shadowsocks', method=method, password=password(method))
            nodes[case] = f'ss, {LOCAL}, {port}, encrypt-method={method}, password="{password(method)}"'
        inbounds.append(inbound)
    if inbounds:
        config = {'log': {'level': 'warn'}, 'inbounds': inbounds, 'outbounds': [{'type': 'direct', 'tag': 'direct'}],
                  'route': {'final': 'direct'}}
        stack.enter_context(reference_peer(args.sing_box, root / 'sing-box', config, reservations))
    return nodes, cert, inner, tls_client


def configuration(case, workers, nodes, upstream):
    common = '[General]\nconfig-version=1\nmode=rule\n[Listener]\n'
    if case.startswith('tun-'):
        listeners = 'tun = tun, stack=lwip, inet4=198.19.0.1/16, mtu=1500\n'
    elif case == 'dns':
        listeners = f'dns = dns, {LOCAL}, 16001\n[DNS]\nenabled=true\nuse-system-hosts=false\n' \
                    f'use-hosts=false\nupstream=udp://{LOCAL}:{upstream.server_address[1]}\n'
    else:
        listeners = ''.join(f'l{i} = socks5, {LOCAL}, {16001+i}, udp-relay=true\n' for i in range(workers))
    outbound = '[Proxy]\nbench = ' + nodes[case] + '\n' if case in nodes else ''
    route = '[Rule]\nFINAL,' + ('bench\n' if outbound else 'DIRECT\n')
    return common + listeners + outbound + route


def socks_connection(port, destination, stack, udp=False):
    conn = stack.enter_context(socket.create_connection((LOCAL, port), timeout=10))
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.sendall(b'\5\1\0')
    assert exact(conn, 2) == b'\5\0'
    conn.sendall((b'\5\3\0\1' if udp else b'\5\1\0\1') + socket.inet_aton('0.0.0.0' if udp else LOCAL)
                 + struct.pack('!H', 0 if udp else destination))
    reply = exact(conn, 10)
    assert reply[:4] == b'\5\0\0\1', reply
    return conn, (socket.inet_ntoa(reply[4:8]), struct.unpack_from('!H', reply, 8)[0])


def tcp_work(port, destination, ctx, index, gate, rounds, chunk, lat_rounds, start_phase, finish_phase, pipeline):
    with contextlib.ExitStack() as stack:
        conn, _ = socks_connection(port, destination, stack)
        if ctx:
            conn = stack.enter_context(ctx.wrap_socket(conn, server_hostname='localhost'))
        payload = bytes((i * 17 + index) & 255 for i in range(chunk))
        probe = payload[:1024]
        for _ in range(3):
            conn.sendall(payload)
            assert exact(conn, len(payload)) == payload
        if pipeline:
            # Drive writes continuously while a separate thread drains and checks echoes.
            def drain():
                for _ in range(rounds):
                    assert exact(conn, len(payload)) == payload

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as receiver:
                gate.wait(timeout=15)
                read = receiver.submit(drain)
                for _ in range(rounds):
                    conn.sendall(payload)
                read.result(timeout=20)
        else:
            gate.wait(timeout=15)
            for _ in range(rounds):
                conn.sendall(payload)
                assert exact(conn, len(payload)) == payload
        finish_phase.wait(timeout=20)
        start_phase.wait(timeout=20)
        samples = []
        for _ in range(lat_rounds):
            start = time.perf_counter_ns()
            conn.sendall(probe)
            assert exact(conn, len(probe)) == probe
            samples.append(time.perf_counter_ns() - start)
        return samples


def check_dns(result, ident, answers):
    assert struct.unpack_from('!6H', result) == (ident, 0x8180, 1, answers, 0, 0), result.hex()
    assert result[12:12 + len(QUESTION)] == QUESTION
    offset = 12 + len(QUESTION)
    for i in range(answers):
        if result[offset:offset + 2] == b'\xc0\x0c':
            offset += 2
        else:
            assert result[offset:].startswith(QUESTION[:-4]), result.hex()
            offset += len(QUESTION) - 4
        kind, klass, ttl, size, address = struct.unpack_from('!HHIH4s', result, offset)
        assert (kind, klass, size, address) == (1, 1, 4, bytes((127, 0, 0, i + 1))) and 0 < ttl <= 3600
        offset += 14
    assert offset == len(result)


def datagram_work(port, destination, case, index, gate, rounds, chunk, lat_rounds, start_phase, finish_phase, answers):
    with contextlib.ExitStack() as stack:
        conn = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        conn.settimeout(10)
        if case == 'dns':
            conn.connect((LOCAL, port))
            def exchange(i):
                ident = (i + index * 1021) & 65535
                query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + QUESTION
                conn.send(query)
                check_dns(conn.recv(4096), ident, answers)
        else:
            _, bound = socks_connection(port, destination, stack, udp=True)
            conn.connect(bound)
            prefix = b'\0\0\0\1' + socket.inet_aton(LOCAL) + struct.pack('!H', destination)
            body = bytes((i * 17 + index) & 255 for i in range(chunk - 2))
            def exchange(i):
                data = prefix + struct.pack('!H', i & 65535) + body
                conn.send(data)
                assert conn.recv(4096) == data
        exchange(65535)
        gate.wait(timeout=15)
        for i in range(rounds):
            exchange(i)
        finish_phase.wait(timeout=20)
        start_phase.wait(timeout=20)
        samples = []
        for i in range(lat_rounds):
            start = time.perf_counter_ns()
            exchange(i)
            samples.append(time.perf_counter_ns() - start)
        return samples


def sockets_run(host, case, ports, destination, ctx, flows, scale, answers):
    bulk = case not in ('udp', 'dns')
    chunk = 65536 if bulk else 1200 if case == 'udp' else 12 + len(QUESTION)
    rounds = scale * ((128 if bulk else 4096 if case == 'dns' else 2048) // min(flows, 16))
    lat_rounds = max(8, 128 // flows)
    before = clock = after = elapsed = None

    def begin():
        nonlocal before, clock
        before = host.measure()
        clock = time.perf_counter_ns()

    def end():
        nonlocal after, elapsed
        elapsed = time.perf_counter_ns() - clock
        after = host.measure()

    gate = threading.Barrier(flows + 1, action=begin)
    finish = threading.Barrier(flows + 1, action=end)
    start = threading.Barrier(flows + 1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=flows) as pool:
        if bulk:
            jobs = [pool.submit(tcp_work, ports[i % len(ports)], destination, ctx, i, gate, rounds,
                                chunk, lat_rounds, start, finish, case == 'tcp-bulk') for i in range(flows)]
        else:
            jobs = [pool.submit(datagram_work, ports[i % len(ports)], destination, case, i, gate, rounds,
                                chunk, lat_rounds, start, finish, answers) for i in range(flows)]
        try:
            gate.wait(timeout=20)
            finish.wait(timeout=30 + scale)
            start.wait(timeout=20)
            samples = [value for job in jobs for value in job.result(timeout=20)]
        except BaseException:
            for barrier in (gate, finish, start):
                barrier.abort()
            for job in jobs:
                if job.done() and not isinstance(job.exception(), threading.BrokenBarrierError):
                    job.result()
            raise
    count = flows * rounds
    return count * chunk, count, elapsed, samples, before, after


class RawTCP:
    def __init__(self, host, sport, port):
        self.host, self.port, self.sport = host, port, sport
        self.seq, self.ack, self.received = 1000 + sport, 0, bytearray()

    def wire(self, flags, payload=b''):
        wire = tcp_packet(CLIENT_IP, LOCAL, self.sport, self.port, self.seq, self.ack, flags, payload)
        self.seq += len(payload) + bool(flags & 2)
        return wire

    def send(self, flags, payload=b''):
        self.host.send_packet(self.wire(flags, payload))

    def connect(self):
        self.send(2)
        result = decode(self.host.take_packet())
        assert result[2:4] == (self.port, self.sport) and result[6] & 0x12 == 0x12 and result[5] == self.seq, result
        self.ack = result[4] + 1
        self.send(0x10)

    def consume(self, segment):
        seq, flags, data = segment[4], segment[6], segment[7]
        assert not flags & 4
        if data and seq == self.ack:
            self.received.extend(data)
            self.ack += len(data)
        if data:
            self.send(0x10)
        return len(data)


def tun_run(host, case, destination, flows, scale, batch):
    chunk = 1200
    rounds = scale * (512 // min(flows, 16))
    lat_rounds = max(4, 64 // flows)
    ports = range(41000, 41000 + flows)
    payloads = {p: bytes((i * 17 + p) & 255 for i in range(chunk)) for p in ports}
    if case == 'tun-tcp':
        clients = {p: RawTCP(host, p, destination) for p in ports}
        for client in clients.values():
            client.connect()

        def exchange(samples=None):
            starts = {} if samples is not None else None
            if batch == 1:
                for p, client in clients.items():
                    if starts is not None:
                        starts[p] = time.perf_counter_ns()
                    client.send(0x18, payloads[p])
            else:
                wires = [client.wire(0x18, payloads[p]) for p, client in clients.items()]
                if starts is not None:
                    starts = dict.fromkeys(clients, time.perf_counter_ns())
                host.send_packets(wires, batch)
            pending = set(clients)
            while pending:
                result = decode(host.take_packet())
                assert result[:3] == (LOCAL, CLIENT_IP, destination), result[:7]
                p = result[3]
                client = clients[p]
                observed = time.perf_counter_ns() if starts is not None else 0
                client.consume(result)
                if len(client.received) == chunk:
                    if starts is not None:
                        samples.append(observed - starts[p])
                    assert client.received == payloads[p]
                    client.received.clear()
                    pending.remove(p)
        exchange()
    else:
        wires = {p: udp_packet(CLIENT_IP, LOCAL, p, destination, payloads[p]) for p in ports}

        def exchange(samples=None, selected_wires=wires):
            starts = {} if samples is not None else None
            if batch == 1:
                for p, wire in selected_wires.items():
                    if starts is not None:
                        starts[p] = time.perf_counter_ns()
                    host.send_packet(wire)
            else:
                if starts is not None:
                    starts = dict.fromkeys(selected_wires, time.perf_counter_ns())
                host.send_packets(list(selected_wires.values()), batch)
            pending = set(selected_wires)
            while pending:
                result = host.take_packet()
                assert result[0] == 0x45 and result[9] == 17 and checksum(result[:20]) == 0
                assert result[12:20] == socket.inet_aton(LOCAL) + socket.inet_aton(CLIENT_IP)
                sport, p, size = struct.unpack_from('!3H', result, 20)
                if starts is not None:
                    samples.append(time.perf_counter_ns() - starts[p])
                assert sport == destination and size == 8 + chunk and result[28:] == payloads[p]
                pending.remove(p)
        # Warm associations individually; timing is for established lanes, not
        # concurrent route/open admission. Measured rounds still use all flows.
        for p, wire in wires.items():
            exchange(selected_wires={p: wire})
    before = host.measure()
    t = time.perf_counter_ns()
    for _ in range(rounds):
        exchange()
    elapsed = time.perf_counter_ns() - t
    after = host.measure()
    samples = []
    for _ in range(lat_rounds):
        exchange(samples)
    count = rounds * flows
    return count * chunk, count, elapsed, samples, before, after


def workload(args, case, workers, flows, root, nodes, cert, target, targets, upstream, inner_tls, iteration):
    configuration_text = configuration(case, workers, nodes, upstream)
    cert = cert if case in TLS_CASES else None
    with Host(args, workers, configuration_text, cert, root, args.tun_fd and case.startswith('tun-')) as host:
        listeners = host.listeners()
        ports, owners = zip(*listeners)
        if case not in ('dns', 'tun-tcp', 'tun-udp'):
            assert sorted(owners) == list(range(workers)), owners
        upstream_before = upstream.upstream_queries if case == 'dns' else 0
        if case == 'dns':
            # Prime on one socket before concurrent clients; test the upstream
            # saw only this miss, not a hosts/Fake-IP hit or hidden query storm.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(5)
                client.sendto(struct.pack('!6H', 4242, 0x100, 1, 0, 0, 0) + QUESTION, (LOCAL, ports[0]))
                check_dns(client.recv(4096), 4242, args.dns_answers)
        profiler = None
        if args.sample_dir:
            path = Path(args.sample_dir) / f'{case}-{workers}w-{flows}f-{iteration}.txt'
            profiler = subprocess.Popen(['sample', str(host.proc.pid), '1', '1', '-file', str(path)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            destination = targets[target].server_address[1] if case != 'dns' else 0
            if case.startswith('tun-'):
                result = tun_run(host, case, destination, flows, args.scale, args.tun_batch)
            else:
                result = sockets_run(host, case, ports, destination, inner_tls if case == 'vless-vision' else None,
                                     flows, args.scale, args.dns_answers)
        finally:
            if profiler:
                profiler.wait(timeout=10)
        if case == 'dns':
            assert upstream.upstream_queries - upstream_before == 1, upstream.upstream_queries - upstream_before
        size, count, ns, lat, before, after = result
        mb = size / MIB
        has_counts = bool(after[4])
        if args.counts:
            assert has_counts and after[5] > before[5], (before, after)
        values = dict(case=case, workers=workers, flows=flows, repeat=iteration, bytes=size, exchanges=count,
                      seconds=ns / 1e9, mib_s=mb / (ns / 1e9), ops_s=count / (ns / 1e9),
                      p50_us=statistics.median(lat) / 1000, p95_us=sorted(lat)[(95 * len(lat) - 1) // 100] / 1000,
                      cpu_ms=(after[0] + after[1] - before[0] - before[1]) / 1000, rss_mib=after[2] / MIB,
                      engine_peak_mib=after[3] / MIB, listener_owners=owners)
        if case in ('tun-tcp', 'tun-udp') and len(after) >= 13:
            posts, packets = after[11] - before[11], after[12] - before[12]
            values.update(packet_posts=posts, input_packets=packets, posts_per_packet=posts / packets,
                          tun_source='fd' if args.tun_fd else 'sdk')
        if args.loopback_packets:
            transmitted = after[-1] - before[-1]
            values.update(loopback_packets_per_mib=transmitted / mb, loopback_packets_s=transmitted / (ns / 1e9))
        if has_counts:
            for i, key in enumerate(('alloc', 'read', 'write', 'vector'), 5):
                values[key + '_per_mib'] = (after[i] - before[i]) / mb
            for i, key in enumerate(('memcpy', 'memmove'), 9):
                values[key + '_bytes_per_byte'] = (after[i] - before[i]) / size
        return values


def parse_list(values, sep=',', type_=str):
    return list(dict.fromkeys(type_(item) for item in values.split(sep)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host')
    parser.add_argument('--compare-host', help='optional second SDK host; alternate A/B within each matrix cell')
    parser.add_argument('--cases', default='tcp,udp,tun-tcp,tun-udp,dns', help=','.join(CASES))
    parser.add_argument('--workers', default='1,2,4')
    parser.add_argument('--flows', default='1,8,64')
    parser.add_argument('--repeats', default=5, type=int)
    parser.add_argument('--scale', default=1, type=int, help='multiply measurement rounds; startup/latency unchanged')
    parser.add_argument('--tun-batch', default=1, type=int, choices=range(1, 33), metavar='1..32',
                        help='submit at most this many already-ready TUN data packets per admission')
    parser.add_argument('--tun-fd', action='store_true', help='feed TUN cases through an adopted datagram socket FD')
    parser.add_argument('--dns-answers', default=1, type=int, choices=range(1, 17), metavar='1..16',
                        help='answer records per DNS cache hit')
    parser.add_argument('--sing-box')
    parser.add_argument('--xray')
    parser.add_argument('--counts', help='Darwin-only interposition library (separate pass; ignore wall time)')
    parser.add_argument('--sample-dir', help='Darwin-only sample outputs (separate pass, use --scale)')
    parser.add_argument('--loopback-packets', action='store_true',
                        help='Linux lo TX counts; requires an isolated network namespace for meaningful counts')
    args = parser.parse_args()
    selected = parse_list(args.cases)
    workers = parse_list(args.workers, type_=int)
    flows = parse_list(args.flows, type_=int)
    assert set(selected) <= set(CASES) and set(workers) <= {1, 2, 4} and set(flows) <= {1, 8, 64}
    assert args.scale >= 1 and args.repeats >= 1
    if (args.counts or args.sample_dir) and sys.platform != 'darwin':
        parser.error('--counts and --sample-dir require macOS')
    if args.loopback_packets and not sys.platform.startswith('linux'):
        parser.error('--loopback-packets requires Linux')
    if args.sample_dir and (args.counts or args.compare_host):
        parser.error('sample separately from counters or comparisons')
    if args.sample_dir:
        Path(args.sample_dir).mkdir(parents=True, exist_ok=True)
    lock = json.loads((SUPPORT.parents[1] / 'dependencies' / 'lock.json').read_text())
    if set(selected) & {'ss', 'ss2022', 'vless-tls'}:
        if not args.sing_box:
            parser.error('--sing-box is required for ss, ss2022 and vless-tls')
        print(reference_version(args.sing_box, lock['reference_sing_box']['version']), file=sys.stderr)
    if set(selected) & {'vless-vision', *XRAY_CASES}:
        if not args.xray:
            parser.error('--xray is required for vless-vision and the Xray-served VLESS cases')
        print(reference_version(args.xray, lock['reference_xray']['version']), file=sys.stderr)
    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='solaris-bench-')))
        nodes, cert, inner, tls = peers(args, root, stack, set(selected))
        targets = {'tcp': stack.enter_context(server(TCPServer, TCPHandler)),
                   'udp': stack.enter_context(server(UDPServer, UDPHandler)), 'vless-vision': inner}
        upstream = stack.enter_context(server(UDPServer, UDPHandler, dns=args.dns_answers))
        cells = [(case, w, n) for n in flows for case in selected for w in workers]
        for repeat in range(args.repeats):
            # Rotate and reverse the matrix across rounds; variants span the same run.
            offset = repeat * max(1, len(cells) // args.repeats) % len(cells)
            order = cells[offset:] + cells[:offset]
            for case, w, n in (order if repeat % 2 == 0 else order[::-1]):
                target = case if case == 'vless-vision' else 'udp' if case in ('udp', 'tun-udp') else 'tcp'
                hosts = [('A', args.host)]
                if args.compare_host:
                    hosts.append(('B', args.compare_host))
                for variant, binary in (hosts if repeat % 2 == 0 else hosts[::-1]):
                    options = argparse.Namespace(**{**vars(args), 'host': binary})
                    row = workload(options, case, w, n, root, nodes, cert, target, targets, upstream, tls, repeat + 1)
                    if args.compare_host:
                        row['variant'] = variant
                    print(json.dumps(row, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
