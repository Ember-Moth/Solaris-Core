#!/usr/bin/env python3
"""Opt-in Linux real-TUN TCP benchmark; no changes to the caller's network namespace."""
import argparse
import concurrent.futures
import contextlib
import itertools
import json
import os
from pathlib import Path
import random
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

MIB = 1024 * 1024
CHUNK = 256 * 1024
TUN, NEAR, FAR = 'tp-tun', 'tp-near', 'tp-far'
TUN_IP, NEAR_IP, FAR_IP = '198.19.0.1', '10.30.0.1', '10.30.0.2'
STACKS = ('lwip', 'system', 'veth', 'direct')
MTUS = (1500, 9000, 65535)


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=15, **kwargs)


def ip(*argv):
    run(['ip', *map(str, argv)])


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def netns():
    return os.stat('/proc/self/ns/net').st_ino


def isolated(caller):
    require(netns() != caller, 'refusing to configure the caller network namespace')


def send(pipe, value):
    pipe.write(json.dumps(value).encode() + b'\n')
    pipe.flush()


def recv(pipe, timeout=15):
    require(select.select([pipe], [], [], timeout)[0], 'control pipe timed out')
    data = pipe.readline()
    require(data, 'peer exited before reporting a result')
    return json.loads(data)


def expect(pipe, message, timeout=15):
    received = recv(pipe, timeout)
    require(received == message, f'expected {message!r}, got {received!r}')


@contextlib.contextmanager
def process(argv, *, group=False, **kwargs):
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             start_new_session=group, **kwargs)
    try:
        yield child
    finally:
        if group:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
        elif child.poll() is None:
            child.kill()
        child.wait()
        child.stdin.close()
        child.stdout.close()


def launch(role, config, *, new_net=False, group=False):
    # These are internal entry points; the case refuses to configure its parent's ns.
    cmd = ['unshare', '--net', '--'] if new_net else []
    return process(cmd + [sys.executable, '-B', '-c',
                          f'import json, sys; from tun_real import {role}; {role}(json.loads(sys.argv[1]))',
                          json.dumps(config)], group=group, cwd=Path(__file__).resolve().parent)


def open_tun(mtu):
    import fcntl

    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        # TUNSETIFF, IFF_TUN | IFF_NO_PI. Do not negotiate IFF_VNET_HDR/GSO.
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', TUN.encode(), 0x1001))
        ip('link', 'set', 'dev', TUN, 'mtu', mtu, 'up')
        ip('-4', 'addr', 'add', TUN_IP + '/30', 'dev', TUN)
        ip('-4', 'route', 'add', 'default', 'dev', TUN)
        # Only an explicitly TUN-bound client uses the TUN for FAR_IP. Solaris
        # Direct does not bind the source and gets the connected veth route.
        ip('-4', 'rule', 'add', 'priority', 100, 'from', TUN_IP + '/32', 'table', 100)
        ip('-4', 'route', 'add', 'default', 'dev', TUN, 'table', 100)
        # The TUN's replies have FAR_IP as their source (also reachable via veth).
        # Keep the caller namespace/sysctls untouched.
        for dev in ('all', TUN):
            Path(f'/proc/sys/net/ipv4/conf/{dev}/rp_filter').write_text('0\n')
        return fd
    except BaseException:
        os.close(fd)
        raise


def route_device(address, *args):
    result = run(['ip', '-j', '-4', 'route', 'get', address, *args], capture_output=True)
    return json.loads(result.stdout)[0]['dev']


def exact(read, size):
    chunks = bytearray()
    while len(chunks) < size:
        data = read(size - len(chunks))
        require(data, f'EOF with {size - len(chunks)} bytes still expected')
        chunks.extend(data)
    return chunks


def socks5(sock, dest, port):
    sock.sendall(b'\x05\x01\x00')
    require(exact(sock.recv, 2) == b'\x05\x00', 'SOCKS5 no-auth negotiation failed')
    sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(dest) + struct.pack('!H', port))
    reply = exact(sock.recv, 4)
    require(reply[:3] == b'\x05\x00\x00', f'SOCKS5 CONNECT failed: {reply.hex()}')
    length = {1: 4, 4: 16}.get(reply[3])
    if reply[3] == 3:
        length = exact(sock.recv, 1)[0]
    require(length is not None, 'unexpected SOCKS5 address type')
    exact(sock.recv, length + 2)


def transfer(sock, sending, size, ready, start):
    buffer = memoryview(bytes(CHUNK) if sending else bytearray(CHUNK))
    ready.wait()
    start.wait()
    remaining = size
    while remaining:
        chunk = buffer[:min(remaining, CHUNK)]
        if sending:
            sock.sendall(chunk)
            remaining -= len(chunk)
        else:
            n = sock.recv_into(chunk)
            require(n, f'TCP closed with {remaining} bytes still expected')
            remaining -= n
    finished = time.monotonic_ns()
    # Linux tcp_info, first 8 u8 fields followed by rto/ato/snd_mss/rcv_mss.
    mss = struct.unpack_from('=II', sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 24), 16)
    return {'bytes': size, 'finished': finished, 'snd_mss': mss[0], 'rcv_mss': mss[1]}


def bulk(sockets, config, sending):
    start = threading.Event()
    ready = threading.Barrier(len(sockets) + 1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(sockets)) as pool:
        jobs = [pool.submit(transfer, sock, sending, config['bytes_per_flow'], ready, start) for sock in sockets]
        ready.wait()
        send(sys.stdout.buffer, 'READY')
        try:
            expect(sys.stdin.buffer, 'START', config['timeout'] + config.get('idle_seconds', 0))
        finally:
            start.set()
        send(sys.stdout.buffer, [job.result() for job in jobs])
    # No FIN or application acknowledgement in the measured interval. In
    # particular the loss probe sends only one segment before waiting here.
    expect(sys.stdin.buffer, 'FINISH', config['timeout'])
    for sock in sockets:
        sock.shutdown(socket.SHUT_WR)
    for sock in sockets:
        require(not sock.recv(1), 'more TCP bytes than expected')
    send(sys.stdout.buffer, 'CLOSED')


def server(config):
    if 'ns' in config:
        isolated(config['ns'])
        send(sys.stdout.buffer, 'NET')
        expect(sys.stdin.buffer, 'CONFIG')
        ip('link', 'set', 'lo', 'up')
        ip('link', 'set', 'dev', FAR, 'mtu', config['veth_mtu'], 'up')
        ip('-4', 'addr', 'add', FAR_IP + '/30', 'dev', FAR)
    with contextlib.ExitStack() as cleanup:
        listen = cleanup.enter_context(socket.socket())
        listen.settimeout(config['timeout'])
        listen.bind((config['target'], 0))
        listen.listen(config['flows'])
        send(sys.stdout.buffer, listen.getsockname()[1])
        sockets = []
        for _ in range(config['flows']):
            sock, peer = listen.accept()
            sockets.append(cleanup.enter_context(sock))
            sock.settimeout(config['timeout'])
            require(peer[0] == config['expected_peer'], f'unexpected server-side peer {peer[0]}')
        bulk(sockets, config, config['direction'] == 'download')


def client(config):
    target, port, proxy = config['target'], config['server_port'], config.get('proxy_port')
    with contextlib.ExitStack() as cleanup:
        sockets = []
        for _ in range(config['flows']):
            sock = cleanup.enter_context(socket.socket())
            sockets.append(sock)
            sock.settimeout(config['timeout'])
            if config.get('source'):
                sock.bind((config['source'], 0))
            sock.connect(('127.0.0.1', proxy) if proxy else (target, port))
            if proxy:
                socks5(sock, target, port)
        bulk(sockets, config, config['direction'] == 'upload')


def host_frame(host, timeout=20):
    def read(size):
        require(select.select([host.stdout], [], [], timeout)[0], 'SDK host frame timed out')
        return host.stdout.read(size)

    kind, size = struct.unpack('!cI', exact(read, 5))
    require(size <= 65535, f'bad SDK host frame size: {size}')
    return kind, exact(read, size)


def host_command(host, command, response):
    host.stdin.write(command + bytes(4))
    host.stdin.flush()
    kind, payload = host_frame(host)
    require(kind == response, f'SDK host replied {kind!r}, wanted {response!r}')
    return payload


def measure(host):
    user, system, rss, peak, *_ = map(int, host_command(host, b'M', b'M').split(b','))
    return user, system, rss, peak


@contextlib.contextmanager
def sdk_host(config, fd=None):
    env = os.environ.copy()
    env.pop('SOLARIS_BENCH_TUN_FD', None)
    if fd is None:
        listener = 'bw = socks5, 127.0.0.1, 16001'
    else:
        env['SOLARIS_BENCH_TUN_FD'] = str(fd)
        listener = (f"bw = tun, stack={config['stack']}, inet4={TUN_IP}/30, mtu={config['mtu']}, "
                    f"pending-byte-limit={config['pending_byte_limit']}")
    with tempfile.TemporaryDirectory(prefix='solaris-tunperf-') as tmp:
        profile = Path(tmp) / 'bench.conf'
        profile.write_text(f'[General]\nconfig-version=1\nmode=rule\n[Listener]\n{listener}\n[Rule]\nFINAL,DIRECT\n')
        with process([config['host'], '1', str(profile)], env=env, bufsize=0,
                     pass_fds=() if fd is None else (fd,)) as host:
            kind, payload = host_frame(host)
            require(kind == b'L', f'expected listener metadata, not {kind!r}')
            port = int(payload.split(b',')[0])
            require(host_frame(host) == (b'R', b''), 'SDK host failed to start')
            yield host, port
            host_command(host, b'Q', b'Z')
            require(host.wait(timeout=15) == 0, 'SDK host failed to stop')


def tun_counters():
    for line in Path('/proc/net/dev').read_text().splitlines():
        label, _, fields = line.partition(':')
        if label.strip() == TUN:
            values = fields.split()
            return {key: int(values[index]) for index, key in (
                (0, 'rx_bytes'), (1, 'rx_packets'), (3, 'rx_dropped'),
                (8, 'tx_bytes'), (9, 'tx_packets'), (11, 'tx_dropped'))}
    raise RuntimeError(f'{TUN} missing from /proc/net/dev')


def idle_sample(host, duration):
    def read():
        totals = {}
        for task in Path(f'/proc/{host.pid}/task').iterdir():
            status = (task / 'status').read_text().splitlines()
            totals[task.name] = int(next(line.split()[1] for line in status if line.startswith('voluntary_ctxt_switches:')))
        return time.monotonic(), totals

    start, before = read()
    time.sleep(duration)
    stop, after = read()
    require(before.keys() == after.keys(), 'SDK host thread set changed during idle sample')
    return sum(after[tid] - n for tid, n in before.items()) / (stop - start)


@contextlib.contextmanager
def perf_record(host, path):
    profile = subprocess.Popen(['perf', 'record', '-e', 'cpu-clock', '-F', '399', '--call-graph', 'dwarf',
                                '-p', str(host.pid), '-o', path], stdout=sys.stderr)
    try:
        time.sleep(0.25)
        require(profile.poll() is None, 'perf exited before workload (check perf_event permissions)')
        yield
    finally:
        if profile.poll() is None:
            profile.send_signal(signal.SIGINT)
        try:
            status = profile.wait(timeout=15)
        except subprocess.TimeoutExpired:
            profile.kill()
            profile.wait()
            raise
    require(status in (0, 130, -signal.SIGINT) and Path(path).stat().st_size, 'perf did not produce a recording')


def drop_first(port):
    # Netns-local ingress rule: first large IPv4 data packet from the server
    # side wins one token, retransmit proceeds. No handshake/ACK loss.
    run(['nft', '-f', '-'], input=f'''table netdev tunperf {{
        chain input {{
            type filter hook ingress device "{TUN}" priority 0; policy accept;
            ip saddr {FAR_IP} tcp sport {port} ip length > 100 limit rate 1/hour burst 1 packets counter drop
        }}
    }}
    ''', text=True)


def drops():
    data = json.loads(run(['nft', '-j', 'list', 'chain', 'netdev', 'tunperf', 'input'], capture_output=True).stdout)
    return sum(expr['counter']['packets'] for item in data['nftables'] for expr in item.get('rule', {}).get('expr', [])
               if 'counter' in expr)


def drive(config, local, remote, host=None, tun=False):
    expect(local.stdout, 'READY')
    expect(remote.stdout, 'READY')
    idle = idle_sample(host, config['idle_seconds']) if host and config.get('idle_seconds') else None
    if config.get('drop_first'):
        drop_first(config['server_port'])
    sender, receiver = (local, remote) if config['direction'] == 'upload' else (remote, local)
    sample = perf_record(host, config['perf']) if config.get('perf') else contextlib.nullcontext()
    with sample:
        counters = tun_counters() if tun else {}
        before = measure(host) if host else None
        started = time.monotonic_ns()
        send(receiver.stdin, 'START')
        send(sender.stdin, 'START')
        rx = recv(receiver.stdout, config['timeout'])
        after = measure(host) if host else None
        finished = max(row['finished'] for row in rx)
        tx = recv(sender.stdout, config['timeout'])
        tun_after = tun_counters() if tun else {}
    transferred = config['bytes_per_flow'] * config['flows']
    for rows in (rx, tx):
        require([row['bytes'] for row in rows] == [config['bytes_per_flow']] * config['flows'], 'TCP byte count mismatch')
    for peer in (receiver, sender):
        send(peer.stdin, 'FINISH')
    for peer in (receiver, sender):
        expect(peer.stdout, 'CLOSED')
        require(peer.wait(timeout=15) == 0, 'TCP endpoint failed to stop')
    elapsed = (finished - started) / 1e9
    result = {'bytes': transferred, 'seconds': elapsed, 'mib_s': transferred / MIB / elapsed,
              'client_snd_mss': [row['snd_mss'] for row in (tx if sender == local else rx)],
              'client_rcv_mss': [row['rcv_mss'] for row in (tx if sender == local else rx)]}
    if idle is not None:
        result['idle_voluntary_switches_per_s'] = idle
    if host:
        cpu_us = after[0] + after[1] - before[0] - before[1]
        result.update(cpu_ms=cpu_us / 1000, cpu_ms_per_mib=cpu_us / 1000 / (transferred / MIB),
                      engine_peak_mib=after[3] / MIB, rss_mib=after[2] / MIB)
    if tun:
        delta = {f'tun_{key}': tun_after[key] - counters[key] for key in counters}
        # TUN RX = reinjected into Linux; TUN TX = handed to the SDK fd.
        path_bytes = delta['tun_tx_bytes' if config['direction'] == 'upload' else 'tun_rx_bytes']
        require(path_bytes >= transferred, f'data bypassed the TUN: {delta}, expected {transferred} payload bytes')
        result.update(delta)
    if config.get('loss_probe'):
        result['stall_ms'] = elapsed * 1000
        result['injected_drops'] = drops() if config.get('drop_first') else 0
        require(result['injected_drops'] == int(config.get('drop_first', False)), 'expected exactly one injected drop')
    return result


def case(config):
    isolated(config['ns'])
    is_tun = config['stack'] in ('lwip', 'system')
    config['target'] = FAR_IP
    config['expected_peer'] = NEAR_IP
    ip('link', 'set', 'lo', 'up')
    with contextlib.ExitStack() as cleanup:
        remote = cleanup.enter_context(launch('server', {**config, 'ns': netns()}, new_net=True))
        expect(remote.stdout, 'NET')
        ip('link', 'add', NEAR, 'type', 'veth', 'peer', 'name', FAR)
        ip('link', 'set', 'dev', FAR, 'netns', remote.pid)
        ip('link', 'set', 'dev', NEAR, 'mtu', config['veth_mtu'], 'up')
        ip('-4', 'addr', 'add', NEAR_IP + '/30', 'dev', NEAR)
        send(remote.stdin, 'CONFIG')
        config['server_port'] = recv(remote.stdout)
        fd = None
        if is_tun:
            fd = open_tun(config['mtu'])
            cleanup.callback(os.close, fd)
            config['source'] = TUN_IP
            require(route_device(FAR_IP, 'from', TUN_IP) == TUN, 'bound client route does not use TUN')
        require(route_device(FAR_IP) == NEAR, 'Direct egress route does not use veth')
        host = None
        if config['stack'] != 'veth':
            host, port = cleanup.enter_context(sdk_host(config, fd))
            if config['stack'] == 'direct':
                config['proxy_port'] = port
        local = cleanup.enter_context(launch('client', config))
        result = drive(config, local, remote, host, is_tun)
    send(sys.stdout.buffer, result)


def csv_values(value, converter, choices):
    values = tuple(converter(item) for item in value.split(','))
    if not values or any(item not in choices for item in values) or len(set(values)) != len(values):
        raise ValueError(f'expected unique comma-separated values chosen from {choices}')
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', type=Path)
    parser.add_argument('--compare-host', type=Path, help='alternate this SDK build against host per cell (AB/BA)')
    parser.add_argument('--label', help='group a separate pass when concatenating JSONL results')
    parser.add_argument('--stacks', default=','.join(STACKS))
    parser.add_argument('--mtus', default='1500,9000,65535')
    parser.add_argument('--veth-mtu', type=int, default=1500, choices=MTUS, help='held fixed across all cells')
    parser.add_argument('--directions', default='upload,download')
    parser.add_argument('--flows', default='1,8')
    parser.add_argument('--mib', type=int, default=256, help='total fixed MiB per run (split equally across flows)')
    parser.add_argument('--repeats', type=int, default=5)
    parser.add_argument('--timeout', type=int, default=180, help='per transfer in seconds')
    parser.add_argument('--pending-byte-limit', type=int, default=262144)
    parser.add_argument('--perf-dir', type=Path, help='record host cpu-clock call stacks separately from baseline')
    parser.add_argument('--idle-seconds', type=int, default=0, help='sample idle voluntary context switches on established TCP')
    parser.add_argument('--loss-probe', action='store_true', help='single short download segment instead of bulk')
    parser.add_argument('--drop-first', action='store_true', help='requires --loss-probe and nft; drop exactly one segment')
    args = parser.parse_args()
    try:
        stacks = csv_values(args.stacks, str, STACKS)
        mtus = csv_values(args.mtus, int, MTUS)
        directions = csv_values(args.directions, str, ('upload', 'download'))
        flows = csv_values(args.flows, int, (1, 8))
    except ValueError as exc:
        parser.error(str(exc))
    if args.repeats < 1 or args.timeout < 1 or args.mib < 1 or args.idle_seconds < 0:
        parser.error('repeats, timeout and MiB must be positive; idle seconds must be nonnegative')
    if not 65536 <= args.pending_byte_limit <= 16777216:
        parser.error('pending-byte-limit must be in [65536, 16777216]')
    if args.drop_first and not args.loss_probe:
        parser.error('--drop-first requires --loss-probe')
    if args.loss_probe and (stacks != ('lwip',) or directions != ('download',) or flows != (1,)):
        parser.error('--loss-probe requires --stacks lwip --directions download --flows 1')
    if sys.platform != 'linux' or os.geteuid() != 0 or not Path('/dev/net/tun').is_char_device():
        parser.error('run on Linux with root, /dev/net/tun, and network namespace capability')
    for tool in ['ip', 'unshare'] + (['perf'] if args.perf_dir else []) + (['nft'] if args.drop_first else []):
        if not shutil.which(tool):
            parser.error(f'{tool} is required')
    for path in (args.host, args.compare_host):
        if path and not (path.is_file() and os.access(path, os.X_OK)):
            parser.error(f'host must be an executable: {path}')
    if args.perf_dir:
        args.perf_dir = args.perf_dir.resolve()
        args.perf_dir.mkdir(parents=True, exist_ok=True)

    # veth MTU does not vary, so veth and SOCKS5 Direct need only one set of cells.
    cells = [(stack, mtu, direction, count) for stack in stacks for mtu, direction, count in itertools.product(
        mtus if stack in ('lwip', 'system') else (None,), directions, flows)]
    failed = False
    for repeat in range(1, args.repeats + 1):
        order = list(enumerate(cells))
        random.Random(repeat).shuffle(order)
        for index, (stack, mtu, direction, count) in order:
            variants = [('A', args.host)]
            if args.compare_host and stack != 'veth':
                variants.append(('B', args.compare_host))
            if (repeat + index) % 2 == 0:
                variants.reverse()
            for variant, host in variants:
                row = dict(stack=stack, mtu=mtu, veth_mtu=args.veth_mtu, direction=direction, flows=count,
                           repeat=repeat, variant=variant, host=str(host.resolve()) if stack != 'veth' else None,
                           loss_probe=args.loss_probe, drop_first=args.drop_first, pending_byte_limit=args.pending_byte_limit)
                if args.label is not None:
                    row['label'] = args.label
                config = dict(row, ns=netns(), timeout=args.timeout, idle_seconds=args.idle_seconds,
                              bytes_per_flow=1200 if args.loss_probe else args.mib * MIB // count)
                if args.perf_dir and stack != 'veth':
                    config['perf'] = str(args.perf_dir / f'{stack}-{mtu}-{direction}-{count}-{repeat}-{variant}.data')
                    row['perf'] = config['perf']
                print(f'{stack} mtu={mtu} {direction} flows={count} repeat={repeat} variant={variant}', file=sys.stderr)
                with launch('case', config, new_net=True, group=True) as child:
                    try:
                        # A separate session lets interruption kill the whole namespace process tree.
                        result = recv(child.stdout, 2 * args.timeout + args.idle_seconds + 90)
                        require(child.wait(timeout=15) == 0, 'namespace worker failed')
                        row.update(result)
                    except (RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
                        row['error'] = str(exc)
                        failed = True
                print(json.dumps(row, sort_keys=True), flush=True)
    return int(failed)


if __name__ == '__main__':
    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    sys.exit(main())
