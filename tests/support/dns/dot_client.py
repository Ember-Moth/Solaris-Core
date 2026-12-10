#!/usr/bin/env python3
"""Independent loopback DNS-over-TLS peers for the pooled C DoT client contract.

Every scenario runs the C binary against a fresh OpenSSL-backed Python peer that
records the wire from its side (handshakes, upstream IDs, outstanding queries,
close times), so the pool's claims are checked by an implementation that shares
no code with Solaris.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dot
from exchange import Peer, frame

OK, EINVAL, ENOMEM, ENOTSUP, ECLOSED, ETIMEDOUT, EIO, ECANCELLED = 0, -1, -2, -3, -5, -6, -8, -9
EAGAIN, EACCESS, EMSGSIZE, ENETWORK_CHANGED = -11, -13, -14, -15
CALLER_ID = 0x7777


def parse_query(data):
    ident = struct.unpack('!H', data[:2])[0]
    offset, labels = 12, []
    while data[offset]:
        labels.append(data[offset + 1:offset + 1 + data[offset]])
        offset += data[offset] + 1
    assert labels[0][:1] == b'q' and data[2] & 0x80 == 0 and len(data) == offset + 5
    return ident, int(labels[0][1:]), data[12:offset + 5]


def answer(ident, number, question, truncated=False):
    head = struct.pack('!6H', ident, 0x8380 if truncated else 0x8180, 1, 0 if truncated else 1, 0, 0)
    record = b'' if truncated else b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([10, 0, number >> 8, number & 255])
    return head + question + record


class PoolPeer(dot.TLSPeer):
    """A DoT server that behaves per mode and keeps a per-connection ledger."""
    def __init__(self, family, mode, context, handshake_delay=0):
        super().__init__(family, mode, context, handshake_delay)
        self.connections = []

    def serve(self, conn):
        record = {'index': len(self.connections), 'ids': [], 'numbers': [], 'outstanding': 0, 'max': 0,
                  'eof': None, 'replied': None, 'writes': 0}
        self.connections.append(record)
        conn.settimeout(0.02)
        buffer, held, due = bytearray(), [], []
        while not self.stop.is_set():
            now = time.monotonic()
            for item in [item for item in due if item[0] <= now]:
                due.remove(item)
                self.send(conn, record, b''.join(item[1]), len(item[1]))
            try:
                data = conn.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                continue
            except OSError:
                data = b''
            if not data:
                record['eof'] = time.monotonic()
                return
            buffer.extend(data)
            while len(buffer) >= 2:
                size, = struct.unpack('!H', buffer[:2])
                if len(buffer) < 2 + size:
                    break
                query = bytes(buffer[2:2 + size])
                del buffer[:2 + size]
                if self.handle(conn, record, query, held, due):
                    return

    def send(self, conn, record, payload, count=1, chunks=None):
        if chunks:
            for part in (payload[:1], payload[1:2], *[payload[i:i + 3] for i in range(2, len(payload), 3)]):
                conn.sendall(part)
                time.sleep(0.001)
        else:
            conn.sendall(payload)
        record['writes'] += 1
        record['outstanding'] -= count
        record['replied'] = time.monotonic()

    def handle(self, conn, record, query, held, due):
        """Returns True when this side closed the connection."""
        ident, number, question = parse_query(query)
        record['ids'].append(ident); record['numbers'].append(number)
        record['outstanding'] += 1; record['max'] = max(record['max'], record['outstanding'])
        mode, first = self.mode, record['index'] == 0
        reply = frame(answer(ident, number, question))
        if mode in ('echo', 'idle', 'fail', 'alpn_none', 'alpn_mismatch', 'numeric'):
            self.send(conn, record, reply)
        elif mode == 'split':
            self.send(conn, record, reply, chunks=True)
        elif mode == 'tc':
            self.send(conn, record, frame(answer(ident, number, question, truncated=True)))
        elif mode == 'ooo':
            held.append(reply)
            if len(held) == 6:
                for payload in reversed(held):
                    self.send(conn, record, payload)
                held.clear()
        elif mode == 'coalesced':
            held.append(reply)
            if len(held) == 4:
                self.send(conn, record, b''.join(reversed(held)), count=4)
                held.clear()
        elif mode == 'hold':  # everything is answered 0.7 s after the fourth query arrived
            held.append(reply)
            if len(held) == 4:
                due.append((time.monotonic() + 0.7, list(held)))
        elif mode == 'late':  # 1xx answers arrive 0.4 s late; 2xx are never answered
            if number >= 200:
                return False
            if number >= 100:
                due.append((time.monotonic() + 0.4, [reply]))
            else:
                self.send(conn, record, reply)
        elif mode == 'silent':
            return False
        elif mode == 'drop':  # answers once, then vanishes without close_notify
            self.send(conn, record, reply)
            if first:
                conn.close()
                record['eof'] = time.monotonic()
                return True
        elif mode == 'mid_frame':
            if first:
                conn.sendall(reply[:len(reply) // 2])
                conn.close()
                return True
            self.send(conn, record, reply)
        elif mode in ('malformed', 'oversize'):
            if first:
                conn.sendall(b'\x00\x08' if mode == 'malformed' else struct.pack('!H', 513))
                return False
            self.send(conn, record, reply)
        elif mode == 'unrelated' and len(record['numbers']) > 1:
            self.send(conn, record, reply)
        elif mode == 'unrelated':
            wrong_id = bytearray(answer(ident ^ 0x4000, number, question))
            not_a_response = bytearray(answer(ident, number, question)); not_a_response[2] &= 0x7f
            other_question = bytearray(answer(ident, number, question)); other_question[13] = ord('x')  # question names compare case-insensitively
            conn.sendall(frame(bytes(wrong_id)) + frame(bytes(not_a_response)) + frame(bytes(other_question)))
            self.send(conn, record, reply)
            conn.sendall(reply)  # a duplicate of the answer that was already delivered
        else:
            raise AssertionError(mode)
        return False


class PlainPeer(Peer):
    """A TCP peer that does not speak TLS and answers anything with a DNS-looking frame."""
    def __init__(self, family, mode):
        super().__init__(family, mode)
        self.first = []

    def handle_tcp(self, connection):
        try:
            with connection:
                connection.settimeout(1)
                self.first.append(connection.recv(4096))
                connection.sendall(frame(bytes(12)))
                time.sleep(0.05)
        except OSError:
            pass


def by_index(items, key='i'):
    return {item[key]: item for item in items}


def run(binary, family, name, mode, servers, trusted, other, handshake_delay=0, fail_at=None, check=None):
    peer = PlainPeer(family, mode) if mode == 'plaintext' else \
        PoolPeer(family, mode, servers['h2' if mode == 'alpn_mismatch' else 'none' if mode == 'alpn_none' else 'dot'], handshake_delay)
    with peer:
        command = [str(binary), peer.host, str(peer.port), name, str(trusted), str(other)]
        if fail_at is not None:
            command.append(str(fail_at))
        completed = subprocess.run(command, capture_output=True, text=True, timeout=40)
        assert completed.returncode == 0, (family, name, completed.returncode, completed.stdout, completed.stderr)
        result = json.loads(completed.stdout)
        assert result['thread_status'] == -12, result  # create is owner-thread only
        slots, clients = by_index(result['slots']), by_index(result['clients'])
        for slot in slots.values():
            assert slot['callbacks'] == (1 if slot['start'] == OK else 0), (name, slot)
        for client in clients.values():
            assert client['closes'] == 1, (name, client)
        if fail_at is None:
            assert result['allocation_failures'] == 0, result
        if check:
            check(result, slots, clients, peer)
    assert not peer.errors, (name, peer.errors)
    return result


def statuses(slots, *expected):
    assert [slots[i]['status'] for i in range(len(expected))] == list(expected), slots


def handshakes(peer):
    return len(peer.negotiated)


def basic(r, s, c, peer):
    statuses(s, OK, OK, OK)
    assert [s[i]['attempts'] for i in range(3)] == [1, 1, 1]
    assert [(s[i]['new'], s[i]['reused']) for i in range(3)] == [(1, 0), (0, 1), (0, 1)]
    assert (c[0]['opened'], c[0]['reuses'], c[0]['queries'], c[0]['abandoned'], c[0]['discarded'], c[0]['failures']) == (1, 2, 3, 0, 0, 0), c
    assert handshakes(peer) == 1 and peer.negotiated == ['dot'] and r['policy_calls'] == 1
    record, = peer.connections
    assert record['numbers'] == [1, 2, 3] and len(set(record['ids'])) == 3, record
    assert all(s[i]['alpn'] == 3 for i in range(3))


def pipeline(r, s, c, peer):
    statuses(s, *[OK] * 6)
    record, = peer.connections
    assert record['max'] == 6 and sorted(record['numbers']) == [1, 2, 3, 4, 5, 6] and len(set(record['ids'])) == 6, record
    assert (c[0]['opened'], c[0]['reuses']) == (1, 0) and handshakes(peer) == 1
    orders = [s[i]['order'] for i in range(6)]
    assert orders == sorted(orders, reverse=True), orders  # answered 6..1, delivered in that order


def pipe1(r, s, c, peer):
    statuses(s, *[OK] * 4)
    record, = peer.connections
    assert record['max'] == 1 and record['numbers'] == [1, 2, 3, 4] and c[0]['opened'] == 1, (record, c)


def cancel_one(r, s, c, peer):
    statuses(s, OK, ECANCELLED, OK, OK)
    record, = peer.connections
    assert record['numbers'] == [1, 2, 3, 4] and (c[0]['abandoned'], c[0]['discarded'], c[0]['opened']) == (1, 1, 1), (record, c)


def cancel_waiting(r, s, c, peer):
    statuses(s, ECANCELLED, OK)
    record, = peer.connections
    assert record['numbers'] == [2] and (c[0]['abandoned'], c[0]['discarded']) == (0, 0), (record, c)


def late(r, s, c, peer):
    statuses(s, ETIMEDOUT, OK, OK)
    assert s[0]['duration_ns'] >= 150_000_000 and s[2]['reused'] == 1 and s[2]['new'] == 0, s
    assert (c[0]['abandoned'], c[0]['discarded'], c[0]['opened']) == (1, 1, 1), c
    record, = peer.connections
    assert record['numbers'] == [100, 1, 2], record


def deadline(r, s, c, peer):
    statuses(s, ETIMEDOUT, OK, OK)
    assert 150_000_000 <= s[0]['duration_ns'] <= 1_500_000_000, s[0]
    assert (c[0]['abandoned'], c[0]['opened'], c[0]['discarded']) == (1, 1, 0) and handshakes(peer) == 1, c


def handshake_slow(r, s, c, peer):
    statuses(s, ETIMEDOUT, OK)
    assert 200_000_000 <= s[0]['duration_ns'] <= 450_000_000 and s[1]['attempts'] == 1, s
    assert c[0]['opened'] == 1 and c[0]['failures'] <= 1 and r['policy_calls'] == 2, c  # first setup: timed out or withdrawn


def clamp(r, s, c, peer):
    statuses(s, ETIMEDOUT, OK)
    assert s[1]['attempts'] == 2 and s[1]['new'] == 1, s  # unwritten, deadline left: moved once
    assert (c[0]['opened'], c[0]['failures'], c[0]['retries']) == (1, 1, 1) and r['policy_calls'] == 2, c


def isolation(r, s, c, peer):
    statuses(s, *[OK] * 12)
    assert handshakes(peer) == 6 and r['policy_calls'] == 6 and len(peer.connections) == 6, r
    for i in range(6):
        assert (c[i]['opened'], c[i]['reuses'], c[i]['queries']) == (1, 1, 2), c[i]
        assert (s[i]['new'], s[i]['reused'], s[i + 6]['new'], s[i + 6]['reused']) == (1, 0, 0, 1), (s[i], s[i + 6])
    assert sorted(len(record['numbers']) for record in peer.connections) == [2] * 6
    assert r['key_checks'] >= 36 + 7, r


def netchange(r, s, c, peer):
    statuses(s, OK, OK, OK)
    assert s[2]['order'] < s[0]['order'] and handshakes(peer) == 2 and len(peer.connections) == 2, s
    assert (c[0]['opened'], c[1]['opened']) == (1, 1)
    assert sorted(len(record['numbers']) for record in peer.connections) == [1, 2]


def close_inflight(r, s, c, peer):
    statuses(s, *[ENETWORK_CHANGED] * 3)
    record, = peer.connections
    assert record['numbers'] == [200, 201, 202] and record['eof'] is not None, record  # closed by the client


def close_early(r, s, c, peer):
    statuses(s, ECLOSED, ECLOSED)
    assert peer.tcp_connections == 0 and handshakes(peer) == 0 and r['policy_calls'] == 0, r


def close_connecting(r, s, c, peer):
    statuses(s, EACCESS)
    assert not peer.connections and r['policy_calls'] == 1 and c[0]['opened'] == 0, (r, c)


def retry(r, s, c, peer):
    statuses(s, OK, OK)
    assert s[0]['attempts'] == 1 and s[1]['attempts'] == 2 and s[1]['new'] == 1, s
    assert (c[0]['opened'], c[0]['retries'], r['faults'], r['carrier_opens']) == (2, 1, 1, 2), (r, c)
    assert [record['numbers'] for record in peer.connections] == [[1], [2]], peer.connections


def rejected_setup(status):
    def check(r, s, c, peer):
        statuses(s, status)
        assert s[0]['attempts'] == 1 and c[0]['failures'] == 1 and c[0]['opened'] == 0 and r['policy_calls'] == 1, (s, c)
        assert not peer.connections and peer.handshake_failures >= 1 and handshakes(peer) == 0
    return check


def alpn_none(r, s, c, peer):
    statuses(s, OK)
    assert s[0]['alpn'] == 0 and peer.negotiated == [None], (s, peer.negotiated)


def alpn_mismatch(r, s, c, peer):
    # ALPN is offered, not required: a peer that selects nothing it was offered still serves DNS.
    statuses(s, OK)
    assert s[0]['alpn'] == 0 and peer.negotiated == [None], (s, peer.negotiated)


def plaintext(r, s, c, peer):
    assert s[0]['status'] != OK and r['policy_calls'] == 1 and c[0]['opened'] == 0, (r, s)
    assert peer.first and peer.first[0][:2] == b'\x16\x03', peer.first  # a TLS ClientHello, never a DNS frame


def tc(r, s, c, peer):
    statuses(s, EIO)
    assert (c[0]['opened'], c[0]['failures']) == (1, 0), c  # the connection itself is fine


def unrelated(r, s, c, peer):
    statuses(s, OK, OK)
    assert c[0]['discarded'] == 4 and c[0]['opened'] == 1 and s[1]['reused'] == 1, c  # wrong ID, query form, wrong question, duplicate


def coalesced(r, s, c, peer):
    statuses(s, *[OK] * 4)
    record, = peer.connections
    assert record['max'] == 4 and record['writes'] == 1, record


def mid_frame(r, s, c, peer):
    statuses(s, EIO, OK)
    assert s[1]['attempts'] == 1 and s[1]['new'] == 1 and c[0]['opened'] == 2 and handshakes(peer) == 2, (s, c)


def drop(r, s, c, peer):
    statuses(s, OK, OK)
    assert s[1]['attempts'] == 1 and s[1]['new'] == 1 and c[0]['opened'] == 2 and handshakes(peer) == 2, (s, c)


def malformed(r, s, c, peer):
    statuses(s, EINVAL, OK)  # only the in-flight query fails; the unwritten one moves once
    assert s[1]['attempts'] == 2 and c[0]['retries'] == 1 and c[0]['opened'] == 2, (s, c)
    assert [record['numbers'] for record in peer.connections] == [[1], [2]]


def oversize(r, s, c, peer):
    statuses(s, EMSGSIZE)


def idle(r, s, c, peer):
    statuses(s, OK, OK)
    assert s[1]['new'] == 1 and (c[0]['opened'], c[0]['idle_closes']) == (2, 1) and handshakes(peer) == 2, (s, c)
    first = peer.connections[0]
    assert 0.1 <= first['eof'] - first['replied'] <= 0.6, first  # the client closed the idle connection


def queue_limit(r, s, c, peer):
    assert (s[0]['status'], s[1]['status'], s[2]['start']) == (OK, OK, EAGAIN) and c[0]['queries'] == 2, (s, c)


def retire_drain(r, s, c, peer):
    statuses(s, OK, ETIMEDOUT, ETIMEDOUT, OK)
    assert s[3]['new'] == 1 and (c[0]['opened'], c[0]['retired'], c[0]['abandoned'], c[0]['discarded']) == (2, 1, 2, 0), (s, c)
    first, second = peer.connections
    assert first['numbers'] == [100, 200, 201] and second['numbers'] == [1], peer.connections
    assert 0 <= first['eof'] - first['replied'] <= 0.15, first  # closed as soon as it drained, not at client close


def retire_idle(r, s, c, peer):
    statuses(s, ETIMEDOUT, ETIMEDOUT, OK)
    assert s[2]['new'] == 1 and (c[0]['opened'], c[0]['retired'], c[0]['abandoned']) == (2, 1, 2), (s, c)
    first, second = peer.connections
    assert first['numbers'] == [200, 201] and first['eof'] is not None and second['numbers'] == [1], peer.connections


def close_in_callback(r, s, c, peer):
    statuses(s, OK, ENETWORK_CHANGED)
    assert c[0]['closes'] == 1 and peer.connections[0]['eof'] is not None, (s, c)


def start_in_callback(r, s, c, peer):
    statuses(s, OK, OK)
    assert (s[1]['reused'], s[1]['new']) == (1, 0) and c[0]['opened'] == 1 and handshakes(peer) == 1, (s, c)


def close_in_prepare(r, s, c, peer):
    statuses(s, EACCESS)
    assert peer.tcp_connections == 0 and r['policy_calls'] == 1 and c[0]['closes'] == 1 and c[0]['opened'] == 0, (r, s, c)


def rejects(r, s, c, peer):
    assert r['reject_checks'] >= 25 and peer.tcp_connections == 0 and r['policy_calls'] == 0, r


def denied(status):
    def check(r, s, c, peer):
        statuses(s, status)
        assert peer.tcp_connections == 0 and r['policy_calls'] == 1 and c[0]['opened'] == 0, (r, c)
    return check


SCENARIOS = [
    ('basic', 'echo', basic), ('pipeline', 'ooo', pipeline), ('pipe1', 'echo', pipe1), ('cancel_one', 'hold', cancel_one),
    ('cancel_waiting', 'echo', cancel_waiting), ('late', 'late', late), ('deadline', 'late', deadline),
    ('isolation', 'echo', isolation), ('netchange', 'late', netchange), ('close_inflight', 'silent', close_inflight),
    ('close_early', 'echo', close_early), ('retry', 'echo', retry), ('wrong_ca', 'echo', rejected_setup(EACCESS)),
    ('wrong_name', 'echo', rejected_setup(EACCESS)), ('numeric', 'numeric', None), ('alpn_none', 'alpn_none', alpn_none),
    ('alpn_mismatch', 'alpn_mismatch', alpn_mismatch), ('plaintext', 'plaintext', plaintext), ('tc', 'tc', tc),
    ('unrelated', 'unrelated', unrelated), ('split', 'split', None), ('coalesced', 'coalesced', coalesced),
    ('mid_frame', 'mid_frame', mid_frame), ('drop', 'drop', drop), ('malformed', 'malformed', malformed),
    ('oversize', 'oversize', oversize), ('idle', 'idle', idle), ('queue_limit', 'echo', queue_limit),
    ('retire_drain', 'late', retire_drain), ('retire_idle', 'late', retire_idle), ('close_in_callback', 'late', close_in_callback),
    ('close_in_prepare', 'echo', close_in_prepare),
    ('start_in_callback', 'echo', start_in_callback), ('rejects', 'echo', rejects), ('deny', 'echo', denied(EACCESS)), ('network_changed', 'echo', denied(ENETWORK_CHANGED)),
]
DELAYED = [('handshake_slow', 'echo', handshake_slow, 0.6), ('clamp', 'echo', clamp, 0.6),
           ('close_connecting', 'echo', close_connecting, 0.4)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    assert json.loads(subprocess.check_output([str(binary), '--capabilities'], text=True))['tls'], 'DoT contract requires TLS build'
    count = failures = 0
    with tempfile.TemporaryDirectory(prefix='solaris-dns-dot-pool-') as temporary:
        (trusted, key), (other, _) = dot.certificates(Path(temporary))
        servers = {'dot': dot.server_context(trusted, key, ['dot']), 'none': dot.server_context(trusted, key, []),
                   'h2': dot.server_context(trusted, key, ['h2'])}
        for family in (socket.AF_INET, socket.AF_INET6):
            for name, mode, check in SCENARIOS:
                run(binary, family, name, mode, servers, trusted, other, check=check); count += 1
            for name, mode, check, delay in DELAYED:
                run(binary, family, name, mode, servers, trusted, other, handshake_delay=delay, check=check); count += 1
        baseline = run(binary, socket.AF_INET, 'fail', 'fail', servers, trusted, other, fail_at=0)
        total = baseline['calls']
        assert total >= 20, baseline

        def injected(allocation):
            def check(r, s, c, peer):
                for slot in s.values():
                    assert slot['status'] in (OK, ENOMEM, ECANCELLED), (allocation, slot)
                if not r['allocation_failures']:
                    assert [s[i]['status'] for i in range(len(s))] == [OK, ECANCELLED, OK, OK], (allocation, s)
            return run(binary, socket.AF_INET, 'fail', 'fail', servers, trusted, other, fail_at=allocation, check=check)
        with ThreadPoolExecutor(4) as pool:
            for result in pool.map(injected, range(1, total + 4)):
                failures += result['allocation_failures']; count += 1
    assert failures >= total // 2, (failures, total)
    print(f'{count} pooled DNS-over-TLS cases passed: IPv4/IPv6 loopback, reuse/pipelining/framing, cancel/deadline/close, '
          f'CA/name/ALPN/plaintext rejection, retry and {failures} injected allocation failures ({ssl.OPENSSL_VERSION})')


if __name__ == '__main__':
    main()
