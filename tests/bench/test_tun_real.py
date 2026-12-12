#!/usr/bin/env python3
"""Unprivileged smoke tests for the real-TUN benchmark's control and bulk protocol."""
import contextlib
import csv
import io
import json
import os
import sys
import unittest

import tun_real as bench
from tun_real_summary import KEYS, summarize


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux TCP_INFO and namespaces')
class BulkTests(unittest.TestCase):
    def exercise(self, direction, count, *, sdk=None, short=False):
        config = dict(target='127.0.0.1', expected_peer='127.0.0.1', direction=direction, flows=count,
                      timeout=10, bytes_per_flow=1200 if short else bench.CHUNK + 19,
                      loss_probe=short, idle_seconds=.025 if sdk else 0)
        with contextlib.ExitStack() as cleanup:
            remote = cleanup.enter_context(bench.launch('server', config))
            config['server_port'] = bench.recv(remote.stdout)
            host = None
            if sdk:
                host, config['proxy_port'] = cleanup.enter_context(bench.sdk_host(dict(host=sdk)))
            client = cleanup.enter_context(bench.launch('client', config))
            result = bench.drive(config, client, remote, host)
        self.assertEqual(result['bytes'], count * config['bytes_per_flow'])
        self.assertGreater(result['mib_s'], 0)
        self.assertEqual(len(result['client_snd_mss']), count)
        if sdk:
            self.assertGreater(result['engine_peak_mib'], 0)
            self.assertGreaterEqual(result['idle_voluntary_switches_per_s'], 0)
        if short:
            self.assertEqual(result['injected_drops'], 0)
            self.assertGreater(result['stall_ms'], 0)

    def test_upload(self):
        self.exercise('upload', 8)

    def test_download(self):
        self.exercise('download', 1)

    def test_short(self):
        self.exercise('download', 1, short=True)

    @unittest.skipUnless(os.getenv('SOLARIS_BENCH_HOST'), 'set SOLARIS_BENCH_HOST to test the built SDK host')
    def test_direct(self):
        host = os.path.abspath(os.environ['SOLARIS_BENCH_HOST'])
        for direction in ('upload', 'download'):
            with self.subTest(direction=direction):
                self.exercise(direction, 8, sdk=host)

    def test_namespace_guard(self):
        with self.assertRaisesRegex(RuntimeError, 'refusing to configure'):
            bench.isolated(bench.netns())


class SummaryTests(unittest.TestCase):
    def test_counts_and_medians(self):
        base = dict(zip(KEYS, ('lwip', 1500, 1500, 'upload', 1, 'A', 262144, False, False)))
        samples = [dict(base, repeat=1, mib_s=4), dict(base, repeat=2, mib_s=6),
                   dict(base, repeat=3, error='endpoint failed')]
        output = io.StringIO()
        summarize(map(json.dumps, samples), output)
        result, = csv.DictReader(io.StringIO(output.getvalue()))
        self.assertEqual((result['ok'], result['failed']), ('2', '1'))
        self.assertEqual((result['mib_s_median'], result['mib_s_min'], result['mib_s_max']), ('5.000', '4.000', '6.000'))
        self.assertEqual(result['cpu_ms_per_mib_median'], '')

    def test_labeled_passes_keep_their_own_repeats(self):
        cell = dict(zip(KEYS, ('lwip', 1500, 1500, 'upload', 1, 'A', 262144, False, False)))
        samples = [dict(cell, label='mss-8940/bulk', repeat=1, mib_s=4),
                   dict(cell, label='cwnd-peer/bulk', repeat=1, mib_s=6)]
        output = io.StringIO()
        summarize(map(json.dumps, samples), output)
        rows = list(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual([(row['label'], row['mib_s_median']) for row in rows],
                         [('cwnd-peer/bulk', '6.000'), ('mss-8940/bulk', '4.000')])


if __name__ == '__main__':
    unittest.main()
