#!/usr/bin/env python3
"""Convert tun_real.py JSONL to median/min/max CSV; retain counts of failed cells."""
import collections
import csv
import json
import statistics
import sys

KEYS = ('stack', 'mtu', 'veth_mtu', 'direction', 'flows', 'variant', 'pending_byte_limit', 'loss_probe', 'drop_first')
METRICS = ('mib_s', 'cpu_ms_per_mib', 'engine_peak_mib', 'rss_mib', 'stall_ms', 'idle_voluntary_switches_per_s')
STATS = (statistics.median, min, max)


def summarize(source, target):
    cells = collections.defaultdict(list)
    for line in source:
        row = json.loads(line)
        cells[(row.get('label', ''), *(row[key] for key in KEYS))].append(row)
    labeled = any(key[0] for key in cells)
    writer = csv.writer(target)
    headings = ['label', *KEYS] if labeled else KEYS
    writer.writerow([*headings, 'ok', 'failed', *(f'{key}_{fn.__name__}' for key in METRICS for fn in STATS)])
    for key, rows in sorted(cells.items()):
        if len({row['repeat'] for row in rows}) != len(rows):
            raise ValueError(f'duplicate repeat in {key}; summarize separate passes separately')
        valid = [row for row in rows if 'error' not in row]
        metrics = []
        for name in METRICS:
            samples = [row[name] for row in valid if name in row]
            metrics.extend(f'{fn(samples):.3f}' if samples else '' for fn in STATS)
        writer.writerow([*(key if labeled else key[1:]), len(valid), len(rows) - len(valid), *metrics])


if __name__ == '__main__':
    summarize(sys.stdin, sys.stdout)
