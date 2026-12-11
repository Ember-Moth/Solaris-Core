#!/usr/bin/env python3
"""Summarize one relay.py JSONL pass as CSV (medians and [min,max])."""
import collections
import csv
import json
import statistics
import sys


def main():
    cells = collections.defaultdict(list)
    for line in sys.stdin:
        row = json.loads(line)
        row['cpu_ms_per_mib'] = row['cpu_ms'] * 1048576 / row['bytes']
        cells[row['case'], row['workers'], row['flows'], row.get('variant', '-')].append(row)
    metrics = ['mib_s', 'ops_s', 'p50_us', 'p95_us', 'cpu_ms_per_mib', 'rss_mib', 'engine_peak_mib',
               'alloc_per_mib', 'read_per_mib', 'write_per_mib', 'vector_per_mib',
               'memcpy_bytes_per_byte', 'memmove_bytes_per_byte']
    writer = csv.writer(sys.stdout)
    writer.writerow(['case', 'workers', 'flows', 'variant', 'n',
                     *(f'{metric}_{stat}' for metric in metrics for stat in ('median', 'min', 'max'))])
    for key, rows in sorted(cells.items()):
        if len({row['repeat'] for row in rows}) != len(rows):
            raise ValueError(f'duplicate repeat in {key}; summarize separate passes separately')
        result = [*key, len(rows)]
        for metric in metrics:
            values = [row[metric] for row in rows if metric in row]
            if values:
                result += [f'{fn(values):.3f}' for fn in (statistics.median, min, max)]
            else:
                result += ['', '', '']
        writer.writerow(result)


if __name__ == '__main__':
    main()
