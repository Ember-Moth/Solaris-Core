#!/usr/bin/env python3
"""Verify fixed nghttp2 library inputs and generate a complete private namespace."""
import argparse
import hashlib
import json
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--project', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    expected = json.loads((args.project / 'third_party/nghttp2/manifest.json').read_text())
    paths = sorted(p for p in (args.source / 'lib').rglob('*') if p.is_file() and p.suffix in ('.c', '.h'))
    digest = hashlib.sha256()
    identifiers = {'huff_sym_table', 'huff_decode_table'}
    macros = set()
    for path in paths:
        content = path.read_bytes()
        digest.update(path.relative_to(args.source).as_posix().encode() + b'\0' + content + b'\0')
        text = content.decode()
        identifiers.update(re.findall(r'\b(?:nghttp2|sfparse)_[A-Za-z0-9_]+\b', text))
        macros.update(re.findall(r'^[ \t]*#[ \t]*define[ \t]+((?:nghttp2|sfparse)_[A-Za-z0-9_]+)', text, re.M))
    # A name that is only a preprocessor macro has no linker symbol; renaming it
    # would just be redefined (with a warning) by its own header.
    identifiers -= macros
    if len(paths) != expected['source_count'] or digest.hexdigest() != expected['library_sha256']:
        raise SystemExit('nghttp2 library source mismatch')
    if hashlib.sha256((args.source / 'COPYING').read_bytes()).hexdigest() != expected['license_sha256']:
        raise SystemExit('nghttp2 license mismatch')
    version = (args.source / 'lib/includes/nghttp2/nghttp2ver.h').read_text()
    if '#define NGHTTP2_VERSION "' + expected['version'] + '"' not in version:
        raise SystemExit('nghttp2 version mismatch')
    lines = ['/* Generated from checksum-verified nghttp2 ' + expected['version'] + '. */',
             '#ifndef SOLARIS_NGHTTP2_SYMBOLS_H', '#define SOLARIS_NGHTTP2_SYMBOLS_H',
             # nghttp2.h still declares its deprecated ssize_t callbacks. Upstream supplies
             # ssize_t from its own generated config, which this build does not use. MSVC has
             # no ssize_t, so define it with the same guards libuv's uv/win.h uses.
             '#if defined(_MSC_VER) && !defined(_SSIZE_T_) && !defined(_SSIZE_T_DEFINED)',
             '#include <stdint.h>', 'typedef intptr_t ssize_t;',
             '#define _SSIZE_T_', '#define _SSIZE_T_DEFINED', '#endif']
    for name in sorted(identifiers):
        suffix = name.removeprefix('nghttp2_')
        lines.append('#define ' + name + ' solaris_private_nghttp2_' + suffix)
    lines.append('#endif')
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.output / 'solaris_nghttp2_symbols.h'
    content = '\n'.join(lines) + '\n'
    if not target.exists() or target.read_text() != content:
        target.write_text(content)
    evidence = dict(expected, symbols_sha256=hashlib.sha256(content.encode()).hexdigest(), identifiers=len(identifiers))
    (args.output / 'nghttp2-evidence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('Verified private nghttp2 ' + expected['version'] + ' (' + str(len(identifiers)) + ' identifiers)')


if __name__ == '__main__':
    main()
