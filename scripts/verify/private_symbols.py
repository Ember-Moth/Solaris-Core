#!/usr/bin/env python3
"""Ensure a C dependency archive exposes only its assigned private namespace."""
import argparse
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--nm', required=True)
    parser.add_argument('--prefix', required=True)
    parser.add_argument('archive')
    args = parser.parse_args()
    result = subprocess.run([args.nm, '-g', args.archive], check=True, capture_output=True, text=True)
    symbols = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[-2] in {'T', 'D', 'S', 'B', 'C', 'R'}:
            symbols.add(parts[-1].removeprefix('_'))
    if not symbols:
        raise SystemExit('No defined C globals found in dependency archive')
    # Clang's ASan archive bookkeeping is compiler-generated, not a vendor API.
    # Mach-O emits this with an extra ABI underscore; normalize only this
    # exact compiler symbol so dependency functions still require a prefix.
    instrumentation = 'asan_globals_registered'
    # ASan adds a "__odr_asan_gen_<global>" twin for every instrumented data
    # global (nghttp2's static tables). Judge the wrapped name, so the vendor
    # variable it shadows must still carry the private prefix.
    odr_twin = 'odr_asan_gen_'
    # MSVC and clang-cl emit these UCRT inline definitions into objects that
    # use the printf family. They are runtime symbols, not dependency entry
    # points. Keep the COFF list exact.
    crt_symbols = {'?_OptionsStorage@?1??__local_stdio_printf_options@@9@9',
                   '_local_stdio_printf_options', 'fprintf', 'vfprintf_l',
                   'snprintf', 'sprintf', 'vsnprintf', 'vsnprintf_l',
                   'vsprintf', 'vsprintf_l'} if sys.platform == 'win32' else set()
    # clang-cl gives every string literal a public COMDAT "??_C@" name.
    literal = '??_C@' if sys.platform == 'win32' else None
    def judged(symbol):
        stripped = symbol.lstrip('_')
        return stripped[len(odr_twin):] if stripped.startswith(odr_twin) else symbol
    unexpected = sorted(symbol for symbol in symbols
                        if not judged(symbol).startswith(args.prefix + '_') and symbol.lstrip('_') != instrumentation
                        and symbol not in crt_symbols
                        and not (literal and symbol.startswith(literal)))
    if unexpected:
        raise SystemExit('Unprefixed dependency globals: ' + ', '.join(unexpected))
    count = sum(judged(symbol).startswith(args.prefix + '_') for symbol in symbols)
    print(f'{count} dependency globals use {args.prefix}_')


if __name__ == '__main__':
    main()
