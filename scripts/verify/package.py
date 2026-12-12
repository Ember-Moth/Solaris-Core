#!/usr/bin/env python3
"""Check the libraries of an installed release package.

Every library is stripped of debug information (a shared ELF library also of
its static symbol table), none needs libc++_shared.so, a shared library
exports exactly the public API, and a static library is one prelinked object
whose defined globals are exactly the public API. Windows packages are not
checked: their debug information would live in PDB files, which are not built.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

STAB = re.compile(r"^\S*\s+-\s+[0-9a-f]{2}\s+[0-9a-f]{4}\s+\S+", re.M)


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def defined_globals(nm, library, apple, dynamic):
    flags = ["-gU"] if apple else ["-D" if dynamic else "-g", "--defined-only"]
    names = set()
    for line in run(nm, *flags, str(library)).splitlines():
        fields = line.split()
        if len(fields) == 3:  # skips archive member headers
            name = fields[2].split("@")[0]
            names.add(name.removeprefix("_") if apple else name)
    return names


def check(library, tools, apple, expected):
    problems = []
    static = library.suffix == ".a"
    if apple:
        if re.search(r"\b__z?debug_", run(tools["OBJDUMP"], "-h", str(library))):
            problems.append("DWARF sections")
        if STAB.search(run(tools["NM"], "-a", str(library))):
            problems.append("debug map (stab) symbols")
    else:
        sections = set(re.findall(r"\]\s+(\S+)", run(tools["READELF"], "-S", "-W", str(library))))
        if any(name.startswith((".debug", ".zdebug")) for name in sections):
            problems.append("debug sections")
        if not static and ".symtab" in sections:
            problems.append("a static symbol table")
        if not static and "libc++_shared.so" in run(tools["READELF"], "-d", str(library)):
            problems.append("a libc++_shared.so dependency")
    if static:
        members = [name for name in run(tools["AR"], "t", str(library)).splitlines()
                   if name and not name.startswith("__.SYMDEF")]
        if len(members) != 1:
            problems.append(f"{len(members)} archive members instead of one prelinked object")
    actual = defined_globals(tools["NM"], library, apple, dynamic=not static)
    if actual != expected:
        problems.append(f"globals missing={sorted(expected - actual)} unexpected={sorted(actual - expected)[:50]}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True, help="the configured build tree")
    parser.add_argument("--prefix", required=True, help="the installed package")
    args = parser.parse_args()
    if sys.platform == "win32":
        print("Windows package: not checked")
        return
    build, prefix = Path(args.build), Path(args.prefix)
    tools = {"AR": "ar", "NM": "nm", "OBJDUMP": "objdump", "READELF": "readelf"}
    for line in (build / "CMakeCache.txt").read_text().splitlines():
        match = re.match(r"CMAKE_(AR|NM|OBJDUMP|READELF):FILEPATH=(.+)$", line)
        if match and not match.group(2).endswith("NOTFOUND"):
            tools[match.group(1)] = match.group(2)
    expected = set((build / "generated/exports.txt").read_text().split())
    apple = sys.platform == "darwin"
    libraries = sorted(path for path in (prefix / "lib").iterdir()
                       if path.is_file() and not path.is_symlink() and path.suffix in {".a", ".so", ".dylib"})
    if not libraries:
        raise SystemExit(f"no library installed in {prefix / 'lib'}")
    failed = False
    for library in libraries:
        problems = check(library, tools, apple, expected)
        print(f"{library.name}: " + ("; ".join(problems) if problems else f"ok, {len(expected)} public globals"))
        failed = failed or bool(problems)
    if failed:
        raise SystemExit("package check failed")


if __name__ == "__main__":
    main()
