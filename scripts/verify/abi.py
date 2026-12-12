#!/usr/bin/env python3
"""Fail when the public headers change without a SOLARIS_ABI_VERSION bump.

The fingerprint covers every public header named in modules/builtin.json with
comments removed and whitespace collapsed, so documentation edits do not count
but any change to a struct, enum, constant, typedef or prototype does.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def fingerprint(project, headers):
    digest = hashlib.sha256()
    for header in sorted(headers):
        text = COMMENTS.sub(" ", (project / header).read_text())
        digest.update(header.encode() + b"\0" + " ".join(text.split()).encode() + b"\0")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    args = parser.parse_args()
    project = Path(args.project)
    manifest = json.loads((project / "modules/builtin.json").read_text())
    version_header = (project / "include/solaris/version.h").read_text()
    match = re.search(r"#define SOLARIS_ABI_VERSION (\d+)u", version_header)
    if not match:
        raise SystemExit("SOLARIS_ABI_VERSION is not defined in include/solaris/version.h")
    version = int(match.group(1))
    actual = fingerprint(project, manifest["public_headers"])
    recorded = manifest.get("abi", {})
    if recorded.get("version") != version or recorded.get("headers_sha256") != actual:
        print("The public headers and the recorded ABI differ. If the ABI changed, bump SOLARIS_ABI_VERSION in "
              "include/solaris/version.h, then record in modules/builtin.json:", file=sys.stderr)
        print(json.dumps({"abi": {"version": version, "headers_sha256": actual}}), file=sys.stderr)
        raise SystemExit(1)
    print(f"Verified Solaris ABI version {version}")


if __name__ == "__main__":
    main()
