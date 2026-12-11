#!/usr/bin/env python3
"""Prepare and commit a policy that never references the omitted outbound."""
import sys

from runtime_proxy import (Peer, Runtime, all_bytes, assert_echo, by_name, config,
                           connect, echo, http_tunnel)
from runtime_control import mode


def test(binary, target):
    runtime = Runtime(binary)
    peer = Peer(echo)
    prepared = runtime.prepare(1, config(8080, route=target), ephemeral=True)
    port = by_name(prepared)['web']['port']
    revision = runtime.commit(1)['revision']
    if target == 'DIRECT':
        with http_tunnel(port, peer) as conn:
            assert_echo(conn, b'no-reject-needed')
    else:
        mode(runtime, revision, 3, expected=-3)  # SOLARIS_MODE_DIRECT, SOLARIS_ENOTSUP
        with connect(port) as conn:
            authority = f'{peer.host}:{peer.port}'
            conn.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
            assert all_bytes(conn).startswith(b'HTTP/1.1 502 ')
    runtime.finish()


if __name__ == '__main__':
    test(*sys.argv[1:])
