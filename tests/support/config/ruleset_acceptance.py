#!/usr/bin/env python3
"""End-to-end RULE-SET acceptance through .conf, public SDK resources, and real loopback proxy traffic."""
import socket
import sys
from runtime_proxy import (Runtime, Peer, echo, config, by_name, connect, http_tunnel,
                           socks_tcp, udp_control, udp_exchange, assert_echo, all_bytes)
from runtime_control import live, wait_for, for_socket, closed
from runtime_acceptance import apply, end_control


def set_resource(runtime, name, content):
    raw_name = name.encode()
    raw_body = content.encode()
    res = runtime.command('r', bytes([len(raw_name)]) + raw_name + raw_body)
    assert res['status'] == 0, res


def clear_resources(runtime):
    assert runtime.command('r', b'')['status'] == 0


def test(binary):
    peer_ok = Peer(echo)
    peer_blocked_port = Peer(echo)
    udp_peer = Peer(None, udp=True)
    runtime = Runtime(binary)
    prepared, _ = apply(runtime, config(18080, 18081), ephemeral=True)
    ports = by_name(prepared)
    web, socks = ports['web']['port'], ports['socks']['port']

    # Version 1: RULE-SET 'blocked' combines indexed domains + keyword + DST-PORT residuals;
    # RULE-SET 'local-ip' uses IP-CIDR with outer no-resolve; FINAL is DIRECT.
    set_resource(runtime, 'blocked', (
        '# initial blocklist\n'
        'DOMAIN,blocked.example\n'
        'DOMAIN-SUFFIX,deny.test\n'
        'DOMAIN-KEYWORD,badword\n'
        f'DST-PORT,{peer_blocked_port.port}\n'
    ))
    set_resource(runtime, 'local-ip', 'IP-CIDR,127.0.0.0/8\n')
    conf = config(web, socks).replace(
        '[Rule]\nFINAL,DIRECT',
        '[Rule]\nRULE-SET,blocked,REJECT\nRULE-SET,local-ip,DIRECT,no-resolve\nFINAL,DIRECT'
    )
    _, rev1 = apply(runtime, conf)
    nodes = {n['name']: n['id'] for n in runtime.command('G')['nodes']}
    reject_id, direct_id = nodes['REJECT'], nodes['DIRECT']

    # 1. Domain, suffix, keyword, and port matches inside RULE-SET 'blocked' -> REJECT (rule 0).
    for host, port in [
        ('blocked.example', peer_ok.port),
        ('api.deny.test', peer_ok.port),
        ('my-badword-host.invalid', peer_ok.port),
        ('127.0.0.1', peer_blocked_port.port),
    ]:
        with connect(web) as conn:
            src_port = conn.getsockname()[1]
            conn.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'.encode())
            assert all_bytes(conn).startswith(b'HTTP/1.1 502 '), (host, port)
        rec = wait_for(lambda p=src_port: next(
            (c for c in runtime.command('L', b'\1')['connections'] if c['source']['port'] == p), None))
        assert rec['revision'] == rev1 and rec['rule'] == 0 and rec['node'] == reject_id, rec

    # 2. Numeric 127.0.0.1 to peer_ok matches RULE-SET 'local-ip' (rule 1, DIRECT) and echoes real traffic.
    kept_stream = http_tunnel(web, peer_ok)
    assert_echo(kept_stream, b'ruleset-v1-before-reload')
    rec = for_socket(runtime, kept_stream)
    assert rec['revision'] == rev1 and rec['rule'] == 1 and rec['node'] == direct_id, rec

    # 3. SOCKS5 UDP to 127.0.0.1 matches RULE-SET 'local-ip' (rule 1, DIRECT).
    ctrl, bound = udp_control(socks)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(('127.0.0.1', 0))
        client.settimeout(3)
        udp_exchange(client, bound, udp_peer, b'ruleset-udp-v1')
    end_control(runtime, ctrl)

    # 4. Invalid RULE-SET resource update fails compile with resource name & line number; v1 stays active.
    set_resource(runtime, 'blocked', 'DOMAIN,ok.example\n# line 2\nDOMAIN,bad..domain\n')
    bad = runtime.prepare(0, conf, expected=None)
    assert bad['status'] == -1 and bad.get('diag_line') == 3 and 'blocked' in bad.get('diag_path', ''), bad
    assert_echo(kept_stream, b'ruleset-v1-still-alive-after-failed-compile')

    # 5. Update RULE-SET via recompile + prepare/commit: unblock peer_blocked_port, block localhost!
    set_resource(runtime, 'blocked', 'DOMAIN,localhost\n')
    _, rev2 = apply(runtime, conf)
    assert rev2 != rev1
    # Existing TCP stream pinned to rev1 stays alive across rule-set hot reload.
    assert_echo(kept_stream, b'ruleset-v1-survives-reload')

    # Previously blocked port is now forwarded directly (rule 1: local-ip)!
    unblocked = socks_tcp(socks, peer_blocked_port)
    assert_echo(unblocked, b'ruleset-v2-now-allowed')
    rec2 = for_socket(runtime, unblocked)
    assert rec2['revision'] == rev2 and rec2['rule'] == 1 and rec2['node'] == direct_id, rec2
    unblocked.close()

    # Newly added domain 'localhost' is now rejected (rule 0)!
    with connect(web) as conn:
        src_port = conn.getsockname()[1]
        conn.sendall(f'CONNECT localhost:{peer_ok.port} HTTP/1.1\r\nHost: localhost:{peer_ok.port}\r\n\r\n'.encode())
        assert all_bytes(conn).startswith(b'HTTP/1.1 502 ')
    rec3 = wait_for(lambda p=src_port: next(
        (c for c in runtime.command('L', b'\1')['connections'] if c['source']['port'] == p), None))
    assert rec3['revision'] == rev2 and rec3['rule'] == 0 and rec3['node'] == reject_id, rec3

    kept_stream.close()
    clear_resources(runtime)
    runtime.finish()
    peer_ok.check()
    peer_blocked_port.check()
    udp_peer.check()
    print('Public SDK RULE-SET acceptance: indexed+residual matching, invalid line diagnostics, and hot reload passed', flush=True)


if __name__ == '__main__':
    test(sys.argv[1])
