#!/usr/bin/env python3
"""Same real endpoint via two synthetic domains on independent proxy peers."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def run(client, peer, case):
    secret = 'solaris-fakeip-contract'
    uuid = 'f4ed102a-dead-4ad4-a2e7-397a157fa238'
    method = 'chacha20-ietf-poly1305'
    module, transport = {'ss_native': ('ss', 'native'), 'ss_uot': ('ss', 'uot'),
                         'vless_xudp': ('vless', 'xudp-sing'), 'anytls_uot': ('anytls', 'uot'),
                         'socks5': ('socks5', 'native')}[case]
    stop = threading.Event()
    observations = {}
    with tempfile.TemporaryDirectory(prefix='solaris-fakeip-outbound-') as directory, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alternate, \
            socket.socket() as reservation:
        root = Path(directory)
        reservation.bind(('127.0.0.1', 0))
        origin.bind(('127.0.0.1', 0)); origin.settimeout(.1)
        alternate.bind(('127.0.0.1', 0))
        proxy_port, origin_port = reservation.getsockname()[1], origin.getsockname()[1]
        inbound = {'type': {'ss': 'shadowsocks', 'socks5': 'socks'}.get(module, module),
                   'listen': '127.0.0.1', 'listen_port': proxy_port}
        password, algorithm, certificate = '-', '-', '-'
        if module == 'ss':
            inbound.update(method=method, password=secret)
            password, algorithm = secret, method
        elif module == 'vless':
            inbound['users'] = [{'uuid': uuid}]
            password = uuid
        elif module == 'anytls':
            password = secret
            inbound['users'] = [{'name': 'fakeip', 'password': secret}]
            key, cert = root / 'key.pem', root / 'cert.pem'
            req = root / 'cert.cnf'
            req.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
                           '[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                            '-out', str(cert), '-days', '1', '-config', str(req)], check=True, capture_output=True)
            inbound['tls'] = {'enabled': True, 'certificate_path': str(cert), 'key_path': str(key)}
            certificate = str(cert)
        config = {'log': {'level': 'warn'}, 'inbounds': [inbound], 'outbounds': [{'type': 'direct', 'tag': 'direct'}],
                  'dns': {'servers': [{'type': 'hosts', 'tag': 'fixture',
                                       'predefined': {name: ['127.0.0.1'] for name in ('u07-a.test', 'u07-b.test')}}]},
                  'route': {'default_domain_resolver': 'fixture', 'final': 'direct'}}
        path = root / 'config.json'; path.write_text(json.dumps(config))

        def echo():
            while not stop.is_set():
                try:
                    data, address = origin.recvfrom(4096)
                except socket.timeout:
                    continue
                observations[data[0]] = address
                # The peer reflects the resolved domain with the actual
                # reply port. Restore the synthetic address but keep that port.
                (alternate if data[0] == 4 else origin).sendto(data, address)

        reservation.close()
        thread = threading.Thread(target=echo, daemon=True); thread.start()
        with (root / 'peer.log').open('w+') as log:
            server = subprocess.Popen([peer, 'run', '-c', str(path)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 6
                while server.poll() is None:
                    try:
                        with socket.create_connection(('127.0.0.1', proxy_port), timeout=.15):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError('peer startup')
                        time.sleep(.02)
                result = subprocess.run([client, module, str(proxy_port), password, algorithm,
                                         str(origin_port), str(alternate.getsockname()[1]), str(origin_port),
                                         '7', 'localhost', transport, certificate],
                                        capture_output=True, text=True, timeout=15,
                                        env={**os.environ, 'SOLARIS_TEST_TRACE': '1'})
                if result.returncode:
                    raise RuntimeError(result.stderr)
            except BaseException as error:
                log.seek(0)
                print(log.read(), observations, getattr(error, 'stderr', ''), file=sys.stderr)
                raise
            finally:
                server.terminate(); server.wait(5)
                stop.set(); thread.join(2)
        assert observations.keys() == {0, 1, 2, 4}, observations
        assert observations[0] == observations[2] and observations[1] == observations[4], observations
        assert observations[0] != observations[1], f'ambiguous remote lane: {observations}'


if __name__ == '__main__':
    run(*sys.argv[1:])
