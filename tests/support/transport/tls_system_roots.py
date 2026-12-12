#!/usr/bin/env python3
"""Ephemeral CA and loopback TLS server for the operating-system trust contract."""
import argparse
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from child_process import run as run_child


def issue(openssl, root):
    """A CA and a localhost leaf it signed; neither is in any system store."""
    def run(*args):
        subprocess.run([openssl, *args], check=True, capture_output=True, timeout=30)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(root / "ca.key"), "-out", str(root / "ca.pem"),
        "-subj", "/CN=Solaris System Roots Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "leaf.key"),
        "-out", str(root / "leaf.csr"), "-subj", "/CN=localhost")
    (root / "leaf.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                   "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    run("x509", "-req", "-in", str(root / "leaf.csr"), "-CA", str(root / "ca.pem"), "-CAkey", str(root / "ca.key"),
        "-set_serial", "2", "-days", "1", "-extfile", str(root / "leaf.ext"), "-out", str(root / "leaf.pem"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client")
    args = parser.parse_args()
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL CLI is required for ephemeral test certificates")
    stop = threading.Event()
    lock = threading.Lock()
    outcomes = {"verified": 0, "rejected": 0}
    with tempfile.TemporaryDirectory(prefix="solaris-system-roots-") as directory:
        root = Path(directory)
        issue(openssl, root)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(root / "leaf.pem", root / "leaf.key")

        threads = []

        def connection(conn):
            with conn:
                conn.settimeout(10)
                try:
                    secured = context.wrap_socket(conn, server_side=True)
                except (ConnectionError, ssl.SSLError, OSError):
                    with lock:
                        outcomes["rejected"] += 1
                    return
                with lock:
                    outcomes["verified"] += 1
                try:
                    while secured.recv(4096):
                        pass
                except (ConnectionError, ssl.SSLError, OSError):
                    pass  # the client closes without close_notify
                finally:
                    secured.close()

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(0.1)

        def accept():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                thread = threading.Thread(target=connection, args=(conn,), daemon=True)
                threads.append(thread)
                thread.start()

        threading.Thread(target=accept, daemon=True).start()
        try:
            result = run_child([args.client, str(root / "ca.pem"), str(listener.getsockname()[1])],
                               capture_output=True, text=True, timeout=60)
            print(result.stdout, end="")
            if result.returncode:
                raise RuntimeError(f"client failed ({result.returncode}):\n{result.stderr}")
        finally:
            stop.set()
            listener.close()
            for thread in list(threads):
                thread.join(10)
    # PEM-only, PEM joined to the OS store, and the large PEM bundle reached
    # this server. The client asserts each trust outcome itself: it closes as
    # soon as its handshake completes, so the server may see EOF before the
    # client's TLS 1.3 Finished and cannot tell verified from rejected.
    if outcomes["verified"] + outcomes["rejected"] < 3:
        raise AssertionError(f"server saw {outcomes}")
    print(f"Operating-system trust contract passed ({ssl.OPENSSL_VERSION})")


if __name__ == "__main__":
    main()
