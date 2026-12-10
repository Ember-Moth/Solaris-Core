"""SOCKS5 UDP relay that gives a reference peer one loopback socket per family."""
import ipaddress
import select
import socket
import struct
import threading

from loopback import xray_freedom

HOSTS = {socket.AF_INET: "127.0.0.1", socket.AF_INET6: "::1"}


def _exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise EOFError("SOCKS5 control connection closed")
        data += part
    return data


def _address(atyp, read):
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, read(4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, read(16))
    elif atyp == 3:
        host = read(read(1)[0]).decode()
    else:
        raise AssertionError(f"SOCKS5 address type {atyp}")
    return host, struct.unpack("!H", read(2))[0]


def _datagram(packet):
    if packet[:3] != b"\0\0\0":
        raise AssertionError("fragmented or malformed SOCKS5 datagram")
    offset = 4

    def read(n):
        nonlocal offset
        offset += n
        if offset > len(packet):
            raise AssertionError("truncated SOCKS5 datagram")
        return packet[offset - n:offset]

    host, port = _address(packet[3], read)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:  # a name: resolve to IPv4, as the fixtures' freedom (UseIPv4) would
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    if not ip.is_loopback:
        raise AssertionError(f"relay only forwards to loopback, got {host}")
    return ip, port, packet[offset:]


class UdpRelay:
    """Loopback SOCKS5 UDP ASSOCIATE server for Xray's mixed-family XUDP sessions.

    Xray sends a whole XUDP session through one outbound socket. Through
    freedom, a session that reaches both 127.0.0.1 and ::1 needs a dual-stack
    [::]:0 socket, and Darwin picks that port without consulting IPv4 binds, so
    another process may own the same IPv4 port and receive the echo's reply.
    Routed here instead, Xray binds only 127.0.0.1 (sendThrough) and this relay
    forwards through an AF_INET and a V6ONLY AF_INET6 socket, whose port choice
    checks their own family. Replies carry their numeric source (RFC 1928), so
    the peer still reports each family's real reply address.
    """

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.failures = []
        self.mixed = []  # one entry per association that relayed both families
        self.threads = [threading.Thread(target=self._accept, daemon=True)]
        self.threads[0].start()

    def xray_routes(self, freedom, mixed_port):
        """Return Xray (outbounds, routing rules) for a fixture with mixed-family sessions.

        A session whose first destination is UDP mixed_port goes through this
        relay; every other session keeps freedom, pinned by xray_freedom.
        """
        direct, ipv6_rule = xray_freedom(freedom)
        relayed = {"tag": "mixed-family", "protocol": "socks", "sendThrough": "127.0.0.1",
                   "settings": {"address": "127.0.0.1", "port": self.port}}
        rule = {"type": "field", "network": "udp", "port": str(mixed_port), "outboundTag": relayed["tag"]}
        return direct + [relayed], [rule, ipv6_rule]

    def check(self):
        if self.failures or not self.mixed:
            raise AssertionError(f"mixed-family relay: failures={self.failures}, mixed sessions={len(self.mixed)}")
        print(f"mixed-family relay: {len(self.mixed)} XUDP sessions forwarded IPv4 and IPv6 through one Xray session")

    def close(self):
        self.stop.set()
        self.listener.close()
        for thread in self.threads:
            thread.join(timeout=1)

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._associate, args=(conn,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def _associate(self, control):
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        egress, families, client = {}, set(), None
        try:
            control.settimeout(5)
            methods = _exact(control, 2)[1]
            if 0 not in _exact(control, methods):
                raise AssertionError("SOCKS5 client did not offer no-auth")
            control.sendall(b"\5\0")
            version, command, _, atyp = _exact(control, 4)
            _address(atyp, lambda n: _exact(control, n))
            if version != 5 or command != 3:
                control.sendall(b"\5\7\0\1" + bytes(6))
                raise AssertionError(f"relay supports UDP ASSOCIATE only, got command {command}")
            relay.bind(("127.0.0.1", 0))
            for family, host in HOSTS.items():
                sock = egress[family] = socket.socket(family, socket.SOCK_DGRAM)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((host, 0))
            control.sendall(b"\5\0\0\1" + socket.inet_aton("127.0.0.1") + struct.pack("!H", relay.getsockname()[1]))
            while not self.stop.is_set():
                for sock in select.select([control, relay, *egress.values()], [], [], 0.1)[0]:
                    if sock is control:
                        if not control.recv(1):
                            return  # Xray ended the association
                    elif sock is relay:
                        packet, client = relay.recvfrom(65535)
                        ip, port, payload = _datagram(packet)
                        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
                        egress[family].sendto(payload, (str(ip), port))
                        if family not in families:
                            families.add(family)
                            if len(families) == 2:
                                self.mixed.append(relay.getsockname()[1])
                    elif client is not None:
                        payload, source = sock.recvfrom(65535)
                        ip = ipaddress.ip_address(source[0])
                        relay.sendto(b"\0\0\0" + (b"\4" if ip.version == 6 else b"\1") + ip.packed +
                                     struct.pack("!H", source[1]) + payload, client)
        except (ConnectionError, EOFError):
            pass
        except Exception as exc:
            self.failures.append(repr(exc))
        finally:
            control.close()
            relay.close()
            for sock in egress.values():
                sock.close()
