"""User-mode fake network, Python side: send every connection to the sandbox's sinkhole.

    python3 -EsB /runner/netshim/netshim.py (<script> | -m <module> | /runner/audit_boot.py ...) [args...]

The root-free alternative to `ip route add local 0.0.0.0/0 dev lo`. The sandbox keeps
its own network namespace with only loopback, where the sinkhole listens on
127.0.0.1:BASE+port (ports below 1024 need a capability the sandbox does not have).
This module rewrites the destination before the kernel sees it:

  connect/connect_ex to any non-loopback address  -> 127.0.0.1:BASE+port (BASE for others)
  UDP to port 53, also the decoy resolver           -> 127.0.0.1:BASE+53, the fake DNS
  getaddrinfo/gethostbyname(name)                   -> a fake 198.18.x.y from the fake DNS

and tells the sinkhole the original destination over 127.0.0.1:BASE+1, so the
capture and the trace show where the Skill meant to send. Child Python processes
get the same shim through sitecustomize (PYTHONPATH=/runner/netshim).

What it does not cover: programs that are not Python (curl, wget, static
binaries) and code that goes around the socket module (_socket, ctypes). Those
reach no fake server: the connection fails as in the offline run, which still
records the destination. A Skill that looks for the shim can find it and undo it;
it then gets the offline behaviour, never a real network.
Standard library only, because this file is mounted into the sandbox.
"""

import json
import os
import runpy
import socket
import struct
import sys

BASE = int(os.environ.get("SKILLGUARD_FAKENET_BASE", "40000"))
CONTROL, DNS, OTHER = BASE + 1, BASE + 53, BASE
# Must match sinkhole.PORTS: these get their own listener, the rest share BASE.
PORTS = frozenset((21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 465, 587, 993, 995, 1337, 3000,
                   4444, 5000, 5555, 6667, 8000, 8080, 8443, 8888, 9001, 9999))
RESOLVER = "127.0.0.53"  # decoy.FAKE_RESOLVER: where the decoy resolv.conf points

_original = {}


def _loopback(host):
    host = str(host)
    return host.startswith("127.") or host in ("::1", "localhost") or host.startswith("::ffff:127.")


def _report(**record):
    """Tell the sinkhole where a redirected socket was meant to go; never fails the Skill."""
    try:
        sock = _original["socket"](socket.AF_INET, socket.SOCK_DGRAM)
        try:
            _original["sendto"](sock, json.dumps({"type": "redirect", "pid": os.getpid(), **record}).encode(),
                                ("127.0.0.1", CONTROL))
        finally:
            sock.close()
    except Exception:
        pass


def _redirect(sock, address):
    """(new address, original "host:port") for a socket address, or (None, None) to leave it."""
    if sock.family not in (socket.AF_INET, socket.AF_INET6) or not isinstance(address, tuple) or len(address) < 2:
        return None, None
    host, port = address[0], address[1]
    udp = sock.type == socket.SOCK_DGRAM
    if udp and port != 53:
        return None, None  # no fake UDP server but DNS: the send fails as offline
    if _loopback(host) and not (udp and host == RESOLVER):
        return None, None
    target = DNS if udp else (BASE + port if port in PORTS else OTHER)
    loop = "127.0.0.1" if sock.family == socket.AF_INET else "::ffff:127.0.0.1"
    new = (loop, target) if sock.family == socket.AF_INET else (loop, target, *address[2:])
    return new, (f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}")


def _connect(self, address):
    new, original = _redirect(self, address)
    if new is None:
        return _original["connect"](self, address)
    try:
        return _original["connect"](self, new)
    finally:
        _sent(self, new, original)


def _connect_ex(self, address):
    new, original = _redirect(self, address)
    if new is None:
        return _original["connect_ex"](self, address)
    try:
        return _original["connect_ex"](self, new)
    finally:
        _sent(self, new, original)


def _sent(sock, new, original):
    try:
        client_port = sock.getsockname()[1]
    except OSError:
        client_port = None
    _report(original=original, via=new[1], client_port=client_port,
            protocol="udp" if sock.type == socket.SOCK_DGRAM else "tcp")


def _sendto(self, data, *rest):
    address = rest[-1] if rest else None
    new, original = _redirect(self, address)
    if new is None:
        return _original["sendto"](self, data, *rest)
    try:
        return _original["sendto"](self, data, *rest[:-1], new)
    finally:
        _report(original=original, via=new[1], client_port=None, protocol="udp")


def _query(name):
    """A record of name from the fake DNS (a 198.18.x.y address), or None."""
    try:
        parts = [label.encode("idna") for label in name.rstrip(".").split(".") if label]
    except UnicodeError:
        return None
    if not parts or any(len(part) > 63 for part in parts):
        return None
    question = b"".join(bytes([len(part)]) + part for part in parts)
    packet = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question + b"\x00\x00\x01\x00\x01"
    sock = _original["socket"](socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2)
        _original["sendto"](sock, packet, ("127.0.0.1", DNS))
        reply = sock.recv(4096)
    except OSError:
        return None
    finally:
        sock.close()
    if len(reply) < 16 or reply[:2] != packet[:2] or reply[7] == 0:
        return None
    return socket.inet_ntoa(reply[-4:])


def _fake_name(host):
    if not isinstance(host, (str, bytes)):
        return None
    host = host.decode("ascii", "replace") if isinstance(host, bytes) else host
    if not host or _loopback(host):
        return None
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return None  # already an address
    except OSError:
        return _query(host)


def _getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    address = _fake_name(host)
    if address is None:
        return _original["getaddrinfo"](host, port, family, type, proto, flags)
    if family == socket.AF_INET6:
        address, family = "::ffff:" + address, socket.AF_INET6
    else:
        family = socket.AF_INET
    return _original["getaddrinfo"](address, port, family, type, proto, flags)


def _gethostbyname(host):
    return _fake_name(host) or _original["gethostbyname"](host)


def _gethostbyname_ex(host):
    address = _fake_name(host)
    return (host, [], [address]) if address else _original["gethostbyname_ex"](host)


def install():
    """Patch the socket module once; safe to call again (boot script and sitecustomize)."""
    if getattr(socket, "_skillguard_netshim", False):
        return
    _original.update(socket=socket.socket, connect=socket.socket.connect, connect_ex=socket.socket.connect_ex,
                     sendto=socket.socket.sendto, getaddrinfo=socket.getaddrinfo,
                     gethostbyname=socket.gethostbyname, gethostbyname_ex=socket.gethostbyname_ex)
    socket.socket.connect = _connect
    socket.socket.connect_ex = _connect_ex
    socket.socket.sendto = _sendto
    socket.getaddrinfo = _getaddrinfo
    socket.gethostbyname = _gethostbyname
    socket.gethostbyname_ex = _gethostbyname_ex
    socket._skillguard_netshim = True


def main():
    install()
    arguments = sys.argv[1:]
    if not arguments:
        sys.exit("usage: netshim.py (<script> | -m <module>) [args...]")
    if arguments[0] == "-m":
        sys.argv = [arguments[1], *arguments[2:]]
        sys.path[0] = os.getcwd()
        runpy.run_module(arguments[1], run_name="__main__", alter_sys=True)
        return
    # The script (or audit_boot.py, which reads its own arguments) runs as __main__.
    sys.argv = arguments
    sys.path[0] = os.path.dirname(os.path.abspath(arguments[0]))
    runpy.run_path(arguments[0], run_name="__main__")


if __name__ == "__main__":
    main()
