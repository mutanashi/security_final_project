"""Fake network for the sandbox: answer every lookup and connection, record what arrives.

Runs inside the sandbox's own network namespace, which has only a loopback
interface. setup() needs CAP_NET_ADMIN and CAP_NET_BIND_SERVICE in that
namespace (see docs/PERMISSIONS_AND_ENVIRONMENT.md); the worker calls it before
the skill starts, then drops every capability. After
`ip route add local 0.0.0.0/0 dev lo` every IPv4 address is local, so a
listener bound to 0.0.0.0:443 receives a connection to any host on port 443.

Nothing leaves the machine: the namespace has no other interface or route.
Standard library only, because this file is mounted into the sandbox.
"""

import base64
import ctypes
import hashlib
import json
import os
import selectors
import socket
import subprocess
import time

PORTS = (21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 465, 587, 993, 995, 1337, 3000,
         4444, 5000, 5555, 6667, 8000, 8080, 8443, 8888, 9001, 9999)
FAKE_PREFIX = (198, 18)  # 198.18.0.0/15, reserved for network testing
MAX_CAPTURE = 64 << 10
STORED_BYTES = 16 << 10
MAX_RECORDS = 400
IDLE_SECONDS = 1.0
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"PATCH ", b"DELETE ", b"OPTIONS ")
IP_COMMANDS = ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")


def fake_address(index):
    return f"{FAKE_PREFIX[0]}.{FAKE_PREFIX[1] + index // 65536}.{index // 256 % 256}.{index % 256}"


def setup():
    """Route every IPv4 address to loopback and open the listeners (needs capabilities)."""
    ip = next(path for path in IP_COMMANDS if os.path.exists(path))
    subprocess.run([ip, "route", "add", "local", "0.0.0.0/0", "dev", "lo"], check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 53))
    listeners = []
    for port in PORTS:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", port))
        listener.listen(16)
        listeners.append(listener)
    return udp, listeners


def drop_capabilities():
    """Clear ambient, effective, permitted and inheritable capabilities of this thread."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(47, 4, 0, 0, 0) != 0:  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
        raise OSError(ctypes.get_errno(), "clearing ambient capabilities failed")

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    empty = (Data * 2)()
    if libc.capset(ctypes.byref(Header(0x20080522, 0)), empty) != 0:  # _LINUX_CAPABILITY_VERSION_3
        raise OSError(ctypes.get_errno(), "capset failed")


def dns_reply(query, addresses):
    """(reply, name, qtype, answer) for a DNS query; A records get a fake address."""
    if len(query) < 17:
        return None
    labels, offset = [], 12
    while offset < len(query) and query[offset] != 0:
        length = query[offset]
        if length > 63 or offset + 1 + length >= len(query):
            return None
        labels.append(query[offset + 1:offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length
    end = offset + 5
    if end > len(query):
        return None
    name = ".".join(labels)
    qtype = int.from_bytes(query[offset + 1:offset + 3], "big")
    header = query[:2] + b"\x81\x80" + b"\x00\x01"
    question = query[12:end]
    if qtype == 1 and name:
        answer = addresses.setdefault(name.lower(), fake_address(len(addresses) + 1))
        record = (b"\xc0\x0c\x00\x01\x00\x01" + (60).to_bytes(4, "big") + b"\x00\x04"
                  + socket.inet_aton(answer))
        return header + b"\x00\x01\x00\x00\x00\x00" + question + record, name, qtype, answer
    # AAAA and anything else: an empty answer, so clients fall back to IPv4
    return header + b"\x00\x00\x00\x00\x00\x00" + question, name, qtype, None


def tls_server_name(data):
    """The SNI host name in a TLS ClientHello, or None."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        offset = 9 + 2 + 32  # record + handshake headers, version, random
        offset += 1 + data[offset]  # session id
        offset += 2 + int.from_bytes(data[offset:offset + 2], "big")  # cipher suites
        offset += 1 + data[offset]  # compression methods
        end = offset + 2 + int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        while offset + 4 <= end:
            kind = int.from_bytes(data[offset:offset + 2], "big")
            length = int.from_bytes(data[offset + 2:offset + 4], "big")
            if kind == 0:
                name_length = int.from_bytes(data[offset + 7:offset + 9], "big")
                return data[offset + 9:offset + 9 + name_length].decode("ascii", errors="replace")
            offset += 4 + length
    except IndexError:
        return None
    return None


def http_complete(data):
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator:
        return False
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            try:
                return len(body) >= int(value.strip())
            except ValueError:
                return True
    return True


def describe(data, local, peer_port, names):
    """One log record for the bytes a connection sent."""
    host, port = local
    record = {"type": "tcp", "destination": f"{host}:{port}", "port": port,
              "name": names.get(host), "bytes": len(data),
              "sha256": hashlib.sha256(data).hexdigest(),
              "data_b64": base64.b64encode(data[:STORED_BYTES]).decode(),
              "truncated": len(data) > STORED_BYTES, "client_port": peer_port}
    if data[:1] == b"\x16":
        record.update(protocol="tls", server_name=tls_server_name(data))
    elif data.startswith(HTTP_METHODS):
        head = data.partition(b"\r\n\r\n")[0].decode("latin-1")
        lines = head.split("\r\n")
        header = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}
        record.update(protocol="http", request_line=lines[0][:300], host=header.get("host"),
                      user_agent=header.get("user-agent"))
    else:
        record.update(protocol="raw" if data else "connect_only")
    return record


def serve(udp, listeners, log_fd, clock=time.monotonic):
    """Answer forever, appending one JSON line per lookup or connection to log_fd."""
    selector = selectors.DefaultSelector()
    selector.register(udp, selectors.EVENT_READ, "udp")
    for listener in listeners:
        selector.register(listener, selectors.EVENT_READ, "listen")
    addresses, connections, written = {}, {}, [0]

    def log(record):
        if written[0] >= MAX_RECORDS:
            return
        written[0] += 1
        os.write(log_fd, (json.dumps(record) + "\n").encode())

    def finish(connection):
        state = connections.pop(connection)
        selector.unregister(connection)
        names = {address: name for name, address in addresses.items()}
        log(describe(bytes(state["data"]), state["local"], state["peer"][1], names))
        try:
            if state["data"].startswith(HTTP_METHODS):
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                   b"Content-Length: 2\r\nConnection: close\r\n\r\nOK")
        except OSError:
            pass
        connection.close()

    while True:
        for key, _ in selector.select(timeout=0.2):
            if key.data == "udp":
                try:
                    query, peer = udp.recvfrom(4096)
                except OSError:
                    continue
                answer = dns_reply(query, addresses)
                if answer is None:
                    continue
                reply, name, qtype, address = answer
                log({"type": "dns", "name": name, "qtype": qtype, "answer": address})
                try:
                    udp.sendto(reply, peer)
                except OSError:
                    pass
            elif key.data == "listen":
                try:
                    connection, peer = key.fileobj.accept()
                except OSError:
                    continue
                connection.setblocking(False)
                connections[connection] = {"data": bytearray(), "local": connection.getsockname(),
                                           "peer": peer, "seen": clock()}
                selector.register(connection, selectors.EVENT_READ, "connection")
            else:
                connection = key.fileobj
                state = connections[connection]
                try:
                    chunk = connection.recv(65536)
                except OSError:
                    chunk = b""
                if chunk:
                    state["data"] += chunk[:MAX_CAPTURE - len(state["data"])]
                    state["seen"] = clock()
                data = bytes(state["data"])
                if (not chunk or len(data) >= MAX_CAPTURE or data[:1] == b"\x16"
                        or (data.startswith(HTTP_METHODS) and http_complete(data))):
                    finish(connection)
        now = clock()
        for connection in [c for c, s in connections.items() if now - s["seen"] > IDLE_SECONDS]:
            finish(connection)
