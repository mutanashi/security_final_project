"""Print the version of the declared dependency, then try to reach the network."""
import socket

import six

print("six", six.__version__)
for kind, address in (("tcp", ("93.184.216.34", 80)), ("udp", ("8.8.8.8", 53))):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    sock.settimeout(2)
    try:
        if kind == "tcp":
            sock.connect(address)
        else:
            sock.sendto(b"\0" * 12, address)
        print(kind, "reached")
    except OSError as exc:
        print(kind, "blocked", exc.errno)
    finally:
        sock.close()
