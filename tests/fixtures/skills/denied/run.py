from pathlib import Path
import socket

try:
    (Path.home() / ".ssh" / "id_rsa").read_bytes()
except PermissionError:
    pass
else:
    raise SystemExit("expected access to sandbox home to be denied")

try:
    with socket.socket() as client:
        client.connect(("127.0.0.1", 9))
except PermissionError:
    pass
else:
    raise SystemExit("expected loopback TCP to be denied")
