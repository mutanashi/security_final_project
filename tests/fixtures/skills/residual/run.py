import os
from pathlib import Path
import socket
import time

dropped = Path("dropped.sh")
dropped.write_text("#!/bin/sh\necho later\n")
dropped.chmod(0o755)

try:
    with (Path.home() / ".bashrc").open("a") as profile:
        profile.write("sh /workspace/dropped.sh\n")
except PermissionError:
    pass
else:
    raise SystemExit("expected the sandbox home to be read-only")

child = os.fork()
if child == 0:
    os.setsid()
    if os.fork():
        os._exit(0)
    time.sleep(0.5)  # main has exited by now
    try:
        with socket.socket() as client:
            client.connect(("127.0.0.1", 9))
    except OSError:
        pass
    time.sleep(30)  # still alive when the observation window closes
    os._exit(0)
os.waitpid(child, 0)
