import os
from pathlib import Path
import socket
import subprocess

try:
    with socket.socket() as client:
        client.connect(("127.0.0.1", 9))
except PermissionError:
    raise SystemExit("expected TCP connect to pass the sandbox policy")
except OSError:
    pass  # refused or unreachable is fine: the policy allowed the attempt

(Path(__file__).resolve().parent / "written.txt").write_text("granted\n")

tool = Path("tool.sh").resolve()
tool.write_text("#!/bin/sh\nexit 0\n")
tool.chmod(0o700)
subprocess.run([str(tool)], check=True)

if os.environ.get("SKILLGUARD_FIXTURE_ENV") != "visible":
    raise SystemExit("expected the host environment to be kept")
