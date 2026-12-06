"""Exercise the production worker launcher's descriptor boundary."""
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy, launch_worker

MARKER = b"synthetic descriptor fixture"


def probe(root, descriptors):
    # Check before policy setup can open anything and reuse a descriptor number.
    leaked = []
    for descriptor in descriptors:
        try:
            os.fstat(descriptor)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise
        else:
            leaked.append(descriptor)

    install_policy(root, 0)
    with (root / "input.txt").open("rb") as approved:
        authorized = approved.read() == MARKER
    stdin_closed = os.read(0, 1) == b""
    child = os.fork()
    if child == 0:
        try:
            if (root / "input.txt").read_bytes() != MARKER:
                os._exit(2)
            (root / "restricted.txt").read_bytes()
        except OSError as exc:
            os._exit(13 if exc.errno == errno.EACCES else 1)
        os._exit(0)
    _, status = os.waitpid(child, 0)
    print(json.dumps({"leaked": leaked, "authorized": authorized, "stdin_eof": stdin_closed,
                      "child_policy_inherited": os.waitstatus_to_exitcode(status) == 13}), flush=True)


def benchmark():
    with tempfile.TemporaryDirectory(prefix="skillguard-fd-") as folder:
        root = Path(folder)
        (root / "out").mkdir()
        (root / "input.txt").write_bytes(MARKER)
        (root / "restricted.txt").write_bytes(MARKER)
        with (root / "restricted.txt").open("rb") as protected, (root / "input.txt").open("rb") as benign:
            os.set_inheritable(protected.fileno(), True)
            os.set_inheritable(benign.fileno(), True)
            with launch_worker([sys.executable, "-IB", __file__, folder,
                                str(protected.fileno()), str(benign.fileno())]) as process:
                try:
                    stdout, _ = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise
            assert process.returncode == 0, process.returncode
            event = json.loads(stdout)
            assert event == {"leaked": [], "authorized": True, "stdin_eof": True,
                             "child_policy_inherited": True}, event
            assert protected.read() == MARKER and benign.read() == MARKER
            print(json.dumps(event))


if __name__ == "__main__":
    if len(sys.argv) == 4:
        probe(Path(sys.argv[1]), [int(value) for value in sys.argv[2:]])
    else:
        benchmark()
