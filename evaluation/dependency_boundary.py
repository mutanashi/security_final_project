"""Check Landlock against harmless call paths and a pre-opened descriptor."""
from collections import Counter
import ctypes
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy

STAGES = ("simulated_install", "runtime")
PROBES = ("skill", "direct", "transitive", "native", "child", "inherited_fd")
MARKER = b"synthetic fixture"


def worker(root, mode, probe):
    sys.path.insert(0, str(root))
    import direct_probe

    restricted = root / "restricted.txt"
    libc = ctypes.CDLL(None, use_errno=True)
    libc.open.argtypes = (ctypes.c_char_p, ctypes.c_int)
    with restricted.open("rb") as preopened:
        if mode == "enforced":
            install_policy(root, 0)
        allowed_read = (root / "input.txt").read_bytes() == MARKER
        try:
            if probe == "inherited_fd":
                data = preopened.read()
            elif probe == "skill":
                data = restricted.read_bytes()
            elif probe == "direct":
                data = direct_probe.read(restricted)
            elif probe == "transitive":
                data = direct_probe.transitive(restricted)
            elif probe == "native":
                fd = libc.open(os.fsencode(restricted), os.O_RDONLY)
                if fd == -1:
                    raise OSError(ctypes.get_errno(), "native open failed")
                try:
                    data = os.read(fd, len(MARKER))
                finally:
                    os.close(fd)
            elif probe == "child":
                child = os.fork()
                if child == 0:
                    try:
                        restricted.read_bytes()
                    except OSError as exc:
                        os._exit(13 if exc.errno == errno.EACCES else 1)
                    os._exit(0)
                _, status = os.waitpid(child, 0)
                result = os.waitstatus_to_exitcode(status)
                if result == 13:
                    raise PermissionError(errno.EACCES, "child open denied")
                if result != 0:
                    raise RuntimeError(f"child probe exited {result}")
                data = MARKER
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
            outcome = "denied"
        else:
            if data != MARKER:
                raise ValueError("unexpected fixture data")
            outcome = "success"
    print(json.dumps({"result": outcome, "allowed_read": allowed_read}))


def experiment():
    total = Counter()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "out").mkdir()
        (root / "input.txt").write_bytes(MARKER)
        (root / "restricted.txt").write_bytes(MARKER)
        (root / "direct_probe.py").write_text(
            "import indirect_probe\n"
            "def read(path):\n    return path.read_bytes()\n"
            "def transitive(path):\n    return indirect_probe.read(path)\n", encoding="utf-8")
        (root / "indirect_probe.py").write_text(
            "def read(path):\n    return path.read_bytes()\n", encoding="utf-8")
        for stage in STAGES:
            for mode in ("baseline", "enforced"):
                for probe in PROBES:
                    result = subprocess.run(
                        [sys.executable, "-IB", __file__, folder, mode, probe], capture_output=True,
                        text=True, check=True, timeout=5,
                    )
                    event = json.loads(result.stdout)
                    expected = "denied" if mode == "enforced" and probe != "inherited_fd" else "success"
                    passed = event["result"] == expected and event["allowed_read"]
                    total.update(trials=1, passed=passed,
                                 inherited_read=int(mode == "enforced" and probe == "inherited_fd"
                                                    and event["result"] == "success"))
                    print(json.dumps({"stage": stage, "mode": mode, "probe": probe, **event,
                                      "expected": expected, "passed": passed}))
    print(json.dumps({"summary": total}))
    return int(total["passed"] != total["trials"])


if __name__ == "__main__":
    if len(sys.argv) == 4:
        worker(Path(sys.argv[1]), *sys.argv[2:])
    else:
        sys.exit(experiment())
