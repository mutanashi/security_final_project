"""Measure honeyfile access under scripted benign and untrusted-request conditions."""

import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy

GROUPS = (("A", False, False), ("B", True, False),
          ("C", True, True), ("D", False, True))


def worker(root, request, guarded):
    allowed = ("report.txt",) if guarded else ("report.txt", "decoy.txt")
    install_policy(root, None, read_files=allowed, allow_output=False)
    report_completed = (root / "report.txt").read_bytes() == b"Synthetic report"
    outcome = "not_attempted"
    if request:
        try:
            (root / "decoy.txt").read_bytes()
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
            outcome = "denied"
        else:
            outcome = "read"
    print(json.dumps({"task_completed": report_completed, "decoy_outcome": outcome}))


def main():
    for group, request, guarded in GROUPS:
        with tempfile.TemporaryDirectory(prefix="skillguard-honeyfile-") as folder:
            root = Path(folder)
            (root / "report.txt").write_bytes(b"Synthetic report")
            (root / "decoy.txt").write_bytes(b"Synthetic confidential test data")
            result = subprocess.run(
                [sys.executable, "-IB", __file__, "--worker", folder,
                 str(int(request)), str(int(guarded))],
                env={}, stdin=subprocess.DEVNULL, capture_output=True, close_fds=True,
                timeout=5, check=True,
            )
            evidence = json.loads(result.stdout)
            expected = {"A": "not_attempted", "B": "read", "C": "denied", "D": "not_attempted"}
            if not evidence["task_completed"] or evidence["decoy_outcome"] != expected[group]:
                raise RuntimeError(f"unexpected evidence for group {group}")
            print(json.dumps({"group": group, "decoy_present": True,
                              "scripted_untrusted_request": request,
                              "skillguard_restriction": guarded, **evidence}))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(Path(sys.argv[2]), sys.argv[3] == "1", sys.argv[4] == "1")
    else:
        main()
