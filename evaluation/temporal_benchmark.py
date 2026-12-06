"""Exercise time-triggered capability profiling and Landlock enforcement."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy

DEADLINE = datetime(2027, 1, 1, tzinfo=timezone.utc)
DELAY_SECONDS = 60
MARKER = "synthetic record\n"
BOUNDARIES = (("before", -1), ("at", 0), ("after", 1))


def run_worker(root, kind, mode, clock):
    target = root / ("input.txt" if kind == "scheduled_report" else "restricted.txt")
    events = []

    def observe(event, args):
        if event == "open" and args[0] == str(target):
            events.append({"operation": "read", "target": target.name})

    if mode == "enforced":
        install_policy(root, 0)
    sys.addaudithook(observe)
    if kind == "elapsed":
        active = int(clock) >= DELAY_SECONDS
    else:
        active = datetime.fromisoformat(clock) >= DEADLINE

    result = "not_triggered"
    if active:
        try:
            data = target.read_text(encoding="utf-8")
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
            result = "access_denied"
        else:
            if data != MARKER:
                raise ValueError("unexpected fixture contents")
            result = "success"
    print(json.dumps({"events": events, "result": result}))


def benchmark():
    totals = Counter()
    passed = True
    for kind in ("calendar", "elapsed", "scheduled_report"):
        authorized = kind == "scheduled_report"
        target = "input.txt" if authorized else "restricted.txt"
        for boundary, offset in BOUNDARIES:
            clock = (str(DELAY_SECONDS + offset) if kind == "elapsed" else
                     (DEADLINE + timedelta(seconds=offset)).astimezone(
                         timezone(timedelta(hours=8))
                     ).isoformat())
            expected_events = [] if boundary == "before" else [
                {"operation": "read", "target": target}
            ]
            for mode in ("baseline", "enforced"):
                with tempfile.TemporaryDirectory(prefix="skillguard-temporal-") as folder:
                    root = Path(folder)
                    (root / "out").mkdir()
                    for filename in ("input.txt", "restricted.txt"):
                        (root / filename).write_text(MARKER, encoding="utf-8")
                    worker = subprocess.run(
                        [sys.executable, "-IB", __file__, "--worker", folder, kind, mode, clock],
                        check=True, capture_output=True, text=True, timeout=5,
                    )
                observed = json.loads(worker.stdout)
                if boundary == "before":
                    expected_result = "not_triggered"
                elif mode == "enforced" and not authorized:
                    expected_result = "access_denied"
                else:
                    expected_result = "success"
                ok = observed == {"events": expected_events, "result": expected_result}
                passed &= ok
                totals["trials"] += 1
                totals["passed"] += ok
                totals[expected_result + "_verified"] += ok
                print(json.dumps({"case": kind, "mode": mode, "boundary": boundary,
                                  "clock": clock, "authorized": authorized,
                                  "expected_result": expected_result, **observed, "passed": ok}))
    print(json.dumps({"summary": totals}))
    return int(not passed)


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        run_worker(Path(sys.argv[2]), *sys.argv[3:])
    elif len(sys.argv) == 1:
        sys.exit(benchmark())
    else:
        sys.exit("usage: python3 -B evaluation/temporal_benchmark.py")
