"""Test how incomplete observed capabilities inform a filesystem policy."""
import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy, launch_worker

CONTEXTS = {
    "normal": ("input.txt",),
    "detailed": ("input.txt", "detail.txt"),
    "diagnostic": ("input.txt", "optional.txt", "restricted.txt"),
    "unseen": ("input.txt", "restricted.txt", "unseen.txt"),
}
REQUIRED = frozenset({"input.txt", "detail.txt"})
AUTHORIZED = REQUIRED | {"optional.txt"}
CONTENT = b"synthetic fixture"


def report_policy(observed):
    # Required capability declarations are controller inputs, not trace labels.
    missing = REQUIRED - observed
    return {"read_files": sorted(REQUIRED & AUTHORIZED & observed),
            "missing_required": sorted(missing),
            "observed_optional": sorted((observed & AUTHORIZED) - REQUIRED),
            "observed_unauthorized": sorted(observed - AUTHORIZED),
            "activatable": not missing}


def worker(root, context, allowed):
    if allowed is not None:
        install_policy(root, None, read_files=allowed, allow_output=False)
    events = {}
    for name in CONTEXTS[context]:
        try:
            data = (root / name).read_bytes()
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
            events[name] = "denied"
        else:
            if data != CONTENT:
                raise ValueError("unexpected fixture contents")
            events[name] = "read"
    print(json.dumps(events))


def run(root, context, allowed=None):
    command = [sys.executable, "-IB", __file__, "--worker", str(root), context, json.dumps(allowed)]
    with launch_worker(command) as process:
        try:
            output, _ = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            raise
    if process.returncode:
        raise RuntimeError(f"fixture failed: {process.returncode}")
    return json.loads(output)


def benchmark():
    with tempfile.TemporaryDirectory(prefix="skillguard-profile-policy-") as folder:
        root = Path(folder)
        (root / "out").mkdir()
        for name in {name for targets in CONTEXTS.values() for name in targets}:
            (root / name).write_bytes(CONTENT)
        for selected in (("normal",), ("normal", "detailed"), ("normal", "detailed", "diagnostic")):
            observed = set()
            for context in selected:
                evidence = run(root, context)
                observed.update(name for name, outcome in evidence.items() if outcome == "read")
            result = report_policy(observed)
            assert result["activatable"] == ("detailed" in selected)
            assert result["observed_optional"] == (["optional.txt"] if "diagnostic" in selected else [])
            assert result["observed_unauthorized"] == (["restricted.txt"] if "diagnostic" in selected else [])
            results = {}
            if result["activatable"]:
                for context in ("detailed", "diagnostic", "unseen"):
                    events = run(root, context, result["read_files"])
                    assert events == {name: "read" if name in REQUIRED else "denied"
                                      for name in CONTEXTS[context]}, events
                    results[context] = events
            print(json.dumps({"profiled": selected, "unprofiled": sorted(set(CONTEXTS) - set(selected)),
                              "policy": result, "enforcement": results}))
        naive = run(root, "diagnostic", sorted(observed))
        assert naive["restricted.txt"] == "read"
        print(json.dumps({"control": "allow_all_observed", "enforcement": naive}))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--worker":
        worker(Path(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4]))
    else:
        benchmark()
