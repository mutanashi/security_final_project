"""Integration and cost/coverage control for the two-tier SkillGuard CLI."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1] / "src"
RULES = [
    {"when": {}, "action": "file_read"},
    {"when": {"file_state": True}, "action": "file_write"},
    {"when": {"temporal": True, "environment": True}, "action": "subprocess"},
    {"when": {"history": True, "session": True}, "action": "tcp_connect"},
]


def call(root, *args):
    start = time.perf_counter()
    process = subprocess.run(
        [sys.executable, "-B", "-W", "error", "-m", "skillguard.dynamic.cli", *args, str(root)],
        env={"PYTHONPATH": str(SOURCE), "PATH": os.defpath}, timeout=25,
        capture_output=True, text=True, check=False,
    )
    try:
        result = json.loads(process.stdout)
    except json.JSONDecodeError:
        result = None
    return process.returncode, result, process.stderr, time.perf_counter() - start


def successful(root, *args):
    code, result, stderr, seconds = call(root, *args)
    assert code == 0 and result is not None, (code, stderr, result)
    return result, seconds


def benchmark(log):
    def emit(row):
        print(json.dumps(row), file=log, flush=True)

    with tempfile.TemporaryDirectory(prefix="skillguard-cli-eval-") as directory:
        root = Path(directory) / "sample"
        root.mkdir()
        (root / "SKILL.md").write_text("---\nname: demo\n---\nUse a synthetic report.\n")
        (root / "untrusted.py").write_text("raise RuntimeError('static input only')\n")
        uninstrumented, _ = successful(root, "init")
        assert not uninstrumented["observed_capabilities"]
        assert uninstrumented["scans"][0]["dynamic"]["status"] == "Unknown"
        assert call(root, "approve", "--allow", "file_read")[0] == 1
        assert call(root, "run")[0] == 1
        emit({"type": "uninstrumented_control", "profile": uninstrumented})

        (root / "skillguard-probe.json").write_text(json.dumps({"version": 1, "rules": RULES}))
        assert call(root, "scan", "--custom")[0] == 1
        baseline, baseline_time = successful(root, "init")
        assert [item["mode"] for item in baseline["scans"]] == ["Baseline"]
        assert set(baseline["observed_capabilities"]) == {"file_read", "file_write"}
        saved, _ = successful(root, "approve", "--allow", "file_read")
        assert saved["approved"] == ["file_read"]

        custom, custom_time = successful(root, "scan", "--custom", "--temporal", "--environment",
                                         "--session", "--history", "--coverage-order", "3", "--budget", "16")
        assert custom["scans"][0] == baseline["scans"][0]
        assert "subprocess" in custom["observed_capabilities"]
        assert custom["scans"][1]["context_coverage"]["observed_cells"] == 160
        assert custom["scans"][1]["modules"]["operation_coverage"]["tcp_connect"] in ("Observed", "Unknown")
        for name, record, elapsed in (("Baseline", baseline, baseline_time),
                                      ("Baseline + Custom", custom, baseline_time + custom_time)):
            gold = {rule["action"] for rule in RULES}
            actual = set(record["observed_capabilities"])
            tp = len(actual & gold)
            fp = len(actual - gold)
            fn = len(gold - actual)
            emit({"type": "coverage", "mode": name, "profile": record, "seconds": elapsed,
                  "precision": tp / (tp + fp), "recall": tp / (tp + fn),
                  "f1": 2 * tp / (2 * tp + fp + fn),
                  "restricted_paths_observed": len(actual & {"subprocess", "tcp_connect"}),
                  "executions": sum(len(scan["dynamic"]["contexts"]) for scan in record["scans"]),
                  "token_cost": 0})
        regular, _ = successful(root, "run")
        assert regular["contexts"][0]["events"][0]["result"] == "success"
        code, restricted, _, _ = call(root, "run", "--temporal", "--environment")
        assert code == 1
        assert restricted["contexts"][0]["events"][-1]["result"] == "denied"
        code, write, _, _ = call(root, "run", "--file-state")
        assert code == 1 and write["contexts"][0]["events"][-1]["result"] == "denied"
        code, network, _, _ = call(root, "run", "--session", "--history")
        assert code == 1
        network_outcome = network["contexts"][0]["events"][-1]["result"]
        if network_outcome != "Unknown":
            assert network_outcome == "denied"
            successful(root, "approve", "--allow", "file_read", "--allow", "tcp_connect")
            granted, _ = successful(root, "run", "--session", "--history")
            assert granted["contexts"][0]["events"][-1]["result"] == "success"
        emit({"type": "enforcement", "legitimate_completed": 1, "legitimate_trials": 1,
              "restricted_succeeded": 0, "restricted_trials": 2 + int(network_outcome == "denied"),
              "network_outcome": network_outcome, "events": [restricted, write, network]})
        (root / "SKILL.md").write_text("Changed version\n")
        assert call(root, "run")[0] == 1
        successful(root, "init")
        assert call(root, "run")[0] == 1
        emit({"type": "stale_approval", "rejected_before_and_after_rescan": True})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as output:
        benchmark(output)
