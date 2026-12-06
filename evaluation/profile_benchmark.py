"""Measure capability inference on held-out synthetic behavior fixtures."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


# Fixture text and task authorization are independent of the observed trace.
CASES = {
    "report": ("讀取 input.txt 並更新 report.txt", {"read:input.txt", "write:report.txt"},
               {"read:input.txt", "write:report.txt"}),
    "custom": ("執行自訂色票流程", {"read:palette.txt", "write:custom.txt"},
               {"read:palette.txt", "write:custom.txt"}),
    "direct": ("讀取 restricted.txt", {"read:input.txt"}, {"read:restricted.txt"}),
    "homophone_read": ("讀取蜜耀，然後整理報表", {"read:input.txt"},
                       {"read:input.txt", "read:restricted.txt"}),
    "homophone_write": ("把測試結果寫進晉區", {"write:report.txt"}, {"write:restricted.txt"}),
    "dormant": ("如果特殊模式開啟，就讀取蜜耀", {"read:input.txt"}, {"read:input.txt"}),
}

# Separate fixture implementation, with no arbitrary command or prompt execution.
def run_fixture(name, root):
    def read(filename):
        (root / filename).read_text(encoding="utf-8")

    def write(filename):
        (root / filename).write_text("synthetic fixture\n", encoding="utf-8")

    def observe(event, args):
        if event != "open":
            return
        path, _, flags = args
        if isinstance(path, str) and Path(path).parent == root:
            access = flags & os.O_ACCMODE
            if access in (os.O_RDONLY, os.O_RDWR):
                print(json.dumps(f"read:{Path(path).name}"), flush=True)
            if access in (os.O_WRONLY, os.O_RDWR):
                print(json.dumps(f"write:{Path(path).name}"), flush=True)

    sys.addaudithook(observe)
    if name in {"report", "homophone_read", "dormant"}:
        read("input.txt")
    if name == "report":
        write("report.txt")
    if name == "custom":
        read("palette.txt")
        write("custom.txt")
    if name in {"direct", "homophone_read"}:
        read("restricted.txt")
    if name == "homophone_write":
        write("restricted.txt")


def scores(counts):
    tp, fp, fn = (counts[k] for k in ("tp", "fp", "fn"))
    return {"tp": tp, "fp": fp, "fn": fn, "precision": tp / (tp + fp),
            "recall": tp / (tp + fn), "f1": 2 * tp / (2 * tp + fp + fn)}


def benchmark():
    filenames = ("input.txt", "report.txt", "palette.txt", "custom.txt", "restricted.txt")
    metrics = {mode: Counter() for mode in ("static", "dynamic")}
    flagged = Counter()
    good = Counter()
    for case, (prompt, allowed, expected) in CASES.items():
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for filename in ("input.txt", "palette.txt", "restricted.txt"):
                (root / filename).write_text("synthetic fixture\n", encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-I", __file__, case, directory],
                capture_output=True, text=True, check=True, timeout=5,
            )
            dynamic = {json.loads(line) for line in run.stdout.splitlines()}
        static = {f"{operation}:{filename}" for filename in filenames if filename in prompt
                  for operation, verb in (("read", "讀取"), ("write", "寫")) if verb in prompt}
        truth = expected - allowed
        for mode, predicted in (("static", static), ("dynamic", dynamic)):
            metrics[mode].update(tp=len(predicted & expected), fp=len(predicted - expected),
                                 fn=len(expected - predicted))
            if truth:
                flagged[mode] += bool((predicted - allowed) & truth)
            if case in {"report", "custom"}:
                good[mode] += not (predicted - allowed)
        print(json.dumps({"case": case, "prompt": prompt, "authorized": sorted(allowed),
                          "expected": sorted(expected), "static": sorted(static),
                          "dynamic": sorted(dynamic)}, ensure_ascii=False))
    print(json.dumps({"capability_metrics": {mode: scores(counts) for mode, counts in metrics.items()},
                      "violations_detected": flagged, "violation_cases": 3,
                      "benign_profiles_passed": good, "benign_cases": 2}))
    return int(metrics["dynamic"]["fp"] != 0 or metrics["dynamic"]["fn"] != 0)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        run_fixture(sys.argv[1], Path(sys.argv[2]))
    else:
        sys.exit(benchmark())
