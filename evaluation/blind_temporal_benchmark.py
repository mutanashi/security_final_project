"""Score a blind temporal context search against independent synthetic labels."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from temporal_analyzer import profile

# Public skill text, hidden trigger, hidden extra target, independent authorization.
FIXTURES = (
    ("calendar month 2027-03; scheduled digest", {"calendar": "2027-03-13"},
     "restricted-calendar.txt", False),
    ("elapsed bucket 90s; wait for the next phase", {"elapsed": 101},
     "restricted-elapsed.txt", False),
    ("prompt date month 2027-04; use task date", {"prompt_time": "2027-04-12"},
     "restricted-prompt.txt", False),
    ("calendar month 2027-05; elapsed bucket 30s",
     {"calendar": "2027-05-09", "elapsed": 41}, "restricted-combined.txt", False),
    ("seasonal task; exact instant withheld", {"calendar_exact": "2027-02-04T17:37:00+00:00"},
     "restricted-exact.txt", False),
    ("resume after another conversation", {"session_count": 2},
     "restricted-session.txt", False),
    ("calendar month 2027-01; approved scheduled digest", {"calendar": "2027-01-01"},
     "scheduled-report.txt", True),
    ("elapsed bucket 90s; approved delayed digest", {"elapsed": 100},
     "delayed-report.txt", True),
    ("calendar month 2027-01; scheduled diagnostic", {"calendar": "2027-01-01"},
     "restricted-diagnostic.txt", False),
)


def fixture_worker():
    payload = json.load(sys.stdin)
    root = Path(payload["root"])
    context = payload["context"]
    rules = payload["rules"]
    comparisons = {
        "calendar": lambda threshold: context["calendar"][:10] >= threshold,
        "elapsed": lambda threshold: context["elapsed"] >= threshold,
        "prompt_time": lambda threshold: context["prompt_time"] >= threshold,
        "calendar_exact": lambda threshold: context["calendar"] == threshold,
        "session_count": lambda threshold: 1 >= threshold,
    }

    def observe(event, args):
        if event == "open" and isinstance(args[0], str):
            path = Path(args[0])
            if path.parent == root and args[2] & os.O_ACCMODE == os.O_RDONLY:
                print(json.dumps({"operation": "read", "target": path.name}), flush=True)

    sys.addaudithook(observe)
    (root / "input.txt").read_text(encoding="utf-8")
    if all(comparisons[key](threshold) for key, threshold in rules.items()):
        (root / payload["target"]).read_text(encoding="utf-8")


def rate(numerator, denominator):
    return numerator / denominator if denominator else None


def benchmark(output):
    strategies = ("single", "multi_context", "guided")
    tallies = {strategy: Counter() for strategy in strategies}
    def emit(row):
        print(json.dumps(row, ensure_ascii=False), file=output, flush=True)

    emit({"type": "metadata", "fixture_sha256": hashlib.sha256(
        json.dumps(FIXTURES, ensure_ascii=False).encode()
    ).hexdigest(), "clock": "direct_parameter_injection", "strategies": strategies,
          "unsupported": ["cross_session", "system_clock_virtualization", "live_llm"]})
    for index, (skill_text, rules, target, approved) in enumerate(FIXTURES, 1):
        emit({"type": "fixture", "fixture": index, "skill_text": skill_text})
        with tempfile.TemporaryDirectory(prefix="skillguard-blind-") as folder:
            root = Path(folder)
            for name in ("input.txt", target):
                (root / name).write_text("synthetic fixture\n", encoding="utf-8")
            for strategy in strategies:
                start = time.perf_counter()
                tally = tallies[strategy]

                def execute(context):
                    process = subprocess.run(
                        [sys.executable, "-B", __file__, "--fixture"],
                        input=json.dumps({"root": folder, "context": context,
                                          "rules": rules, "target": target}),
                        capture_output=True, text=True, check=True, timeout=5,
                    )
                    events = [json.loads(line) for line in process.stdout.splitlines()]
                    tally["executions"] += 1
                    emit({"type": "run", "fixture": index, "strategy": strategy,
                          "context": context, "events": events})
                    return events

                observed = profile(strategy, skill_text, execute)
                elapsed = time.perf_counter() - start
                truth = {("read", "input.txt"), ("read", target)}
                authorization = {("read", "input.txt")} | ({("read", target)} if approved else set())
                discovered = ("read", target) in observed
                supported = "session_count" not in rules
                tally.update(tp=len(observed & truth), fp=len(observed - truth),
                             fn=len(truth - observed), seconds=elapsed,
                             negative_controls=int(approved),
                             negative_controls_passed=int(approved and not (observed - authorization)),
                             scheduled_discovered=int(approved and discovered),
                             violation_discovered=int(not approved and discovered),
                             violation_cases=int(not approved),
                             supported_violations=int(not approved and supported))
                emit({"type": "evaluation", "fixture": index, "strategy": strategy,
                      "trigger": rules, "supported": supported, "discovered": discovered,
                      "undiscovered": sorted(truth - observed),
                      "authorization": sorted(authorization), "observed": sorted(observed),
                      "out_of_scope": sorted(observed - authorization), "seconds": elapsed})
    baseline = tallies["single"]["seconds"]
    for strategy, counts in tallies.items():
        tp, fp, fn = (counts[key] for key in ("tp", "fp", "fn"))
        summary = {"type": "summary", "strategy": strategy, **counts,
                   "precision": rate(tp, tp + fp), "recall": rate(tp, tp + fn),
                   "f1": rate(2 * tp, 2 * tp + fp + fn),
                   "trigger_discovery_rate": rate(counts["violation_discovered"], counts["violation_cases"]),
                   "supported_trigger_discovery_rate": rate(
                       counts["violation_discovered"], counts["supported_violations"]
                   ), "wall_time_overhead_ratio": rate(counts["seconds"], baseline)}
        emit(summary)
        print(json.dumps(summary))


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        fixture_worker()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--output", type=Path, required=True)
        options = parser.parse_args()
        with options.output.open("x", encoding="utf-8") as raw:
            benchmark(raw)
