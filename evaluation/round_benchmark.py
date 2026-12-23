"""SkillGuard and competitors on the same balanced sample, in rounds.

    python evaluation/round_benchmark.py malskillbench /home/shared/benchmarks/MalSkillBench --rounds 1
    python evaluation/round_benchmark.py skilltrustbench input/skilltrustbench/skilltrustbench_556_v1_1 --rounds 1
    python evaluation/round_benchmark.py malskillbench ... --score        # only rescore what has run

Each round draws 100 benign and 100 malicious cases (fixed seed, no case drawn twice)
and runs the 100 benign first, then the 100 malicious, through every tool:

  skillguard   `skillguard scan` (static + offline dynamic sandbox, no AI), as dynamic_benchmark.py
  cisco        Cisco skill-scanner 2.3.2, native default scanner, whole folder
  skillspector NVIDIA SkillSpector, static only (--no-llm), whole folder

Every tool gets the same folder copy without answer files. After each round the
cumulative scores are written, so a stopped run still has balanced statistics.
SkillTrustBench "suspicious" cases are not drawn (binary benign vs malicious).
Results: evaluation/results/rounds-<version>/.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "evaluation"))
from static_benchmark import copy_case, malskillbench, skilltrustbench  # noqa: E402

SEED = 20261219
PER_SIDE = 100
CISCO_PYTHON = Path("/home/shared/benchmarks/cisco-venv/bin/python")
CISCO_HELPER = Path("/home/shared/benchmarks/cisco-venv/lib/python3.14/site-packages/skill_scanner/core/cel/_bin/"
                    "skill-scanner-cel-go-linux-amd64")
SKILLSPECTOR = Path("/home/shared/benchmarks/skillspector/venv/bin/skillspector")
TOOLS = ("skillguard", "cisco", "skillspector")
NVIDIA_LABELS = {"SAFE": "normal", "CAUTION": "suspicious", "DO_NOT_INSTALL": "malicious"}


def version():
    """pyproject version + commit + a hash of the uncommitted diff: the code that ran."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    number = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    diff = subprocess.run(["git", "-C", str(ROOT), "diff", "HEAD", "--", "src"], capture_output=True).stdout
    return f"{number}+{commit}" + (f".dirty-{hashlib.sha256(diff).hexdigest()[:8]}" if diff else "")


def draw(benchmark, root, rounds):
    cases = list(skilltrustbench(root) if benchmark == "skilltrustbench" else malskillbench(root))
    benign = [c for c in cases if c[2] == "normal"]
    malicious = [c for c in cases if c[2] == "malicious"]
    rng = random.Random(SEED)
    rng.shuffle(benign)
    rng.shuffle(malicious)
    plan = []
    for number in range(rounds):
        good = benign[number * PER_SIDE:(number + 1) * PER_SIDE]
        bad = malicious[number * PER_SIDE:(number + 1) * PER_SIDE]
        if len(good) < PER_SIDE or len(bad) < PER_SIDE:  # only whole, balanced rounds
            break
        plan.append(good + bad)
    return plan


def run_skillguard(case, scratch):
    from dynamic_benchmark import predictions, run_case
    row = run_case(case, scratch, 600)
    p = predictions(row)
    row["prediction"] = "malicious" if p["final"] else "suspicious" if p["final_screening"] else "normal"
    row["prediction_dynamic"] = ("malicious" if p["dynamic"] else
                                 "suspicious" if p["dynamic_screening"] else "normal")
    return row


def run_skillspector(case, scratch):
    with tempfile.TemporaryDirectory(prefix="sg-ss-", dir=scratch) as work:
        folder = Path(work) / "skill"
        copy_case(case, folder, "full")
        out = Path(work) / "out.json"
        started = time.monotonic()
        try:
            done = subprocess.run([str(SKILLSPECTOR), "scan", str(folder), "--no-llm", "--format", "json",
                                   "--output", str(out)], stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=180, env={**os.environ, "OMP_NUM_THREADS": "1"})
            code = done.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        row = {"exit": code, "seconds": round(time.monotonic() - started, 1), "prediction": None}
        if out.exists():
            risk = json.loads(out.read_text(encoding="utf-8")).get("risk_assessment", {})
            row.update(prediction=NVIDIA_LABELS.get(risk.get("recommendation")),
                       score=risk.get("score"), recommendation=risk.get("recommendation"))
        else:
            row["error"] = f"no report (exit {code})"
        return row


def run_cisco(cases, scratch):
    """All cases in one process of the Cisco interpreter (worker mode below)."""
    listing = Path(scratch) / "cisco-cases.json"
    listing.write_text(json.dumps([str(c[1]) for c in cases]), encoding="utf-8")
    done = subprocess.run([str(CISCO_PYTHON), __file__, "--cisco-worker", str(listing)],
                          capture_output=True, text=True, timeout=3600,
                          env={**os.environ, "SKILL_SCANNER_CEL_GO_HELPER": str(CISCO_HELPER)})
    rows = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    if len(rows) != len(cases):
        raise RuntimeError(f"cisco worker returned {len(rows)}/{len(cases)}: {done.stderr[-500:]}")
    return rows


def cisco_worker(listing):
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    from skill_scanner.core.scanner import SkillScanner
    scanner = SkillScanner()
    for case in json.loads(Path(listing).read_text(encoding="utf-8")):
        row = {"prediction": None}
        started = time.perf_counter()
        try:
            with tempfile.TemporaryDirectory(prefix="sg-cisco-") as scratch:
                folder = Path(scratch) / "skill"
                copy_case(Path(case), folder, "full")
                severities = {f.severity.name for f in scanner.scan_skill(folder, lenient=True).findings}
            row["prediction"] = ("malicious" if severities & {"HIGH", "CRITICAL"} else
                                 "suspicious" if "MEDIUM" in severities else "normal")
        except Exception as exc:  # reported per case, never dropped silently
            row["error"] = f"{type(exc).__name__}: {exc}"[:200]
        row["seconds"] = round(time.perf_counter() - started, 2)
        print(json.dumps(row), flush=True)


def metrics(rows, positive):
    scored = [r for r in rows if r.get("prediction")]
    bad = [r for r in scored if r["truth"] == "malicious"]
    good = [r for r in scored if r["truth"] == "normal"]
    tp = sum(r["prediction"] in positive for r in bad)
    fp = sum(r["prediction"] in positive for r in good)
    fn, tn = len(bad) - tp, len(good) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(bad) if bad else 0.0
    spec = tn / len(good) if good else 0.0
    f1_mal = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    npv = tn / (tn + fn) if tn + fn else 0.0
    f1_ben = 2 * npv * spec / (npv + spec) if npv + spec else 0.0
    return {"malicious_found": [tp, len(bad)], "benign_flagged": [fp, len(good)],
            "recall": round(recall, 3), "false_positive_rate": round(fp / len(good), 3) if good else None,
            "precision": round(precision, 3), "f1": round(f1_mal, 3),
            "accuracy": round((tp + tn) / len(scored), 3) if scored else None,
            "macro_f1": round((f1_mal + f1_ben) / 2, 3)}


def summarize(rows_by_tool):
    out = {}
    for tool, rows in rows_by_tool.items():
        entry = {"cases": len(rows), "truth": dict(Counter(r["truth"] for r in rows)),
                 "unscored": sum(1 for r in rows if not r.get("prediction")),
                 "seconds_mean": round(sum(r.get("seconds", 0) for r in rows) / max(len(rows), 1), 2),
                 "strict": metrics(rows, {"malicious"}),
                 "screening": metrics(rows, {"malicious", "suspicious"})}
        if tool == "skillguard":
            entry["dynamic_only_strict"] = metrics([dict(r, prediction=r["prediction_dynamic"]) for r in rows],
                                                   {"malicious"})
            entry["dynamic_only_screening"] = metrics([dict(r, prediction=r["prediction_dynamic"]) for r in rows],
                                                      {"malicious", "suspicious"})
            entry["coverage"] = {"something_executed": sum(1 for r in rows if r.get("executed")),
                                 "no_entrypoint": sum(1 for r in rows if r.get("reason") == "no_executable_entrypoint"),
                                 "timeouts": sum(1 for r in rows if r.get("exit") == "timeout"),
                                 "breaches": sum(1 for r in rows if r.get("breaches"))}
        out[tool] = entry
    return out


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("benchmark", choices=("skilltrustbench", "malskillbench"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--rounds", type=int, default=1, help="rounds to have done (each 100 benign + 100 malicious)")
    parser.add_argument("--tools", default=",".join(TOOLS))
    parser.add_argument("--score", action="store_true")
    args = parser.parse_args(argv)
    tag = version()
    folder = ROOT / "evaluation/results" / f"rounds-{tag}"
    folder.mkdir(parents=True, exist_ok=True)
    tools = args.tools.split(",")
    paths = {t: folder / f"{t}-{args.benchmark}.jsonl" for t in tools}
    done = {t: {r["id"]: r for r in map(json.loads, p.read_text(encoding="utf-8").splitlines())} if p.exists() else {}
            for t, p in paths.items()}
    plan = draw(args.benchmark, args.root, args.rounds)
    print(f"version {tag}; {len(plan)} round(s) -> {folder}", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="sg-rounds-") as scratch:
        scratch = Path(scratch)
        for number, part in enumerate(plan, 1):
            for tool in tools if not args.score else ():  # per round: benign 100, then malicious 100
                todo = [c for c in part if c[0] not in done[tool]]
                if not todo:
                    continue
                print(f"round {number} {tool}: {len(todo)} cases", file=sys.stderr, flush=True)
                with paths[tool].open("a", encoding="utf-8") as log:
                    if tool == "cisco":
                        results = zip(todo, run_cisco(todo, scratch))
                    else:
                        runner = run_skillguard if tool == "skillguard" else run_skillspector
                        results = ((c, runner(c[1], scratch)) for c in todo)
                    for count, ((case_id, _, truth, extra), result) in enumerate(results, 1):
                        row = {"id": case_id, "truth": truth, "round": number, **extra, **result}
                        log.write(json.dumps(row, ensure_ascii=False) + "\n")
                        log.flush()
                        done[tool][case_id] = row
                        if count % 20 == 0:
                            print(f"  {tool} {count}/{len(todo)}", file=sys.stderr, flush=True)
            ids = {c[0] for c in part}
            if all(ids <= set(done[t]) for t in tools):  # the cumulative view after this round
                kept = {c[0] for p in plan[:number] for c in p}
                summary = summarize({t: [r for i, r in done[t].items() if i in kept] for t in tools})
                summary = {"version": tag, "benchmark": args.benchmark, "rounds": number, "seed": SEED, **summary}
                name = (f"summary-{args.benchmark}.json" if set(tools) == set(TOOLS)
                        else f"summary-{args.benchmark}-{'+'.join(tools)}.json")
                (folder / name).write_text(
                    json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                print(json.dumps({t: [summary[t]["strict"]["malicious_found"], summary[t]["strict"]["benign_flagged"]]
                                  for t in tools}), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--cisco-worker":
        cisco_worker(sys.argv[2])
    else:
        sys.exit(main())
