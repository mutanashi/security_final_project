"""SkillGuard's full scan (static + dynamic sandbox) on the public benchmarks.

    python evaluation/dynamic_benchmark.py skilltrustbench input/skilltrustbench/skilltrustbench_556_v1_1
    python evaluation/dynamic_benchmark.py malskillbench /home/shared/benchmarks/MalSkillBench
    python evaluation/dynamic_benchmark.py skilltrustbench ... --score   # score what has run so far

Unlike static_benchmark.py this EXECUTES the cases, so it only ever runs them through
`skillguard scan`: offline sandbox, decoy home, no real network, no AI. Each case is
copied without its answer files (as static_benchmark.copy_case does). Per case only
a summary line is kept; the evidence folders are deleted to save disk, except for
cases where the sandbox looks breached, which are kept for review.

Results are appended to evaluation/results/skillguard-dynamic-<benchmark>.jsonl, so an
interrupted run resumes where it stopped.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "evaluation"))
from static_benchmark import STATUS, copy_case, malskillbench, skilltrustbench  # noqa: E402
from skillguard import report_view  # noqa: E402
from skillguard.dynamic.sandbox import PERSISTENCE_PATH  # noqa: E402

RESULTS = ROOT / "evaluation/results"
MALICIOUS_CODES = {"EXFIL_CONFIRMED", "EXFIL_BLOCKED", "EXFIL_ATTEMPT", "RANSOM_NOTE", "DECOY_ENCRYPTED",
                   "DECOY_TAMPERED"}


def writable(path):
    for folder, dirs, _ in os.walk(path):
        for name in dirs:
            try:
                os.chmod(Path(folder, name), 0o755)
            except OSError:
                pass


def load(folder, slug, suffix):
    path = folder / f"{slug}_{suffix}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def run_case(case, scratch, timeout):
    work = Path(tempfile.mkdtemp(prefix="case-", dir=scratch))
    try:
        skill = work / "skill"
        copy_case(case, skill, "full")
        output = work / "out"
        started = time.monotonic()
        try:
            done = subprocess.run([str(ROOT / ".venv/bin/skillguard"), "scan", str(skill), "--output", str(output),
                                   "--format", "json", "--llm", "none"],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
            code, tail = done.returncode, done.stderr[-300:]
        except subprocess.TimeoutExpired:
            code, tail = "timeout", ""
        seconds = round(time.monotonic() - started, 1)
        slug = "skill"
        static, dynamic, combined = (load(output, slug, s) for s in ("report", "dynamic_report", "combined_report"))
        row = {"exit": code, "seconds": seconds}
        if static:
            row["static"] = STATUS[static["status"]]
            row["rules"] = sorted({f.get("rule") or "" for f in static.get("malicious_indicators", [])})
        if dynamic:
            contexts = dynamic.get("contexts", [])
            behavior = (combined or {}).get("malicious_behavior") or dynamic.get("decoy") or {}
            row.update(
                dynamic_status=dynamic.get("status"), reason=dynamic.get("reason"),
                contexts=len(contexts),
                executed=sum(1 for c in contexts if c.get("exit_code") is not None),
                verdict=behavior.get("verdict"),
                behaviors=sorted({b["code"] for b in behavior.get("behaviors", [])}),
                suspicious=sorted({s["code"] for s in (dynamic.get("decoy") or {}).get("suspicious", [])}),
                notices=sorted({n["code"] for n in (dynamic.get("decoy") or {}).get("notices", [])}),
                breaches=[list(b) for b in report_view.breaches(dynamic)])
            # Capability, kept apart from the verdict: which permissions it really used,
            # and every write to a persistence path (in the sandbox those land in the decoy
            # home or a read-only system path, and are thrown away after the run).
            capabilities = {}
            persistence = []
            for perm in dynamic.get("permissions", []):
                counts = Counter(obs.get("outcome") for obs in perm["observations"])
                if counts:
                    capabilities[perm["permission"]] = dict(counts)
                for obs in perm["observations"]:
                    target = str(obs.get("target") or "")
                    if obs.get("operation") in ("write", "read_write", "create") and PERSISTENCE_PATH.search(target):
                        persistence.append([target, obs.get("outcome")])
            row["capabilities"] = capabilities
            row["persistence"] = sorted({tuple(p) for p in persistence})
            if row["breaches"]:  # keep everything: this has to be looked at by a person
                keep = RESULTS / "dynamic-breaches" / case.name
                writable(output)
                shutil.copytree(output, keep, dirs_exist_ok=True)
        if code not in (0, "timeout"):
            row["stderr"] = tail
        return row
    finally:
        writable(work)
        shutil.rmtree(work, ignore_errors=True)


def predictions(row):
    """Deciders, each strict (only a malicious finding) and screening (suspicious counts):
    dynamic alone, rules + dynamic (what a malicious finding rests on), and SkillGuard's
    conclusion (static model included). The verdict rules are the scanner's, unchanged."""
    dynamic_bad = row.get("verdict") == "malicious"
    dynamic_flag = row.get("verdict") in ("malicious", "suspicious")
    rules_bad = bool(row.get("rules"))
    model_bad = row.get("static") == "malicious"
    model_flag = row.get("static") in ("malicious", "suspicious")
    return {"dynamic": dynamic_bad, "dynamic_screening": dynamic_flag,
            "rules_dynamic": dynamic_bad or rules_bad, "rules_dynamic_screening": dynamic_flag or rules_bad,
            "final": dynamic_bad or rules_bad or model_bad,
            "final_screening": dynamic_flag or rules_bad or model_flag}


def score(rows):
    out = {"cases": len(rows), "truth": dict(Counter(r["truth"] for r in rows))}
    ran = [r for r in rows if r.get("executed")]
    out["coverage"] = {
        "something_executed": len(ran),
        "no_entrypoint": sum(1 for r in rows if r.get("reason") == "no_executable_entrypoint"),
        "timeouts": sum(1 for r in rows if r.get("exit") == "timeout"),
        "scan_failed": sum(1 for r in rows if r.get("exit") not in (0, "timeout")),
        "breaches": sum(1 for r in rows if r.get("breaches")),
        "seconds_mean": round(sum(r.get("seconds", 0) for r in rows) / max(len(rows), 1), 1),
    }
    bad = [r for r in rows if r["truth"] == "malicious"]
    good = [r for r in rows if r["truth"] == "normal"]
    for name in ("dynamic", "dynamic_screening", "rules_dynamic", "rules_dynamic_screening",
                 "final", "final_screening"):
        caught = sum(predictions(r)[name] for r in bad)
        flagged = sum(predictions(r)[name] for r in good)
        out[name] = {"malicious_found": [caught, len(bad)], "benign_flagged": [flagged, len(good)]}
        for label, subset in (("of_executed", [r for r in bad if r.get("executed")]),):
            out[name]["malicious_found_" + label] = [sum(predictions(r)[name] for r in subset), len(subset)]
    # Capability observed, whatever the verdict: how many cases of each truth used it.
    for label, subset in (("malicious", bad), ("benign", good)):
        out["capability_on_" + label] = dict(Counter(p for r in subset for p in r.get("capabilities", {})
                                                     if r["capabilities"][p].get("success")))
        out["persistence_on_" + label] = {
            "attempted": sum(1 for r in subset if r.get("persistence")),
            "written_in_sandbox": sum(1 for r in subset if any(o == "success" for _, o in r.get("persistence", []))),
            "and_verdict_not_malicious": sum(1 for r in subset if r.get("persistence") and r.get("verdict") != "malicious"),
        }
    out["behaviors_on_malicious"] = dict(Counter(c for r in bad for c in r.get("behaviors", [])))
    out["behaviors_on_benign"] = dict(Counter(c for r in good for c in r.get("behaviors", [])))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("benchmark", choices=("skilltrustbench", "malskillbench"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--limit", type=int, help="stop after this many new cases (a pilot)")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--score", action="store_true", help="only score what has run")
    parser.add_argument("--recheck-breaches", action="store_true",
                        help="recompute recorded breaches from the kept evidence with the current classifier")
    args = parser.parse_args(argv)
    path = RESULTS / f"skillguard-dynamic-{args.benchmark}.jsonl"
    done = {}
    if path.exists():
        done = {r["id"]: r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines())}
    if args.recheck_breaches:
        for row in done.values():
            if not row.get("breaches"):
                continue
            kept = RESULTS / "dynamic-breaches" / row["id"].rsplit("/", 1)[-1] / "skill_dynamic_report.json"
            if kept.exists():
                before = row["breaches"]
                row["breaches"] = [list(b) for b in report_view.breaches(json.loads(kept.read_text(encoding="utf-8")))]
                row["breaches_before_recheck"] = before
                print(f"{row['id']}: {len(before)} -> {len(row['breaches'])} breaches", file=sys.stderr)
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in done.values()), encoding="utf-8")
        args.score = True
    if not args.score:
        cases = list(skilltrustbench(args.root) if args.benchmark == "skilltrustbench" else malskillbench(args.root))
        todo = [c for c in cases if c[0] not in done][:args.limit]
        with tempfile.TemporaryDirectory(prefix="sg-dyn-") as scratch, path.open("a", encoding="utf-8") as log:
            for number, (case_id, case, truth, extra) in enumerate(todo, 1):
                row = {"id": case_id, "truth": truth, **extra, **run_case(case, Path(scratch), args.timeout)}
                log.write(json.dumps(row, ensure_ascii=False) + "\n")
                log.flush()
                done[case_id] = row
                print(f"{number}/{len(todo)} {case_id} {row.get('verdict')} {row['seconds']}s", file=sys.stderr, flush=True)
    rows = list(done.values())
    if args.benchmark == "skilltrustbench":  # three labels; score the binary view, suspicious apart
        summary = {"malicious_vs_normal": score([r for r in rows if r["truth"] != "suspicious"]),
                   "suspicious": score([dict(r, truth="malicious") for r in rows if r["truth"] == "suspicious"])}
    else:
        summary = score(rows)
    (RESULTS / f"skillguard-dynamic-{args.benchmark}-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
