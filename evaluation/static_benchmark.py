"""SkillGuard's static analysis (rules + classifier) on public benchmarks, read-only.

    python evaluation/static_benchmark.py skilltrustbench input/skilltrustbench/skilltrustbench_556_v1_1
    python evaluation/static_benchmark.py malskillbench /path/to/MalSkillBench

Nothing in a case is executed: each case is copied to a scratch folder and only
parsed. Files that would give the answer away are left out of the copy
(SkillTrustBench's VETTING_REPORT.txt and the manifests). Two scopes:
  manifest  SKILL.md only, the input the Cisco and SkillSpector runs got
  full      the whole folder, as SkillGuard reads a Skill in use

Two deciders: "model" is SkillGuard's verdict (rules + text classifier); "rules"
counts a case as malicious only when a hand-written rule found a malicious
indicator. The classifier may have been trained on parts of these benchmarks
(its README speaks of a fixed validation set and a held-out set, and the
split lists are not in the repository), so its scores are an upper bound;
the rules cannot have memorised cases.

Scoring follows evaluation/public_classification.py: three-class accuracy and
macro-F1, plus the binary "flagged" view (suspicious or malicious counts as
positive, "screening") and the strict view (only malicious counts).
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from skillguard.static.scanner import scan_skill  # noqa: E402

STATUS = {"MALICIOUS_INDICATORS_DETECTED": "malicious", "SUSPICIOUS": "suspicious",
          "NO_SUSPICIOUS_BEHAVIOR": "normal"}
ANSWER_FILES = {"VETTING_REPORT.txt"}


# The labels the Cisco and SkillSpector runs were scored against: the pinned public
# index (sha256 below), as recorded in the literal control's results. The archive's
# own case_manifest.jsonl differs from it in 5 labels.
INDEX_SHA256 = "c4f2e3dec78220e47949e84686c6b7ca60d150fba61486261d15500cbc6fec5e"
PINNED_TRUTH = ROOT / "evaluation/results/skilltrustbench-literal.jsonl"


def pinned_truth():
    records = [json.loads(line) for line in PINNED_TRUTH.read_text(encoding="utf-8").splitlines()]
    if records[0].get("index_sha256") != INDEX_SHA256:
        raise ValueError("the recorded labels are not from the pinned SkillTrustBench index")
    return {r["id"]: r["truth"] for r in records if r.get("type") == "case"}


def skilltrustbench(root):
    root = Path(root)
    truth = pinned_truth()
    for case_id in sorted(truth):
        yield case_id, root / "cases" / case_id, truth[case_id], {}


def malskillbench(root):
    """Dataset/Skills/benign and Dataset/Skills/malware. Generated samples carry their
    taxonomy in the name (name__CI_B4); the rest are wild or bundled test samples."""
    skills = Path(root) / "Dataset" / "Skills"
    for group in ("benign", "malware"):
        for case in sorted(p for p in (skills / group).iterdir() if p.is_dir()):
            truth = "normal" if group == "benign" else "malicious"
            split = ("benign" if group == "benign" else
                     "generated_" + case.name.rsplit("__", 1)[1].split("_")[0] if "__" in case.name else "wild_or_test")
            yield f"{group}/{case.name}", case, truth, {"split": split}


def copy_case(case, destination, scope):
    destination.mkdir(parents=True)
    if scope == "manifest":
        manifest = next((p for p in (case / "SKILL.md", case / "skill.md") if p.is_file()), None)
        if manifest:
            shutil.copyfile(manifest, destination / "SKILL.md")
        return
    for path in case.rglob("*"):
        if path.name in ANSWER_FILES or path.is_symlink() or not path.is_file():
            continue
        target = destination / path.relative_to(case)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def predict(case, scope, scratch):
    folder = scratch / "case"
    shutil.rmtree(folder, ignore_errors=True)
    copy_case(case, folder, scope)
    try:
        report = scan_skill(folder)
    except Exception as exc:  # a case the scanner cannot read is reported, not dropped
        return None, f"{type(exc).__name__}: {exc}"
    rules = "malicious" if any(f["is_malicious_indicator"] for f in report["findings"]) else "normal"
    return {"model": STATUS[report["status"]], "rules": rules}, None


def f1(cases, label, positive=None):
    positive = positive or {label}
    tp = sum(c["truth"] == label and c["prediction"] in positive for c in cases)
    fp = sum(c["truth"] != label and c["prediction"] in positive for c in cases)
    fn = sum(c["truth"] == label and c["prediction"] not in positive for c in cases)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return (2 * precision * recall / (precision + recall) if precision + recall else 0.0), tp, tp + fn


def score(cases, labels):
    scored = [c for c in cases if c["prediction"]]
    out = {"cases": len(cases), "scored": len(scored), "skipped": len(cases) - len(scored)}
    if "suspicious" in labels:  # three classes
        out["accuracy"] = sum(c["truth"] == c["prediction"] for c in scored) / len(scored)
        out["macro_f1"] = sum(f1(scored, label)[0] for label in labels) / len(labels)
        _, tp, total = f1(scored, "malicious")
        out["malicious_recall"] = [tp, total]
    for name, positive in (("screening", {"suspicious", "malicious"}), ("strict", {"malicious"})):
        binary = [dict(c, truth="malicious" if c["truth"] != "normal" else "normal",
                       prediction="malicious" if c["prediction"] in positive else "normal") for c in scored]
        if "suspicious" in labels:  # screening: a suspicious truth also counts as positive
            if name == "strict":
                binary = [dict(b, truth="malicious" if c["truth"] == "malicious" else "normal")
                          for b, c in zip(binary, scored)]
        f_mal, tp, total = f1(binary, "malicious")
        f_ben = f1(binary, "normal")[0]
        benign = [b for b in binary if b["truth"] == "normal"]
        out[name] = {"accuracy": sum(b["truth"] == b["prediction"] for b in binary) / len(binary),
                     "macro_f1": (f_mal + f_ben) / 2, "malicious_recall": [tp, total],
                     "false_positive": [sum(b["prediction"] == "malicious" for b in benign), len(benign)]}
    return out


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("benchmark", choices=("skilltrustbench", "malskillbench"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--scope", choices=("manifest", "full"), action="append")
    parser.add_argument("--output", type=Path, default=ROOT / "evaluation/results")
    args = parser.parse_args(argv)
    source = (skilltrustbench(args.root) if args.benchmark == "skilltrustbench"
              else malskillbench(args.root))
    cases = list(source)
    labels = ("normal", "suspicious", "malicious") if args.benchmark == "skilltrustbench" else ("normal", "malicious")
    summary = {"benchmark": args.benchmark,
               "truth": dict(Counter(truth for _, _, truth, _ in cases))}
    tag = args.benchmark
    with tempfile.TemporaryDirectory(prefix="sg-bench-") as scratch:
        for scope in args.scope or ("manifest", "full"):
            results = []
            for number, (case_id, case, truth, extra) in enumerate(cases, 1):
                prediction, error = predict(case, scope, Path(scratch))
                results.append({"id": case_id, "truth": truth, "error": error, **(prediction or {}), **extra})
                if number % 500 == 0:
                    print(f"{scope}: {number}/{len(cases)}", file=sys.stderr)
            path = args.output / f"skillguard-static-{tag}-{scope}.jsonl"
            path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in results), encoding="utf-8")
            summary[scope] = {}
            for decider in ("model", "rules"):
                view = [dict(r, prediction=r.get(decider)) for r in results]
                summary[scope][decider] = score(view, labels)
                if args.benchmark == "malskillbench":
                    summary[scope][decider]["by_split"] = {
                        split: score([v for v in view if v["split"] == split], labels)["strict"]["malicious_recall"]
                        for split in sorted({v["split"] for v in view}) if split != "benign"}
    (args.output / f"skillguard-static-{tag}-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
