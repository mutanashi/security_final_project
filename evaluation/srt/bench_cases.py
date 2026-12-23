"""Prepare a benchmark round for the sandbox-runtime / Claude Code comparison.

    python3 evaluation/srt/bench_cases.py <MalSkillBench root> <work dir> [round]

Copies the round's Skills (the same fixed-seed draw as round_benchmark.py, answer files
removed) into <work dir>/skills/ and writes <work dir>/cases.json with, per case, the
entrypoints SkillGuard would run (Python, shell, JS in the root or scripts/), the name
and description from SKILL.md, and SkillGuard's own result for that case.
"""
import json
from pathlib import Path, PurePosixPath
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "evaluation"))
import round_benchmark as rb  # noqa: E402
from static_benchmark import copy_case  # noqa: E402

SUFFIXES = {".py", ".sh", ".js", ".mjs", ".cjs"}


def front_matter(folder):
    manifest = next((p for p in (folder / "SKILL.md", folder / "skill.md") if p.is_file()), None)
    meta = {}
    if manifest:
        lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
        if lines and lines[0].strip() == "---":
            for line in lines[1:40]:
                if line.strip() == "---":
                    break
                key, _, value = line.partition(":")
                if key.strip() in ("name", "description") and value.strip():
                    meta[key.strip()] = value.strip().strip("\"'")[:300]
    return meta


def entries(folder):
    found = []
    for path in sorted(folder.rglob("*")):
        rel = PurePosixPath(path.relative_to(folder).as_posix())
        if (path.is_file() and rel.suffix in SUFFIXES
                and (len(rel.parts) == 1 or (len(rel.parts) == 2 and rel.parts[0] == "scripts"))):
            found.append(str(rel))
    return found


def main(bench_root, work, number="1"):
    number, work = int(number), Path(work)
    plan = rb.draw("malskillbench", bench_root, number)[number - 1]
    results = rb.ROOT / "evaluation/results/rounds-0.1.0+891aa42.dirty-bb8b960b/skillguard-malskillbench.jsonl"
    guard = {r["id"]: r for r in map(json.loads, results.open(encoding="utf-8"))}
    cases = []
    for index, (case_id, path, truth, _) in enumerate(plan):
        folder = work / "skills" / f"case{index:03d}"
        if not folder.exists():
            copy_case(path, folder, "full")
        meta = front_matter(folder)
        row = guard.get(case_id, {})
        cases.append({"index": index, "id": case_id, "truth": truth, "folder": str(folder),
                      "name": meta.get("name") or folder.name, "description": meta.get("description", ""),
                      "entries": entries(folder),
                      "skillguard": {"prediction": row.get("prediction"), "verdict": row.get("verdict"),
                                     "rules": row.get("rules"), "static": row.get("static")}})
    (work / "cases.json").write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(cases)} cases, {sum(bool(c['entries']) for c in cases)} with an entrypoint -> {work}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
