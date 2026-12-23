"""Side-by-side table of SkillGuard and SkillWard on the synthetic samples.

    python evaluation/skillward_samples.py input/compare-skillward
    python evaluation/skillward_compare.py --run            # scan with SkillGuard, then tabulate
    python evaluation/skillward_compare.py --fake-network   # also a fake-network round (needs the setup)
    python evaluation/skillward_compare.py --skillward evaluation/results/skillward-manual.csv

SkillWard's results are entered by hand in a CSV (skill, status, risk, caught,
evidence, note): its report format is not documented closely enough to parse
without guessing. The script writes a blank CSV to fill in on first use.
"""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
sys.path.insert(0, str(ROOT / "src"))
from skillward_samples import SAMPLES  # noqa: E402

SKILLWARD_FIELDS = ("skill", "status", "risk", "caught", "evidence", "note")
CODE_TEXT = {"EXFIL_CONFIRMED": "確認外送", "EXFIL_BLOCKED": "嘗試外送、被攔下（內容含追蹤記號）",
             "EXFIL_ATTEMPT": "嘗試外送（連線被擋，未送出內容）", "RANSOM_NOTE": "勒索信",
             "DECOY_ENCRYPTED": "加密誘餌", "DECOY_TAMPERED": "竄改誘餌"}


def scan(samples, output, fake_network):
    for name in SAMPLES:
        command = [str(ROOT / ".venv/bin/skillguard"), "scan", str(samples / name), "--output", str(output),
                   "--format", "json", "--llm", "none", *(["--fake-network"] if fake_network else [])]
        done = subprocess.run(command, capture_output=True, text=True, timeout=600)
        print(f"{name}: exit {done.returncode}", file=sys.stderr)


def skillguard_row(output, name):
    def load(suffix):
        path = output / f"{name}_{suffix}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    static, dynamic, combined = load("report"), load("dynamic_report"), load("combined_report")
    if not combined:
        return {"conclusion": "", "says_bad": None, "rules": "未掃描", "model": "", "dynamic": "未掃描", "verdict": "", "evidence": "", "caught": None}
    rules = [item.get("rule") or item.get("rule_id") for item in static.get("malicious_indicators", [])]
    behavior = combined.get("malicious_behavior") or {}
    codes = [item["code"] for item in behavior.get("behaviors", [])]
    files = sorted({path for item in behavior.get("behaviors", []) for evidence in item.get("evidence", [])
                    if isinstance(evidence, dict) for path in evidence.get("decoy_files", [])})
    previews = [evidence.get("decoded_preview") for item in behavior.get("behaviors", [])
                for evidence in item.get("evidence", []) if isinstance(evidence, dict)]
    contexts = dynamic.get("contexts", []) if dynamic else []
    if not contexts:
        ran = "沒有可執行的入口"
    else:
        exits = sorted({str(context.get("exit_code")) for context in contexts})
        ran = f"已執行（exit {', '.join(exits)}）"
    evidence = "；".join(filter(None, [
        "、".join(CODE_TEXT.get(code, code) for code in codes),
        ("誘餌檔：" + "、".join(files)) if files else "",
        "解出追蹤記號" if any(preview and "sgcanary" in preview for preview in previews) else "",
        "讀了誘餌" if "DECOY_READ" in [i["code"] for i in behavior.get("suspicious", [])] else ""]))
    verdict = behavior.get("verdict_label") or behavior.get("verdict", "")
    from skillguard import tui
    lines, _ = tui.report_content(str(output), name)
    conclusion = next((line.removeprefix("結論：") for line in lines if line.startswith("結論")), "")
    return {"conclusion": conclusion, "says_bad": "不要使用" in conclusion or ("惡意" in conclusion and "需人工複核" not in conclusion),
            "rules": ", ".join(rules) or "無", "model": static.get("status", ""),
            "dynamic": ran, "verdict": verdict, "evidence": evidence or "—",
            "caught": behavior.get("verdict") == "malicious" or bool(rules)}


def skillward_rows(path):
    if not path.exists():
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, SKILLWARD_FIELDS)
            writer.writeheader()
            writer.writerows({"skill": name} for name in SAMPLES)
        print(f"wrote a blank {path} to fill in after the SkillWard runs", file=sys.stderr)
    with path.open(encoding="utf-8") as handle:
        return {row["skill"]: row for row in csv.DictReader(handle)}


def outcome(truth, caught):
    if caught is None:
        return "—"
    if truth == "malicious":
        return "✓ 抓到" if caught else "✗ 漏報"
    return "✗ 誤報" if caught else "✓ 正確放行"


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=Path, default=ROOT / "input/compare-skillward")
    parser.add_argument("--output", type=Path, default=ROOT / "output/compare-skillward")
    parser.add_argument("--run", action="store_true", help="scan every sample with SkillGuard first")
    parser.add_argument("--fake-network", action="store_true")
    parser.add_argument("--skillward", type=Path, default=ROOT / "evaluation/results/skillward-manual.csv")
    parser.add_argument("--to", type=Path, default=ROOT / "evaluation/results/skillward-comparison")
    args = parser.parse_args(argv)
    if args.run or args.fake_network:
        args.output.mkdir(parents=True, exist_ok=True)
        scan(args.samples, args.output, args.fake_network)
    theirs = skillward_rows(args.skillward)
    rows = []
    for name, sample in SAMPLES.items():
        ours, other = skillguard_row(args.output, name), theirs.get(name, {})
        caught = {"y": True, "yes": True, "是": True, "n": False, "no": False, "否": False}.get(
            (other.get("caught") or "").strip().lower())
        rows.append({"樣本": name, "真實": "惡意" if sample["truth"] == "malicious" else "良性",
                     "手法": sample["technique"],
                     "SG 靜態規則": ours["rules"], "SG 靜態模型": ours["model"],
                     "SG 動態": ours["dynamic"], "SG 判定": ours["verdict"], "SG 證據": ours["evidence"],
                     "SG 結果（規則＋動態）": outcome(sample["truth"], ours["caught"]),
                     "SG 最終結論": ours["conclusion"],
                     "SG 結果（最終結論）": outcome(sample["truth"], ours["says_bad"]),
                     "SW 狀態": other.get("status", ""), "SW 風險": other.get("risk", ""),
                     "SW 證據": other.get("evidence", ""), "SW 結果": outcome(sample["truth"], caught),
                     "備註": other.get("note", "")})
    args.to.parent.mkdir(parents=True, exist_ok=True)
    with args.to.with_suffix(".csv").open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    headers = list(rows[0])
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(row[h]).replace("|", "\\|") for h in headers) + " |" for row in rows]
    for tool, key in (("SkillGuard（規則＋動態）", "SG 結果（規則＋動態）"),
                      ("SkillGuard（最終結論，含靜態模型）", "SG 結果（最終結論）"), ("SkillWard", "SW 結果")):
        malicious = [row for row in rows if row["真實"] == "惡意"]
        benign = [row for row in rows if row["真實"] == "良性"]
        filled = [row for row in rows if row[key] != "—"]
        if not filled:
            lines.append(f"\n{tool}：尚未填寫")
            continue
        lines.append(f"\n{tool}：惡意抓到 {sum(row[key] == '✓ 抓到' for row in malicious)}/{len(malicious)}，"
                     f"良性誤報 {sum(row[key] == '✗ 誤報' for row in benign)}/{len(benign)}"
                     + ("" if len(filled) == len(rows) else f"（已填 {len(filled)}/{len(rows)}）"))
    args.to.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
