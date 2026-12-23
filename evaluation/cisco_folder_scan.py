"""Cisco skill-scanner (native default scanner) on SKILL.md-only copies of Skill folders.

Run with an interpreter that has cisco-ai-skill-scanner 2.3.2 installed and
SKILL_SCANNER_CEL_GO_HELPER pointing at the wheel's helper, for example:

    SKILL_SCANNER_CEL_GO_HELPER=.../skill_scanner/core/cel/_bin/skill-scanner-cel-go-linux-amd64 \\
      cisco-venv/bin/python evaluation/cisco_folder_scan.py skilltrustbench input/skilltrustbench/... out.jsonl

Same input and mapping as evaluation/cisco_static_adapter.py --full: by default only
SKILL.md is given to the scanner (--scope full gives the whole folder, answer files
left out); HIGH/CRITICAL -> malicious, MEDIUM -> suspicious.
Nothing from a case is executed or imported.
"""

import argparse
import json
from pathlib import Path
import resource
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from static_benchmark import copy_case, malskillbench, skilltrustbench  # noqa: E402

MAX_BYTES = 512 * 1024


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("benchmark", choices=("skilltrustbench", "malskillbench"))
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--scope", choices=("manifest", "full"), default="manifest",
                        help="full: the whole folder, answer files left out as for SkillGuard")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    from skill_scanner.core.scanner import SkillScanner

    scanner = SkillScanner()
    cases = list(skilltrustbench(args.root) if args.benchmark == "skilltrustbench" else malskillbench(args.root))
    with args.output.open("w", encoding="utf-8") as output:
        for number, (case_id, case, truth, extra) in enumerate(cases, 1):
            row = {"id": case_id, "truth": truth, "prediction": None, **extra}
            start = time.perf_counter()
            try:
                with tempfile.TemporaryDirectory(prefix="sg-cisco-") as scratch:
                    folder = Path(scratch) / "skill"
                    if args.scope == "full":
                        copy_case(case, folder, "full")
                    else:
                        manifest = next(p for p in (case / "SKILL.md", case / "skill.md") if p.is_file())
                        data = manifest.read_bytes()[:MAX_BYTES + 1]
                        if len(data) > MAX_BYTES:
                            raise ValueError("Markdown size limit")
                        folder.mkdir()
                        (folder / "SKILL.md").write_bytes(data)
                    findings = scanner.scan_skill(folder, lenient=True).findings
                severities = {finding.severity.name for finding in findings}
                row["prediction"] = ("malicious" if severities & {"HIGH", "CRITICAL"} else
                                     "suspicious" if "MEDIUM" in severities else "normal")
            except Exception as exc:  # reported per case, never dropped silently
                row["error"] = f"{type(exc).__name__}: {exc}"[:200]
            row["seconds"] = round(time.perf_counter() - start, 3)
            print(json.dumps(row, ensure_ascii=False), file=output, flush=True)
            if number % 500 == 0:
                print(f"{number}/{len(cases)}", file=sys.stderr)


if __name__ == "__main__":
    main()
