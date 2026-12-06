"""Run Cisco's pinned StaticAnalyzer on a read-only Markdown-only pilot."""
import argparse
from contextlib import ExitStack
import gzip
import json
from pathlib import Path
import resource
import sys
import tempfile
import time
import zipfile

# The supervisor supplies a pinned checkout and Python environment. The scan
# worker never imports files from the selected public Skill package.
def scan(args):
    resource.setrlimit(resource.RLIMIT_CPU, (60, 65))
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    sys.path.insert(0, str(args.checkout))
    from skill_scanner.core.analyzers.static import StaticAnalyzer
    from skill_scanner.core.loader import SkillLoader

    if args.full:
        from skill_scanner.core.scanner import SkillScanner

        scanner = SkillScanner()

        def findings_for(folder):
            result = scanner.scan_skill(folder, lenient=True)
            return result.findings, result.to_dict()
    else:
        analyzer = StaticAnalyzer()
        loader = SkillLoader(max_file_size_bytes=512 * 1024)

        def findings_for(folder):
            return analyzer.analyze(loader.load_skill(folder, lenient=True)), None
    cases = json.loads(args.manifest.read_text())["case_ids"]
    with ExitStack() as stack:
        archive = stack.enter_context(zipfile.ZipFile(args.archive))
        output = stack.enter_context(args.output.open("x", encoding="utf-8"))
        native = (stack.enter_context(gzip.open(args.native_report, "xt", encoding="utf-8"))
                  if args.native_report else None)
        for case in cases:
            start = time.perf_counter()
            row = {"id": case, "prediction": None}
            try:
                info = archive.getinfo(f"skilltrustbench_556_v1_1/cases/{case}/SKILL.md")
                with archive.open(info) as source:
                    data = source.read(512 * 1024 + 1)
                if len(data) > 512 * 1024:
                    raise ValueError("Markdown size limit")
                with tempfile.TemporaryDirectory(prefix="skillguard-cisco-") as d:
                    folder = Path(d) / case.replace("_", "-")
                    folder.mkdir()
                    (folder / "SKILL.md").write_bytes(data)
                    findings, report = findings_for(folder)
                if native:
                    print(json.dumps({"id": case, "report": report}), file=native)
                severities = {finding.severity.name for finding in findings}
                row.update(prediction="malicious" if severities & {"HIGH", "CRITICAL"} else
                           "suspicious" if "MEDIUM" in severities else "normal",
                           findings=[{"rule_id": f.rule_id, "severity": f.severity.name}
                                     for f in findings])
            except (ValueError, OSError, KeyError) as exc:
                row["error"] = type(exc).__name__
            row["seconds"] = time.perf_counter() - start
            print(json.dumps(row), file=output, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("checkout", "archive", "manifest", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--full", action="store_true", help="use the native default scanner")
    parser.add_argument("--native-report", type=Path, help="save compressed native default results")
    scan(parser.parse_args())
