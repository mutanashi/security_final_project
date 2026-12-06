"""Command line interface for static-only scanning."""

import argparse
import sys
from pathlib import Path

from .report import report_slug, write_reports, write_summary
from .scanner import scan_skill

LABELS = ("benign", "malicious")


def _directories(root: Path):
    for path in sorted(root.iterdir()):
        if path.name != "__pycache__" and not path.is_symlink() and path.is_dir():
            yield path


def _batch(target: Path, output: Path) -> int:
    jobs = []
    for path in _directories(target):
        if path.resolve() == output:
            continue
        if path.name in LABELS:
            jobs.extend((skill, path.name) for skill in _directories(path) if skill.resolve() != output)
        else:
            jobs.append((path, None))
    if not jobs:
        raise ValueError(f"No Skill directories found in {target}")

    samples = []
    used_names = set()
    failed = False
    for skill, label in jobs:
        try:
            result = scan_skill(skill)
            slug = report_slug(result).casefold()
            if slug in used_names:
                raise ValueError("Duplicate report filename. Use unique Skill directory names.")
            write_reports(result, output)
            used_names.add(slug)
        except (OSError, ValueError) as exc:
            print(f"Skipped {skill}: {exc}", file=sys.stderr)
            failed = True
            continue
        samples.append({
            "id": skill.relative_to(target).as_posix(),
            "name": result["skill"]["name"],
            "expected_label": label,
            "detected": result["status"] != "NO_SUSPICIOUS_BEHAVIOR",
            "status": result["status"],
            "permissions": [item["permission"] for item in result["permissions"]],
        })
    summary = write_summary(samples, output)
    print(f"Scanned {len(samples)}/{len(jobs)} Skills. Summary: {summary}")
    return int(failed)


def main(argv=None):
    """Run a single scan or a batch from command-line arguments."""
    parser = argparse.ArgumentParser(prog="skillguard", description="Static-only AI Skill security inspection")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("target", type=Path)
    scan.add_argument("--output", type=Path, default=Path("reports"))
    scan.add_argument("--format", choices=("all", "json", "markdown"), default="all")
    scan.add_argument("--language", choices=("zh-TW", "en"), default="zh-TW")
    batch = sub.add_parser("batch")
    batch.add_argument("target", type=Path)
    batch.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)
    try:
        if args.command == "batch":
            return _batch(args.target, args.output.resolve())

        result = scan_skill(args.target)
        language = args.language if args.format != "json" else None
        paths = write_reports(result, args.output, language, args.format != "markdown")
        print(f"SkillGuard Static Analysis — {result['status']}")
        for path in paths:
            print(f"- {path}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
