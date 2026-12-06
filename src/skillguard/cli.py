"""Command line interface for SkillGuard."""

import argparse
from pathlib import Path

from .static.cli import _batch
from .static.report import write_reports
from .static.scanner import scan_skill


def main(argv=None):
    parser = argparse.ArgumentParser(prog="skillguard")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan")
    scan.add_argument("target", type=Path)
    scan.add_argument("--static-only", action="store_true")
    scan.add_argument("--format", choices=("all", "json", "markdown"), default="all")
    scan.add_argument("--language", choices=("zh-TW", "en"), default="zh-TW")
    batch = commands.add_parser("batch")
    batch.add_argument("target", type=Path)
    selftest = commands.add_parser("dynamic-selftest")
    for command in (scan, batch, selftest):
        command.add_argument("--output", type=Path, required=True)
    for command in (scan, selftest):
        command.add_argument("--strace", default="strace")
    args = parser.parse_args(argv)

    try:
        if args.command == "batch":
            return _batch(args.target, args.output.resolve())
        if args.command == "dynamic-selftest":
            from .dynamic.dynamic import main as dynamic_main

            return dynamic_main(["--mode", "baseline", "--output", str(args.output),
                                 "--strace", args.strace])

        result = scan_skill(args.target)
        language = None if args.format == "json" else args.language
        paths = write_reports(result, args.output, language, True)
        print(f"SkillGuard Static Analysis — {result['status']}")
        for path in paths:
            print(f"- {path}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
