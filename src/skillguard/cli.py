"""Command line interface for SkillGuard."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from .combined import build_combined_report, write_json_report
from .static.cli import _batch
from .static.report import build_report, write_reports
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

        output = args.output.resolve()
        if output.is_relative_to(args.target.resolve()):
            raise ValueError("Output must be outside the skill directory.")
        if not args.static_only and args.target.is_symlink():
            raise ValueError("Dynamic scanning requires a skill directory rather than a symlink.")
        result = scan_skill(args.target)
        static = build_report(result)
        slug = static["skill"]
        output.mkdir(parents=True, exist_ok=True)
        language = None if args.format == "json" else args.language
        with TemporaryDirectory(dir=output) as staging:
            paths = [path.replace(output / path.name)
                     for path in write_reports(result, Path(staging), language, True)]

        dynamic = None
        if not args.static_only:
            from .dynamic.permissions import build_dynamic_report
            from .dynamic.skill_profile import profile_skill, read_static_report

            intake = read_static_report(output / f"{slug}_report.json")
            artifact_root = output / f"{slug}-artifacts"
            artifact_root.mkdir(mode=0o700, exist_ok=True)
            if artifact_root.is_symlink():
                raise ValueError("The dynamic artifact directory must be a real directory.")
            with TemporaryDirectory(dir=artifact_root, prefix=".pending-") as staging:
                artifacts = Path(staging)
                # profile_skill creates a private output directory for each run.
                run = artifacts / "run"
                profile = profile_skill(args.target, run, slug, intake["hints"], args.strace)
                destination = artifact_root / artifacts.name.removeprefix(".pending-")
                run.rename(destination)
            dynamic = build_dynamic_report(profile)
            dynamic["coverage"]["artifacts"] = destination.relative_to(output).as_posix()
            path = output / f"{slug}_dynamic_report.json"
            write_json_report(path, dynamic)
            paths.append(path)

        path = output / f"{slug}_combined_report.json"
        write_json_report(path, build_combined_report(static, dynamic))
        paths.append(path)
        print(f"SkillGuard Static Analysis — {result['status']}")
        for path in paths:
            print(f"- {path}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
