"""Command line interface for SkillGuard."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .combined import build_combined_report, write_json_report
from .dynamic import deps
from .dynamic.policy import PERMISSIONS
from . import settings as settings_module
from . import workspace
from .static import scanner
from .static.cli import _batch
from .static.report import build_report, write_reports
from .static.scanner import scan_skill


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv in ([], ["menu"]):
        from .tui import main as menu_main

        return menu_main()
    parser = argparse.ArgumentParser(
        prog="skillguard", epilog="Run `skillguard` with no arguments for the interactive menu.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("menu", help="interactive terminal menu (same as no arguments)")
    scan = commands.add_parser("scan")
    scan.add_argument("target", type=Path)
    scan.add_argument("--static-only", action="store_true")
    scan.add_argument("--format", choices=("all", "json", "markdown"), default="all")
    scan.add_argument("--language", choices=("zh-TW", "en"), default="zh-TW")
    scan.add_argument("--allow", choices=sorted(PERMISSIONS), action="append", default=[],
                      help="grant an extra sandbox permission (repeatable); default denies all")
    scan.add_argument("--deps", choices=deps.MODES, default="none",
                      help="install requirements.txt from SkillGuard's package store before running "
                           "(offline: store only; download: fetch missing wheels first)")
    scan.add_argument("--deps-dir", type=Path, default=None,
                      help="SkillGuard package store (default: setting deps.dir, SKILLGUARD_DEPS_DIR or ./deps)")
    config = commands.add_parser("config", help="show or change saved settings (with undo)")
    config_actions = config.add_subparsers(dest="action", required=True)
    config_actions.add_parser("show")
    config_actions.add_parser("path")
    config_actions.add_parser("init", help="write the current settings file if it is missing")
    setter = config_actions.add_parser("set")
    setter.add_argument("key", choices=sorted(settings_module.SPEC))
    setter.add_argument("value")
    resetter = config_actions.add_parser("reset", help="restore one key, or all keys, to the defaults")
    resetter.add_argument("key", nargs="?", choices=sorted(settings_module.SPEC))
    config_actions.add_parser("undo", help="restore the settings before the last change")
    store = commands.add_parser("deps", help="manage SkillGuard's isolated package store")
    store.add_argument("action", choices=("list", "clean"))
    store.add_argument("--deps-dir", type=Path, default=None)
    fetch = commands.add_parser("fetch", help="git clone a skill repo into input/ (runs nothing from it)")
    fetch.add_argument("url", help="https://host/owner/repo or git@host:owner/repo")
    fetch.add_argument("--name", help="folder name under input/ (default: the repo name)")
    batch = commands.add_parser("batch")
    batch.add_argument("target", type=Path)
    selftest = commands.add_parser("dynamic-selftest")
    scan.add_argument("--output", type=Path, default=None,
                      help="report folder (default: output/<skill folder name>)")
    for command in (batch, selftest):
        command.add_argument("--output", type=Path, required=True)
    for command in (scan, selftest):
        command.add_argument("--strace", default="strace")
    report = commands.add_parser("report", help="rebuild detection reports offline")
    report.add_argument("output", type=Path)
    report.add_argument("--skill")
    args = parser.parse_args(argv)

    try:
        from . import policy_adapter as adapter
        if args.command == "report":
            from .permission_review import find_skills
            names = [args.skill] if args.skill else find_skills(args.output)
            if not names:
                raise ValueError("找不到靜態報告")
            for name in names:
                print(adapter.generate(args.output, name))
                for key in ("html", "policy"):
                    print(adapter.paths(args.output, name)[key])
            return 0
        settings = settings_module.Settings()
        for problem in settings.problems:
            print(f"warning: {problem}", file=sys.stderr)
        if args.command == "config":
            return _config(settings, args)
        scanner.configure_limits(**settings.scan_limits())
        default_store = Path(settings["deps.dir"]) if settings["deps.dir"] else deps.default_store()
        if args.command == "fetch":
            destination = workspace.fetch(args.url, args.name)
            skills = workspace.find_skills(destination)
            print(f"fetched into {destination}")
            for folder in skills:
                print(f"  skill: {folder}")
            if not skills:
                print(f"  no {workspace.SKILL_FILE} found within 3 levels")
            return 0
        if args.command == "batch":
            return _batch(args.target, args.output.resolve())
        if args.command == "deps":
            path = deps.open_store(args.deps_dir or default_store)
            if args.action == "clean":
                print(f"removed {deps.clean_store(path)} wheels from {path}")
            else:
                listing = deps.list_store(path)
                print(f"store: {listing['store']}")
                print(f"pip:   {listing['pip'] or 'missing (run ./bootstrap.sh)'}")
                for wheel in listing["wheels"]:
                    print(f"  {wheel['file']}  {wheel['size']:,} bytes")
                print(f"{len(listing['wheels'])} wheels; npm cache {listing['npm_cache_bytes']:,} bytes")
            return 0
        if args.command == "dynamic-selftest":
            from .dynamic.dynamic import main as dynamic_main

            return dynamic_main(["--mode", "baseline", "--output", str(args.output),
                                 "--strace", args.strace])

        output = (args.output or workspace.default_output(args.target)).resolve()
        if output.is_relative_to(args.target.resolve()):
            raise ValueError("Output must be outside the skill directory.")
        if args.static_only and (args.allow or args.deps != "none"):
            raise ValueError("--allow and --deps apply only to dynamic scanning.")
        deps_store = None
        if args.deps != "none":
            deps_store = deps.open_store(args.deps_dir or default_store)
            if deps_store.resolve().is_relative_to(args.target.resolve()):
                raise ValueError("The package store must be outside the skill directory.")
        if not args.static_only and args.target.is_symlink():
            raise ValueError("Dynamic scanning requires a skill directory rather than a symlink.")
        result = scan_skill(args.target)
        static = build_report(result)
        slug = static["skill"]
        output.mkdir(parents=True, exist_ok=True)
        adapter.start_scan(output, slug)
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
                if os.getenv("SKILLGUARD_DEMO_VM"):
                    from .demo_vm import run_demo
                    if args.allow or args.deps != "none" or args.strace != "strace":
                        raise ValueError("示範 VM 僅支援預設沙箱權限、不安裝相依套件及內建 strace")
                    try:
                        profile = run_demo(Path(os.environ["SKILLGUARD_DEMO_VM"]).resolve(),
                                           args.target, run, slug, intake["hints"], settings.sandbox_limits())
                    except subprocess.SubprocessError as exc:
                        raise ValueError(f"示範 VM 未完成：{exc}") from exc
                else:
                    profile = profile_skill(args.target, run, slug, intake["hints"], args.strace,
                                            frozenset(args.allow), args.deps, deps_store,
                                            settings.sandbox_limits())
                destination = artifact_root / artifacts.name.removeprefix(".pending-")
                run.rename(destination)
            dynamic = build_dynamic_report(profile)
            dynamic["coverage"]["artifacts"] = destination.relative_to(output).as_posix()
            path = output / f"{slug}_dynamic_report.json"
            write_json_report(path, dynamic)
            paths.append(path)

        path = output / f"{slug}_combined_report.json"
        combined = build_combined_report(static, dynamic)
        write_json_report(path, combined)
        adapter.finish_scan(output, static, dynamic, combined)
        paths.append(adapter.generate(output, slug, source_root=args.target))
        paths.extend(adapter.paths(output, slug)[k] for k in ("html", "policy"))
        paths.append(path)
        print(f"SkillGuard Static Analysis — {result['status']}")
        for path in paths:
            print(f"- {path}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")


def _config(settings, args):
    if args.action == "path":
        print(settings.path)
    elif args.action == "init":
        if not settings.path.exists():
            settings.save()
        print(f"settings: {settings.path}")
    elif args.action == "set":
        settings.set(args.key, args.value)
        print(f"{args.key} = {settings_module.show(args.key, settings[args.key])}")
    elif args.action == "reset":
        settings.reset(args.key)
        print(f"restored {args.key or 'all settings'} to the defaults")
    elif args.action == "undo":
        if not settings.undo():
            print("nothing to undo")
            return 1
        print("restored the settings before the last change")
    if args.action in ("show", "set", "reset", "undo"):
        changed = settings.changed()
        print(f"# {settings.path}  (* = changed from default; undo steps: {settings.undo_depth()})")
        for key, (default, _, _, label) in settings_module.SPEC.items():
            mark = "*" if key in changed else " "
            value = settings_module.show(key, settings[key])
            extra = f"  (default {settings_module.show(key, default)})" if key in changed else ""
            print(f"{mark} {key:<26} {value}{extra}    # {label}")
    return 0
