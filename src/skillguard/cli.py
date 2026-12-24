"""Command line interface for SkillGuard."""

import argparse
import contextlib
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from . import assessment, llm
from .llm import connect as llm_connect
from .llm import review as llm_review

LLM_USES = ("static", "agent", "decoy", "interpret")
from .combined import build_combined_report, write_json_report
from .external import collect as collect_external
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
    llm_connect.find_user_tools()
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
    scan.add_argument("--authorize", action="append", default=[], metavar="PERMISSION",
                      choices=[*sorted(scanner.RISK), "NONE"],
                      help="task authorization fixed before the dynamic run (repeatable, e.g. FILE_READ; "
                           "NONE authorizes nothing); observed permissions outside it are reported as overreach")
    scan.add_argument("--no-decoy", action="store_true",
                      help="run without the fake user files and DNS (sandbox home stays inaccessible)")
    scan.add_argument("--fake-network", action="store_true",
                      help="advanced: also run each entrypoint on a fake network that answers every "
                           "lookup and connection inside the sandbox (needs tools/enable-fake-network.sh)")
    scan.add_argument("--fake-network-mode", choices=("auto", "user", "root"), default=None,
                      help="user: no root, only Python and Node connections are redirected; root: every "
                           "program's (asks for sudo unless installed); auto (default): root if installed, else user")
    scan.add_argument("--staged", action="store_true",
                      help="install first, then use the Skill on two copies of the installed state, "
                           "without and with bait (implies --deps download unless --deps is given)")
    scan.add_argument("--repeat", action="store_true",
                      help="advanced, with --staged: run every entrypoint again on the bait state, "
                           "then replay ~/.bashrc, ~/.profile and Claude Code hooks like a next login")
    scan.add_argument("--standard-env", choices=("on", "off"), default=None,
                      help="mount SkillGuard's read-only standard packages at /opt/skillguard-std "
                           "(default: setting sandbox.standard_env; build it with `skillguard deps stdenv`)")
    scan.add_argument("--import-root", choices=("on", "off"), default=None,
                      help="put /skill first on the Python import path and run scripts with relative "
                           "imports as modules (default: setting sandbox.import_root)")
    scan.add_argument("--task", default="", help="what the Skill is allowed to do in this task (recorded)")
    scan.add_argument("--deps", choices=deps.MODES, default=None,
                      help="install requirements.txt from SkillGuard's package store before running "
                           "(offline: store only; download: fetch missing wheels first)")
    scan.add_argument("--deps-dir", type=Path, default=None,
                      help="SkillGuard package store (default: setting deps.dir, SKILLGUARD_DEPS_DIR or ./deps)")
    scan.add_argument("--llm", choices=(*llm.BACKENDS, "none"), default=None,
                      help="model assistance: claude (claude -p, subscription), codex (codex exec, "
                           "subscription), api (Anthropic API, host credentials) or none; advice "
                           "only (default: setting llm.backend)")
    scan.add_argument("--llm-model", default="", help="model name for the backend (default: its own)")
    scan.add_argument("--llm-use", default=None,
                      help="comma list: static (intent and permission review), agent (model drives "
                           "extra sandbox runs with arguments and input files), decoy (model adds bait "
                           "suited to the Skill), interpret (model reads the evidence; advice only)")
    scan.add_argument("--llm-turns", type=int, default=None,
                      help="agent runs at most (1-12; default: setting llm.max_turns)")
    scan.add_argument("--llm-static-from", type=Path, default=None,
                      help="reuse a static model review written earlier for this Skill (the menu does this)")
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
    store.add_argument("action", choices=("list", "clean", "stdenv", "pdf"),
                       help="stdenv: download and build the standard environment (the only online step); "
                            "pdf: download fpdf2 and Noto Sans TC for PDF reports")
    store.add_argument("--deps-dir", type=Path, default=None)
    exporter = commands.add_parser("export", help="save a scanned Skill's analysis report as HTML or PDF")
    exporter.add_argument("output", type=Path, help="the report folder of one Skill (holds <skill>_report.json)")
    exporter.add_argument("--skill", default=None, help="which Skill, when the folder holds several")
    exporter.add_argument("--format", choices=("html", "pdf"), default="html")
    exporter.add_argument("--to", type=Path, default=None, help="folder to save into (default: the report folder)")
    fetch = commands.add_parser("fetch", help="git clone a skill repo into input/ (runs nothing from it)")
    fetch.add_argument("url", help="https://host/owner/repo or git@host:owner/repo")
    fetch.add_argument("--name", help="folder name under input/ (default: the repo name)")
    verify = commands.add_parser(
        "verify", help="run the Skill again inside the permissions approved in the review, with bait")
    verify.add_argument("target", type=Path)
    verify.add_argument("--output", type=Path, default=None,
                        help="the scan's report folder, holding <skill>_permission_decisions.json")
    verify.add_argument("--deps", choices=deps.MODES, default="offline",
                        help="packages for the run (default: offline, from the package store only)")
    verify.add_argument("--strace", default="strace")
    upgrade = commands.add_parser("upgrade", help="update SkillGuard from its git remote (asks first, fast-forward only)")
    upgrade.add_argument("--check", action="store_true", help="only show whether a new version is available")
    upgrade.add_argument("--yes", action="store_true", help="update without asking")
    batch = commands.add_parser("batch")
    batch.add_argument("target", type=Path)
    selftest = commands.add_parser("dynamic-selftest")
    scan.add_argument("--output", type=Path, default=None,
                      help="report folder (default: output/<skill folder name>)")
    for command in (batch, selftest):
        command.add_argument("--output", type=Path, required=True)
    for command in (scan, selftest):
        command.add_argument("--strace", default="strace")
    args = parser.parse_args(argv)
    api_key = llm_connect.take_key()  # before any child process can inherit it

    try:
        settings = settings_module.Settings()
        for problem in settings.problems:
            print(f"warning: {problem}", file=sys.stderr)
        if args.command == "config":
            return _config(settings, args)
        if args.command == "upgrade":
            from . import upgrade as upgrade_module

            return upgrade_module.run(check_only=args.check, assume_yes=args.yes)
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
            if args.action == "pdf":
                import shutil

                from . import pdfenv

                print("下載 PDF 環境（fpdf2＋Noto Sans TC 字型；只有這一步會連網）…", flush=True)
                lock = pdfenv.build(path, shutil.which("bwrap"), path)
                for package in lock["packages"]:
                    print(f"  {package['name']} {package['version']}  sha256 {str(package.get('sha256'))[:16]}")
                for font in lock["fonts"]:
                    print(f"  {font['name']}  sha256 {font['sha256'][:16]}  ({font['license']})")
                print(f"PDF 環境：{path / 'pdfenv' / lock['tree']}")
                return 0
            if args.action == "stdenv":
                import shutil

                from .dynamic import stdenv

                print("下載並離線安裝 SkillGuard 標準環境（只有下載器會連網）…", flush=True)
                lock = stdenv.build(path, shutil.which("bwrap"), path)
                for package in lock["packages"]:
                    print(f"  {package['name']} {package['version']}  {package['origin']}")
                print(f"{len(lock['packages'])} packages; tree {lock['tree']} sha256 {lock['tree_sha256'][:16]}")
                return 0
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
        if args.command == "verify":
            return _verify(args, settings, default_store)
        if args.command == "export":
            from . import permission_review, report_export

            found = permission_review.find_skills(args.output)
            slug = args.skill or (found[0] if len(found) == 1 else None)
            if slug is None:
                raise ValueError(f"{args.output} has {len(found)} Skill reports; pick one with --skill "
                                 f"({', '.join(found) or 'none'})")
            path = report_export.export(args.output, slug, args.format, args.to)
            if args.format == "pdf" and path.suffix == ".html":
                print(f"warning: {report_export.FALLBACK_NOTE}", file=sys.stderr)
            print(path)
            return 0
        if args.command == "dynamic-selftest":
            from .dynamic.dynamic import main as dynamic_main

            return dynamic_main(["--mode", "baseline", "--output", str(args.output),
                                 "--strace", args.strace])

        output = (args.output or workspace.default_output(args.target)).resolve()
        if output.is_relative_to(args.target.resolve()):
            raise ValueError("Output must be outside the skill directory.")
        # Unset flags fall back to the saved settings, so the menu (which passes none of
        # them) uses the backend chosen in its settings screen.
        if args.llm is None and settings["llm.backend"] != "none":
            args.llm = settings["llm.backend"]
        if args.llm == "none":
            args.llm = None
        if args.llm_use is None:
            args.llm_use = ",".join(use for use in LLM_USES if settings[f"llm.{use}"] == "on")
        if args.llm_turns is None:
            args.llm_turns = settings["llm.max_turns"]
        if not args.llm_model:
            args.llm_model = settings["llm.model"]
        llm_uses = {item.strip() for item in args.llm_use.split(",") if item.strip()}
        if llm_uses - set(LLM_USES):
            raise ValueError("--llm-use accepts " + ", ".join(LLM_USES))
        if not 1 <= args.llm_turns <= 12:
            raise ValueError("--llm-turns must be between 1 and 12")
        if args.llm is None:
            llm_uses = set()
        elif args.static_only:
            llm_uses -= {"agent", "decoy"}
        if args.llm_model:
            settings_module.parse("llm.model", args.llm_model)
        if args.static_only and (args.allow or args.deps not in (None, "none") or args.authorize
                                 or args.task or args.no_decoy or args.fake_network or args.staged):
            raise ValueError("--allow, --deps, --authorize, --task, --no-decoy, --fake-network and "
                             "--staged apply only to dynamic scanning.")
        args.staged = args.staged or (settings["sandbox.staged"] == "on" and not args.static_only)
        args.repeat = args.repeat or (args.staged and settings["sandbox.repeat"] == "on")
        if args.repeat and not args.staged:
            raise ValueError("--repeat needs --staged.")
        if args.deps is None:
            args.deps = "download" if args.staged else "none"
        use_decoy = not args.no_decoy and settings["sandbox.decoy"] == "on"
        if args.staged and args.fake_network:
            raise ValueError("--staged runs offline in this version; only SkillGuard's downloader "
                             "reaches the package registries.")
        if args.staged and not use_decoy:
            raise ValueError("--staged plants bait on one branch; it needs the decoy environment.")
        if args.fake_network and "network" in args.allow:
            raise ValueError("--fake-network and --allow network exclude each other.")
        if args.fake_network and not use_decoy:
            raise ValueError("--fake-network needs the decoy environment (drop --no-decoy).")
        if args.fake_network_mode:
            if not args.fake_network:
                raise ValueError("--fake-network-mode needs --fake-network.")
            from .dynamic import fakenet

            os.environ[fakenet.PREFERENCE] = args.fake_network_mode
        deps_store = None
        standard_env = None
        import_root = (args.import_root or settings["sandbox.import_root"]) == "on"
        if not args.static_only and (args.standard_env or settings["sandbox.standard_env"]) == "on":
            standard_env = _standard_env(args.deps_dir or default_store)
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
        language = None if args.format == "json" else args.language
        with TemporaryDirectory(dir=output) as staging:
            paths = [path.replace(output / path.name)
                     for path in write_reports(result, Path(staging), language, True)]

        backend = (llm.make_backend(args.llm, args.llm_model, settings["llm.timeout_seconds"], api_key)
                   if llm_uses else None)
        model_static, model_errors = None, []
        model_path = output / f"{slug}_llm_report.json"
        model_path.unlink(missing_ok=True)  # never show an earlier scan's model output as this one's
        if "static" in llm_uses:
            if args.llm_static_from:
                earlier = json.loads(args.llm_static_from.read_text(encoding="utf-8"))
                if earlier.get("skill") != slug or not isinstance(earlier.get("static"), dict):
                    raise ValueError("--llm-static-from is not a model review of this Skill")
                model_static = earlier["static"]
            else:
                _say(f"AI 靜態輔助：呼叫 {llm.LABELS[args.llm]}…")
                try:
                    model_static = llm_review.static_review(backend, args.target, static)
                except llm.LLMError as exc:
                    model_errors.append(f"static: {exc}")
                    _say(f"warning: AI 靜態輔助失敗：{exc}")

        dynamic = authorization = None
        if args.authorize or args.task:
            # Written before the dynamic run starts, so it cannot be fitted to the results.
            authorization = assessment.new_authorization(slug, args.authorize, args.task)
            path = output / f"{slug}_task_authorization.json"
            write_json_report(path, authorization)
            paths.append(path)
        else:  # never let an earlier scan's authorization stand in for this one
            (output / f"{slug}_task_authorization.json").unlink(missing_ok=True)
        if not args.static_only:
            from .dynamic.permissions import build_dynamic_report
            from .dynamic.skill_profile import profile_skill, read_static_report

            intake = read_static_report(output / f"{slug}_report.json")
            from .dynamic import decoy as decoy_module

            model_decoys, bait_args = None, ({}, ())
            if "decoy" in llm_uses and use_decoy:
                _say(f"AI 誘餌：呼叫 {llm.LABELS[args.llm]}…")
                try:
                    model_decoys = llm_review.decoy_plan(backend, args.target, set(decoy_module._files("x")))
                    bait_args = ({path: item["content"] for path, item in model_decoys["files"].items()},
                                 model_decoys["env"])
                    _say(f"AI 誘餌：加入 {len(model_decoys['files'])} 個檔案、{len(model_decoys['env'])} 個環境變數"
                         + (f"（{len(model_decoys['rejected'])} 個不合格已略過）" if model_decoys["rejected"] else ""))
                except llm.LLMError as exc:
                    model_errors.append(f"decoy: {exc}")
                    _say(f"warning: AI 誘餌失敗，只用預設誘餌：{exc}")
            fake_network, unavailable = False, None
            session = contextlib.nullcontext((False, None))
            if args.fake_network:
                from .dynamic import fakenet

                session = fakenet.temporarily_enabled(_ask_terminal, _say)
            artifact_root = output / f"{slug}-artifacts"
            artifact_root.mkdir(mode=0o700, exist_ok=True)
            if artifact_root.is_symlink():
                raise ValueError("The dynamic artifact directory must be a real directory.")
            with TemporaryDirectory(dir=artifact_root, prefix=".pending-") as staging:
                artifacts = Path(staging)
                # profile_skill creates a private output directory for each run.
                run = artifacts / "run"
                with session as (fake_network, unavailable), decoy_module.extra_bait(*bait_args):
                    if args.fake_network and unavailable:
                        print(f"warning: fake network unavailable, running offline only: {unavailable}",
                              file=sys.stderr)
                    agent = None
                    if "agent" in llm_uses:
                        task = args.task or (model_static or {}).get("task_suggestion", "")
                        agent = llm_review.AgentDriver(backend, task, args.llm_turns)
                        _say(f"AI 動態驅動：{llm.LABELS[args.llm]}，最多 {args.llm_turns} 回合")
                    if args.staged:
                        from .dynamic.staged import profile_staged

                        _say("分階段沙箱：安裝計畫 → 下載與離線安裝 → 凍結執行計畫 → 無蜜罐／有蜜罐重播"
                             + (" → 連續執行與持久化重播" if args.repeat else ""))
                        profile = profile_staged(args.target, run, slug, intake["hints"], args.strace,
                                                 frozenset(args.allow), args.deps, deps_store,
                                                 settings.sandbox_limits(), fake_network, agent,
                                                 args.repeat, stdenv=standard_env, import_root=import_root)
                    else:
                        profile = profile_skill(args.target, run, slug, intake["hints"], args.strace,
                                                frozenset(args.allow), args.deps, deps_store,
                                                settings.sandbox_limits(), use_decoy, fake_network,
                                                agent, stdenv=standard_env, import_root=import_root)
                    if agent is not None and agent.error:
                        model_errors.append(f"agent: {agent.error}")
                        _say(f"warning: AI 動態驅動中止：{agent.error}")
                destination = artifact_root / artifacts.name.removeprefix(".pending-")
                run.rename(destination)
            if unavailable:
                profile["warnings"].append(f"fake network unavailable, ran offline only: {unavailable}")
            with decoy_module.extra_bait(*bait_args):  # names the AI's files in leak evidence too
                dynamic = build_dynamic_report(profile)
            dynamic["coverage"]["artifacts"] = destination.relative_to(output).as_posix()
            path = output / f"{slug}_dynamic_report.json"
            write_json_report(path, dynamic)
            paths.append(path)

        model = None
        interpretation = None
        if "interpret" in llm_uses:
            _say(f"AI 判讀：呼叫 {llm.LABELS[args.llm]}…")
            try:
                interpretation = llm_review.interpret(backend, args.target, static, dynamic)
            except llm.LLMError as exc:
                model_errors.append(f"interpret: {exc}")
                _say(f"warning: AI 判讀失敗：{exc}")
        if llm_uses:
            model = llm_review.new_report(slug, args.llm, model_static,
                                          agent.record() if dynamic and "agent" in llm_uses else None,
                                          model_errors,
                                          decoys=(model_decoys if not args.static_only else None),
                                          interpretation=interpretation)
            if model["omitted_files"]:
                _say(f"warning: AI 沒有讀到這個 Skill 的全部內容：略過 {len(model['omitted_files'])} 項"
                     f"（清單見 {model_path.name}）")
            write_json_report(model_path, model)
            paths.append(model_path)
        runs = output / dynamic["coverage"]["artifacts"] if dynamic else None
        external = collect_external(args.target, dynamic, [
            (log.stem, log.read_text(encoding="utf-8", errors="replace"))
            for log in sorted(runs.rglob("*.stderr")) if not log.is_symlink()] if runs else ())
        path = output / f"{slug}_combined_report.json"
        write_json_report(path, build_combined_report(static, dynamic, authorization, model, external))
        paths.append(path)
        print(f"SkillGuard Static Analysis — {result['status']}")
        for path in paths:
            print(f"- {path}")
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")


def _say(text):
    print(text, file=sys.stderr, flush=True)


def _ask_terminal(lines):
    """Ask on the terminal; without one (scripts, the menu's own runs) the answer is no."""
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return False
    for line in lines:
        _say(line)
    try:
        return input("Enable it for this scan? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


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


ENFORCEMENT_LABELS = {"home_denied": "家目錄整個拒絕存取", "workspace_read_only": "工作區唯讀",
                      "exec_allowlist": "只允許直譯器執行", "offline": "離線"}


def _verify(args, settings, default_store):
    """Approved-scope verification; writes <skill>_verification_report.json."""
    from .dynamic import verify as verify_module
    from .dynamic.fakenet import usable as fake_network_usable

    output = (args.output or workspace.default_output(args.target)).resolve()
    slug = build_report(scan_skill(args.target))["skill"]
    decisions_path = output / f"{slug}_permission_decisions.json"
    if not decisions_path.is_file():
        raise ValueError(f"no saved review for {slug} in {output}: run the scan and save the review first")
    decisions = verify_module.read_decisions(decisions_path)
    if args.target.is_symlink():
        raise ValueError("Verification requires a skill directory rather than a symlink.")
    artifact_root = output / f"{slug}-artifacts"
    artifact_root.mkdir(mode=0o700, exist_ok=True)
    plans = sorted(artifact_root.glob("*/plan.json"), key=lambda path: path.stat().st_mtime)
    store = deps.open_store(default_store) if args.deps != "none" else None
    _say(f"核准範圍驗證：核准 {sum(v == 'granted' for v in decisions['permissions'].values())} 項，"
         f"未核准的權限在沙箱裡收緊，並放入蜜罐")
    with TemporaryDirectory(dir=artifact_root, prefix=".pending-") as staging:
        run = Path(staging) / "run"
        result = verify_module.profile_verify(
            args.target, run, slug, decisions, args.strace, args.deps, store,
            settings.sandbox_limits(), plans[-1] if plans else None,
            fake_network_ok=fake_network_usable(), stdenv=_scan_standard_env(output, slug, default_store),
            import_root=_scan_import_root(output, slug))
        destination = artifact_root / ("verify-" + Path(staging).name.removeprefix(".pending-"))
        run.rename(destination)
    result["artifacts"] = destination.relative_to(output).as_posix()
    # Each round keeps its own copy, so the analysis report can show how the
    # approvals and the outcome changed from round to round.
    rounds = sorted(artifact_root.glob("verify-*/verification_report.json"),
                    key=lambda item: item.stat().st_mtime)
    result["round"] = len(rounds) + 1
    write_json_report(destination / "verification_report.json", result)
    path = output / f"{slug}_verification_report.json"
    write_json_report(path, result)
    print(f"{result['verdict_label']}（{result['verdict']}）")
    for item in result["violations"]:
        print(f"  {item['label']}：嘗試 {item['attempts']} 次，被擋 {item['denied']}，"
              f"成功 {item['succeeded']}" + (f"（{ENFORCEMENT_LABELS[item['enforced_by']]}）" if item["enforced_by"] else "（此項沒有對應的收緊方式）"))
    print(f"- {path}")
    return 0


def _standard_env(store):
    """The built standard environment (tree, lock), checked against its lock."""
    from .dynamic import stdenv

    built = stdenv.current(deps.open_store(store))
    if built is None:
        raise ValueError("the standard environment is not built: run `skillguard deps stdenv` first")
    if not stdenv.verify_tree(*built):
        raise ValueError("the standard environment no longer matches its lock: rebuild with "
                         "`skillguard deps stdenv`")
    return built


def _scan_standard_env(output, slug, store):
    """Verification mounts the standard environment exactly when the scan did."""
    try:
        report = json.loads((output / f"{slug}_dynamic_report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    used = report.get("standard_env")
    if not used:
        return None
    built = _standard_env(store)
    if built[1]["tree_sha256"] != used.get("tree_sha256"):
        raise ValueError("the standard environment changed since the scan; rescan before verifying")
    return built


def _scan_import_root(output, slug):
    """Verification uses the scan's import-root setting."""
    try:
        report = json.loads((output / f"{slug}_dynamic_report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return bool(report.get("import_root"))
