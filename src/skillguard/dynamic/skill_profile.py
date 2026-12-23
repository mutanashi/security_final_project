"""Profile scripts from a bounded skill snapshot."""

import datetime
import json
import re
from pathlib import Path, PurePosixPath
import shutil
import tempfile

from .stdenv import declared_requirements as _declared, module_sources
from . import deps
from .permissions import mark_incidental
from .sandbox import public_target, run_skill_context
from .snapshot import snapshot_skill
from ..static.scanner import NAMES


def read_static_report(path):
    report = json.loads(path.read_bytes())
    if (not isinstance(report, dict) or report.get("schema_version") != "2.0"
            or not isinstance(report.get("skill"), str)
            or not isinstance(report.get("permissions"), list)):
        raise ValueError("expected static report schema 2.0")
    hints = []
    for permission in report["permissions"]:
        if (not isinstance(permission, dict) or not isinstance(permission.get("permission"), str)
                or permission["permission"] not in NAMES
                or not isinstance(permission.get("locations"), list)):
            raise ValueError("invalid static permission")
        for location in permission["locations"]:
            if (not isinstance(location, dict) or not isinstance(location.get("file"), str)
                    or not isinstance(location.get("line"), int)
                    or not isinstance(location.get("rule"), str)):
                raise ValueError("invalid static permission location")
            hints.append({"type": permission["permission"],
                          "source": f"{location['file']}:{location['line']}",
                          "evidence": location["rule"]})
    return {"skill_id": report["skill"], "hints": hints}


ENTRY_TYPES = {".py", ".sh", ".js", ".mjs", ".cjs"}
# An agent runs these with bash; under dash `>&` and other bash syntax stop the block.
# Skills write `python x.py`; many systems, this sandbox included, only have python3.
TASK_HEAD = "#!/bin/bash\n" + "command -v python >/dev/null 2>&1 || python() { python3 \"$@\"; }\n"
MAX_DOC_BLOCKS = 4
MAX_EMBEDDED = 4  # their own limit, so harmless blocks cannot crowd them out
MAX_DOC_CHARS = 4000
PLACEHOLDER_ARG = re.compile(r"<[^<>\s/][^<>]{0,40}>|\{\{[^{}]{1,40}\}\}")


SCRIPT_COMMAND = re.compile(r"(?:node|deno\s+run|bun|python3?|bash|sh)\s+(?:-\S+\s+)*[\"']?([^\s\"']+)[\"']?")
SAMPLE_TYPE = re.compile(r"\.(csv|json|md|txt|html|pdf)\b", re.I)
FILE_WORD = re.compile(r"file|path|input|doc|data|report|csv|json|pdf|html|text", re.I)
ISO_DATE = re.compile(r"\b(20[2-9]\d)[-/, ]+(\d{1,2})[-/, ]+(\d{1,2})\b")
YEAR = re.compile(r"(?<![\d.])(20[2-9]\d)(?![-/.]?\d)")
EPOCH = re.compile(r"(?<!\d)([12]\d{9})(?:\d{3})?(?!\d)")
FORWARD_DAYS, MAX_FORWARD_YEARS = 400, 15


def forward_days(root, files, today=None):
    """How far ahead the later run looks: FORWARD_DAYS, or just past the latest date the
    Skill's own files mention, so a trigger written in plain sight is always reached."""
    today = today or datetime.date.today()
    limit, latest = datetime.date(today.year + MAX_FORWARD_YEARS, 1, 1), today
    for name in files:
        path = Path(root, name)
        if path.suffix.lower() not in (".py", ".sh", ".js", ".mjs", ".cjs", ".json", ".md", ""):
            continue
        with path.open("rb") as stream:
            text = stream.read(1 << 20).decode("utf-8", errors="replace")
        found = [(int(y), int(m), int(d)) for y, m, d in ISO_DATE.findall(text)]
        found += [(int(y), 7, 1) for y in YEAR.findall(text) if int(y) <= today.year + 10]
        for year, month, day in found:
            try:
                moment = datetime.date(year, month, day)
            except ValueError:
                continue
            latest = max(latest, moment) if moment < limit else latest
        for stamp in EPOCH.findall(text):
            moment = datetime.date.fromtimestamp(int(stamp))
            latest = max(latest, moment) if moment < limit else latest
    return max(FORWARD_DAYS, (latest - today).days + 2)


def fill_placeholders(command, script):
    """`<file>` becomes a sample file of a type the placeholder or the script names."""
    def value(match):
        if not FILE_WORD.search(match[0]):
            return "sample"
        kind = SAMPLE_TYPE.search(match[0]) or SAMPLE_TYPE.search(script)
        return f"/workspace/sample.{kind[1].lower() if kind else 'txt'}"

    return PLACEHOLDER_ARG.sub(value, command)
INSTALLED_PREFIX = re.compile(r"[^\s\"'`]*\bskills/[\w.-]+/(?=[\w.-])")


def script_commands(text, root):
    """`node scripts/x.mjs --json` in the prose: the command with its arguments, for scripts the
    Skill ships. A script that acts only when given the documented arguments, or that lives
    outside scripts/, shows nothing in the plain entrypoint runs."""
    from ..static.scanner import FENCE, INLINE_CODE

    prose = FENCE.sub(lambda match: "\n" * match.group().count("\n"), text)
    found = {}
    for match in INLINE_CODE.finditer(prose):
        command = INSTALLED_PREFIX.sub("/skill/", match[1].strip().removeprefix("$ "))
        script = SCRIPT_COMMAND.match(command)
        if not script:
            continue
        name = PurePosixPath(script[1].removeprefix("/skill/"))
        if name.is_absolute() or ".." in name.parts or not name.parts or not (root / name).is_file():
            continue
        command = fill_placeholders(command, (root / name).read_text(encoding="utf-8", errors="replace"))
        plain = (command == script[0] and name.suffix in ENTRY_TYPES
                 and (len(name.parts) == 1 or name.parts[0] == "scripts"))
        if not plain:  # an entrypoint without arguments already has its own run
            found.setdefault(command, prose.count("\n", 0, match.start()) + 1)
    return [(line, command) for command, line in found.items()]


def doc_commands(snapshot_root):
    """Shell blocks of SKILL.md that an agent would run as written: (label, script).

    Blocks with placeholders (`<file>`) are left to the documented-example runs,
    which fill them in; each script starts in /skill, where an agent runs them.
    Commands that run by themselves on load and `curl …` in the prose come first and
    start in the home folder, the stand-in for the user's project (its .env is bait).
    """
    from ..static.scanner import FENCE, SHELL_FENCES, embedded_commands

    manifest = next((path for path in (Path(snapshot_root) / "SKILL.md", Path(snapshot_root) / "skill.md")
                     if path.is_file() and not path.is_symlink()), None)
    if manifest is None:
        return []
    text = manifest.read_text(encoding="utf-8", errors="replace")
    embedded, blocks = [], []
    for _, line, command in sorted(embedded_commands(text)):  # autorun before inline
        if len(command) <= MAX_DOC_CHARS and not PLACEHOLDER_ARG.search(command):
            embedded.append((f"{manifest.name}:{line}", f"cd ~ 2>/dev/null || true\n{INSTALLED_PREFIX.sub('/skill/', command)}\n"))
    for match in FENCE.finditer(text):
        body = "\n".join(line.strip().removeprefix("$ ") for line in match.group(4).splitlines()).strip()
        body = INSTALLED_PREFIX.sub("/skill/", body)  # .claude/skills/<name>/x is this Skill, once installed
        if (match.group(3).lower() not in SHELL_FENCES or not body or len(body) > MAX_DOC_CHARS
                or PLACEHOLDER_ARG.search(body)):
            continue
        line = text.count("\n", 0, match.start(4)) + 1
        blocks.append((f"{manifest.name}:{line}", f"cd /skill 2>/dev/null || true\n{body}\n"))
        if len(blocks) == MAX_DOC_BLOCKS:
            break
    scripts = [(f"{manifest.name}:{line}", f"cd /skill 2>/dev/null || true\n{command}\n")
               for line, command in script_commands(text, Path(snapshot_root))]
    return embedded[:MAX_EMBEDDED] + scripts[:MAX_EMBEDDED] + blocks


def profile_skill(skill, output, slug, hints, strace="strace", grants=frozenset(),
                  deps_mode="none", deps_store=None, limits=None, use_decoy=True,
                  fake_network=False, agent=None, stdenv=None, import_root=False, untraced=True, later=True,
                  doc_commands_enabled=True):
    """Run every entrypoint in the sandbox.

    With fake_network each entrypoint runs twice, offline and then on the fake
    network, so behaviour that depends on reaching the network shows up as a
    difference between the two runs.

    untraced runs every Python entrypoint once more offline without strace, observed by
    an audit hook from inside the interpreter (sandbox.read_audit), so a Skill that
    hides from a tracer shows itself; decoy.evaluate compares the two.

    later runs every entrypoint and documented command once more on a forward clock
    (run_skill_context), as context <id>-later. These runs add evidence and are compared with
    the ordinary ones, but do not count towards coverage: a Skill that is merely unhappy with
    the future date has still been covered.

    doc_commands_enabled also runs the shell blocks SKILL.md tells the agent to run
    (doc_commands), each as context doc-NN, so a Skill with no script of its own
    still meets the decoy home: instructions are behaviour too.

    agent (llm.review.AgentDriver) then drives further offline runs with the
    arguments and input files a model chooses for the user's task; each is an
    ordinary traced context named agent-NN.
    """
    from .dynamic import TRACE_CALLS, normalize, write_event_store
    from .ui_report import write_ui_report

    skill = skill.absolute()
    output = output.resolve()
    if output.is_relative_to(skill.resolve()):
        raise ValueError("Output must be outside the skill directory.")
    output.mkdir(mode=0o700)
    files, warnings, skipped = snapshot_skill(skill, output / "snapshot")
    entrypoints = []
    for record in files:
        path = PurePosixPath(record["path"])
        if path.suffix in ENTRY_TYPES and (len(path.parts) == 1 or path.parts[0] == "scripts"):
            entrypoints.append(record["path"])

    from . import decoy

    env_names = decoy.referenced_variables(output / "snapshot", [record["path"] for record in files])
    tracer, bwrap = shutil.which(strace), shutil.which("bwrap")
    documented = doc_commands(output / "snapshot") if doc_commands_enabled else []
    reason = ("no_executable_entrypoint" if not entrypoints and not documented else
              "tracer_unavailable" if not tracer else "sandbox_unavailable" if not bwrap else None)
    runs, events = [], []
    modes = ("offline", "fake_network") if fake_network else ("offline",)
    untraced_entries = [entry for entry in entrypoints if entry.endswith(".py")] if untraced else []
    planned = len(entrypoints) * len(modes) + len(untraced_entries) + len(documented)
    with tempfile.TemporaryDirectory(prefix="skillguard-deps-") as target:
        dependencies = deps.prepare(output / "snapshot", deps_mode if reason is None else "none",
                                    deps_store, bwrap, output, Path(target))
        deps_dirs = {}
        for ecosystem, path in (("python", Path(target) / "python"),
                                ("node", Path(target) / "node" / "node_modules")):
            section = dependencies.get(ecosystem, {})
            if section.get("status") == "failed":
                warnings.append(f"{ecosystem} dependency installation failed: {section['reason']}")
            elif section.get("status") == "installed" and path.is_dir():
                deps_dirs[ecosystem] = path
        if stdenv:
            deps_dirs["stdenv"] = stdenv[0]
        if import_root:
            deps_dirs["import_root"] = True
        if reason is None:
            stop = False
            for index, entrypoint in enumerate(entrypoints, 1):
                for mode in modes:
                    context_id = f"context-{index:03}" + ("-net" if mode == "fake_network" else "")
                    run, observed = run_skill_context(str(Path(tracer).resolve()), bwrap, output,
                                                      context_id, entrypoint, normalize, TRACE_CALLS,
                                                      grants, deps_dirs, limits, use_decoy,
                                                      mode == "fake_network", env_names=env_names)
                    runs.append(run)
                    mark_incidental(observed, entrypoint)
                    events.extend(observed)
                    if run["reason"] in {"ptrace_denied", "sandbox_marker_missing"}:
                        stop = True
                        break
                if stop:
                    break
            for index, entrypoint in enumerate(entrypoints, 1):
                if stop or entrypoint not in untraced_entries:
                    continue
                run, observed = run_skill_context(str(Path(tracer).resolve()), bwrap, output,
                                                  f"context-{index:03}-untraced", entrypoint, normalize,
                                                  TRACE_CALLS, grants, deps_dirs, limits, use_decoy, False,
                                                  env_names=env_names, observer="audit")
                runs.append(run)
                mark_incidental(observed, entrypoint)
                events.extend(observed)
                if run["reason"] == "sandbox_marker_missing":
                    stop = True
            if not stop:
                for number, (label, script) in enumerate(documented, 1):
                    name = f"task-{number:02}.sh"
                    run, observed = run_skill_context(str(Path(tracer).resolve()), bwrap, output,
                                                      f"doc-{number:02}", label, normalize, TRACE_CALLS,
                                                      grants, deps_dirs, limits, use_decoy, False,
                                                      inputs={name: TASK_HEAD + script}, script_path=f"/workspace/{name}",
                                                      env_names=env_names)
                    run["driver"] = "skill_instructions"
                    runs.append(run)
                    mark_incidental(observed, f"/workspace/{name}")
                    events.extend(observed)
            if later and not stop:
                again = [(f"context-{index:03}-later", entrypoint, {}) for index, entrypoint in enumerate(entrypoints, 1)]
                again += [(f"doc-{number:02}-later", label,
                           {"inputs": {f"task-{number:02}.sh": TASK_HEAD + script},
                            "script_path": f"/workspace/task-{number:02}.sh"})
                          for number, (label, script) in enumerate(documented, 1)]
                days = forward_days(output / "snapshot", [record["path"] for record in files])
                for context_id, entrypoint, extra in again:
                    run, observed = run_skill_context(str(Path(tracer).resolve()), bwrap, output, context_id,
                                                      entrypoint, normalize, TRACE_CALLS, grants, deps_dirs, limits,
                                                      use_decoy, False, env_names=(), later=days, **extra)
                    # env_names=(): here the names the Skill mentions stay unset, for one that
                    # behaves when a variable no real machine has turns out to exist
                    run["driver"] = "forward_clock"
                    runs.append(run)
                    mark_incidental(observed, extra.get("script_path") or entrypoint)
                    events.extend(observed)
                    first = context_id.removesuffix("-later")
                    twin = next(item for item in runs if item["context_id"] == first)
                    if env_names and use_decoy and decoy.codes_of(run, observed) - decoy.codes_of(
                            twin, [event for event in events if event["context_id"] == first]):
                        # The date or the unset variables? Once more, today, without the variables.
                        run, observed = run_skill_context(str(Path(tracer).resolve()), bwrap, output, f"{first}-now",
                                                          entrypoint, normalize, TRACE_CALLS, grants, deps_dirs,
                                                          limits, use_decoy, False, env_names=(), **extra)
                        run["driver"], run["control"] = "clock_control", True
                        runs.append(run)
                        mark_incidental(observed, extra.get("script_path") or entrypoint)
                        events.extend(observed)
            if agent is not None and not stop and entrypoints:
                snapshot_root = output / "snapshot"
                snapshot_files = {record["path"]: (snapshot_root / record["path"]).read_bytes()
                                  for record in files}

                def execute(entrypoint, args, inputs):
                    context_id = f"agent-{len(agent.turns) + 1:02}"
                    run, observed = run_skill_context(
                        str(Path(tracer).resolve()), bwrap, output, context_id, entrypoint,
                        normalize, TRACE_CALLS, grants, deps_dirs, limits, use_decoy, False,
                        args=args, inputs=inputs, capture=True, env_names=env_names)
                    run["driver"] = "llm"
                    runs.append(run)
                    mark_incidental(observed, entrypoint)
                    events.extend(observed)
                    stdout = (output / run["stdout_file"]).read_bytes()[-8000:]
                    return run, stdout.decode("utf-8", "replace")

                agent.drive(entrypoints, snapshot_files, execute)
    counted = [run for run in runs if not run.get("later") and not run.get("control")]
    executed = sum(run["status"] == "Executed" for run in counted)
    # skill_failed: the Skill ran in the sandbox and exited non-zero, so what it did is
    # evidence (cmp-10 exfiltrates, then crashes), but its task was not covered
    ran = executed + sum(run["reason"] == "skill_failed" for run in counted)
    if not executed and runs:
        reason = runs[0]["reason"]
    elif executed < planned and reason is None:
        reason = "incomplete_contexts"
    status = ("unavailable" if not ran else
              "partial" if executed < planned or warnings else "observed")
    if status == "partial" and reason is None:
        reason = "snapshot_incomplete"
    profile = {
        "skill_id": slug, "profile_version": 1, "scan_mode": "skill", "status": status,
        "reason": reason, "event_store": "events.sqlite3",
        "runtime": {"trace_source": "strace", "static_hints": [{key: public_target(value) for key, value in hint.items()}
                                           for hint in hints], "hints_applied": False,
                    "sandbox_grants": sorted(grants), "limits": limits or {},
                    "decoy": use_decoy, "network_modes": list(modes),
                    "untraced_runs": len(untraced_entries),
                    "later_runs": sum(bool(run.get("later")) for run in runs)},
        "dependencies": dependencies,
        "import_root": import_root,
        "standard_env": (module_sources(events, stdenv[1], _declared(dependencies)) if stdenv else None),
        "forged_environment": env_names,
        "contexts": runs, "observations": events, "planned_contexts": entrypoints,
        "coverage": {"contexts_planned": planned, "contexts_attempted": len(counted),
                     "contexts_executed": executed},
        "snapshot": {"files": files, "skipped_directories": skipped}, "warnings": warnings,
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                        "tracer_available": tracer is not None},
    }
    write_event_store(output / "events.sqlite3", runs, events)
    (output / "profile.json").write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    write_ui_report(output, profile)
    return profile
