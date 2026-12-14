"""Profile scripts from a bounded skill snapshot."""

import json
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


def profile_skill(skill, output, slug, hints, strace="strace", grants=frozenset(),
                  deps_mode="none", deps_store=None, limits=None, use_decoy=True,
                  fake_network=False, agent=None, stdenv=None, import_root=False):
    """Run every entrypoint in the sandbox.

    With fake_network each entrypoint runs twice, offline and then on the fake
    network, so behaviour that depends on reaching the network shows up as a
    difference between the two runs.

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
        if path.suffix in {".py", ".sh", ".js", ".mjs", ".cjs"} and (len(path.parts) == 1 or path.parts[0] == "scripts"):
            entrypoints.append(record["path"])

    from . import decoy

    env_names = decoy.referenced_variables(output / "snapshot", [record["path"] for record in files])
    tracer, bwrap = shutil.which(strace), shutil.which("bwrap")
    reason = ("no_executable_entrypoint" if not entrypoints else
              "tracer_unavailable" if not tracer else "sandbox_unavailable" if not bwrap else None)
    runs, events = [], []
    modes = ("offline", "fake_network") if fake_network else ("offline",)
    planned = len(entrypoints) * len(modes)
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
            if agent is not None and not stop:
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
    executed = sum(run["status"] == "Executed" for run in runs)
    if not executed and runs:
        reason = runs[0]["reason"]
    elif executed < planned and reason is None:
        reason = "incomplete_contexts"
    status = ("unavailable" if not executed else
              "partial" if executed < planned or warnings else "observed")
    if status == "partial" and reason is None:
        reason = "snapshot_incomplete"
    profile = {
        "skill_id": slug, "profile_version": 1, "scan_mode": "skill", "status": status,
        "reason": reason, "event_store": "events.sqlite3",
        "runtime": {"trace_source": "strace", "static_hints": [{key: public_target(value) for key, value in hint.items()}
                                           for hint in hints], "hints_applied": False,
                    "sandbox_grants": sorted(grants), "limits": limits or {},
                    "decoy": use_decoy, "network_modes": list(modes)},
        "dependencies": dependencies,
        "import_root": import_root,
        "standard_env": (module_sources(events, stdenv[1], _declared(dependencies)) if stdenv else None),
        "forged_environment": env_names,
        "contexts": runs, "observations": events, "planned_contexts": entrypoints,
        "coverage": {"contexts_planned": planned, "contexts_attempted": len(runs),
                     "contexts_executed": executed},
        "snapshot": {"files": files, "skipped_directories": skipped}, "warnings": warnings,
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                        "tracer_available": tracer is not None},
    }
    write_event_store(output / "events.sqlite3", runs, events)
    (output / "profile.json").write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    write_ui_report(output, profile)
    return profile
