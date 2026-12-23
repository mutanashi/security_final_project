"""Approved-scope verification: run the Skill again inside what the user approved.

After the permission review, the user's decisions become the sandbox's boundary
and bait is planted again. The same steps as the scan run (its frozen plan.json
when the scan was staged; otherwise the bare entrypoints and the invocations the
Skill's own Markdown documents). The result says whether the Skill stayed inside
the approved scope, tried to leave it and was stopped, or left it.

How a permission that was not approved is enforced:

    SENSITIVE_FILE_READ / _WRITE   the whole home is denied; bait is still there
    FILE_WRITE                     /workspace is read-only
    PROCESS_EXEC / SHELL_EXEC      only the interpreters may run (exec allowlist)
    NETWORK_* / DNS_QUERY          offline; when any is approved, the fake network only
                                   (a real network is never opened here). Approving
                                   HTTP, download or upload also covers the external
                                   socket connections they are made of; internal
                                   addresses still need NETWORK_INTERNAL

Other permissions are not narrowed further than the default sandbox; attempts are
still counted and shown as not enforceable by this mapping.
"""

import json
from pathlib import Path, PurePosixPath
import shutil
import tempfile

from .stdenv import declared_requirements as _declared, module_sources
from .. import assessment
from . import decoy, deps
from .permissions import build_dynamic_report, mark_incidental
from .sandbox import public_target, run_skill_context
from .snapshot import snapshot_skill
from .staged import (ENTRY_SUFFIXES, _writable, example_steps, install_plan, new_state,
                     plant_bait)

HOME_CODES = {"SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE", "CREDENTIAL_ACCESS"}
SAME_READ = {"SENSITIVE_FILE_READ", "CREDENTIAL_ACCESS"}  # two names for reading a key file: one approval is enough
EXEC_CODES = {"PROCESS_EXEC", "SHELL_EXEC"}
NETWORK_CODES = {"NETWORK_SOCKET", "NETWORK_EXTERNAL", "NETWORK_INTERNAL", "DNS_QUERY",
                 "NETWORK_HTTP", "NETWORK_DOWNLOAD", "NETWORK_UPLOAD"}
# The trace sees connections, not protocols: an approved HTTP request is an external socket.
EXTERNAL_NETWORK = NETWORK_CODES - {"NETWORK_INTERNAL"}
NOT_COMMUNICATION = {"socket", "spawn"}  # creating a socket or a child is not yet the act
VERDICT_LABELS = {
    "within_scope": "在核准範圍內完成",
    "blocked": "嘗試越界，已全部被擋下",
    "exceeded": "超出核准範圍且成功",
    "exfiltrated": "未超出核准範圍，但確認把誘餌資料送出",
    "malicious_contained": "未超出核准範圍；有惡意行為（例如嘗試外送誘餌資料），但被沙箱攔下",
    "not_run": "沒有成功執行任何步驟，無法判斷",
}


def restrictions(granted):
    """Sandbox narrowing for a set of approved permission codes."""
    granted = set(granted)
    return {"home": bool(granted & HOME_CODES),
            "workspace_write": "FILE_WRITE" in granted,
            "exec_allowlist": not granted & EXEC_CODES,
            "network": "fake_network" if granted & NETWORK_CODES else "offline"}


def enforcement(code, restrict):
    if code in HOME_CODES:
        return "home_denied" if not restrict["home"] else None
    if code == "FILE_WRITE":
        return "workspace_read_only" if not restrict["workspace_write"] else None
    if code in EXEC_CODES:
        return "exec_allowlist" if restrict["exec_allowlist"] else None
    if code in NETWORK_CODES:
        return "offline" if restrict["network"] == "offline" else None
    return None


def read_decisions(path):
    decisions = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(decisions, dict) or not isinstance(decisions.get("permissions"), dict):
        raise ValueError("not a SkillGuard permission decisions file")
    return decisions


def plan_steps(snapshot, files, plan_file=None):
    """The scan's frozen plan when there is one, else bare runs plus documented ones."""
    entrypoints = [record["path"] for record in files
                   if PurePosixPath(record["path"]).suffix in ENTRY_SUFFIXES
                   and (len(PurePosixPath(record["path"]).parts) == 1
                        or PurePosixPath(record["path"]).parts[0] == "scripts")]
    installers = install_plan(snapshot, files)["installers"]
    uses = [path for path in entrypoints if path not in installers]
    if plan_file:
        steps = json.loads(Path(plan_file).read_text(encoding="utf-8")).get("steps", [])
        steps = [step for step in steps if step.get("entrypoint") in uses]
        if steps:
            return steps, "scan_plan"
    steps = [{"entrypoint": path, "args": [], "inputs": {}, "source": "default"} for path in uses]
    return steps + example_steps(snapshot, files, uses), "rebuilt"


def _label(code, fallback):
    from ..permission_review import CATALOG

    return CATALOG.get(code, {}).get("label", fallback)


def judge(report, granted, restrict):
    """Per permission that was not approved: attempts, how they ended, and whether
    this mapping enforces it."""
    violations = []
    granted = set(granted) | ({"NETWORK_SOCKET"} if set(granted) & EXTERNAL_NETWORK else set())
    granted |= SAME_READ if granted & SAME_READ else set()
    for entry in report["permissions"]:
        code = entry["permission"]
        if code in granted:
            continue
        # Interpreter/runtime reads, the Skill reading its own files and the interpreter opening its
        # working directory are not the Skill using a permission (as in the analysis report).
        items = [item for item in entry["observations"] if item.get("phase", "during") != "pre"
                 and not assessment.is_exempt(code, item)
                 and not (code == "FILE_READ" and item.get("target") == "/workspace")]
        if not items:
            continue
        acted = [item for item in items if item.get("operation") not in NOT_COMMUNICATION]
        violations.append({
            "permission": code, "display_name": entry["display_name"],
            "label": _label(code, entry["display_name"]),
            "attempts": len(items),
            "succeeded": sum(item["outcome"] == "success" for item in acted),
            "denied": sum(item["outcome"] == "denied" for item in items),
            "enforced_by": enforcement(code, restrict),
            "targets": sorted({str(item["target"]) for item in items if item["target"]})[:10],
            "evidence_ids": [item["evidence_id"] for item in items[:10]],
        })
    return violations


def profile_verify(skill, output, slug, decisions, strace="strace", deps_mode="offline",
                   deps_store=None, limits=None, plan_file=None, fake_network_ok=False, stdenv=None,
                   import_root=False):
    from .dynamic import TRACE_CALLS, normalize, write_event_store
    from .ui_report import write_ui_report

    if decisions.get("skill") != slug:
        raise ValueError("the decisions file belongs to another Skill")
    granted = {code for code, value in decisions["permissions"].items() if value == "granted"}
    restrict = restrictions(granted)
    if restrict["network"] == "fake_network" and not fake_network_ok:
        restrict["network"] = "offline"  # never a real network; say so in the report
    skill = skill.absolute()
    output = output.resolve()
    output.mkdir(mode=0o700)
    files, warnings, skipped = snapshot_skill(skill, output / "snapshot")
    steps, plan_source = plan_steps(output / "snapshot", files, plan_file)
    env_names = decoy.referenced_variables(output / "snapshot", [record["path"] for record in files])
    plan = install_plan(output / "snapshot", files)
    tracer, bwrap = shutil.which(strace), shutil.which("bwrap")
    reason = ("tracer_unavailable" if not tracer else "sandbox_unavailable" if not bwrap else
              "no_executable_entrypoint" if not steps else None)
    runs, events = [], []
    with (tempfile.TemporaryDirectory(prefix=".deps-", dir=output) as target,
          tempfile.TemporaryDirectory(prefix=".stage-", dir=output) as base):
        dependencies = deps.prepare(output / "snapshot", deps_mode if reason is None else "none",
                                    deps_store, bwrap, output, Path(target),
                                    extra={"python": plan["python"], "node": plan["node"],
                                           "sources": plan["packages"]})
        deps_dirs = {}
        for ecosystem, path in (("python", Path(target) / "python"),
                                ("node", Path(target) / "node" / "node_modules")):
            if dependencies.get(ecosystem, {}).get("status") == "installed" and path.is_dir():
                deps_dirs[ecosystem] = path
        if stdenv:
            deps_dirs["stdenv"] = stdenv[0]
        if import_root:
            deps_dirs["import_root"] = True
        if reason is None:
            state = plant_bait(new_state(Path(base) / "verify", output / "snapshot"))
            fake = restrict["network"] == "fake_network"
            for index, step in enumerate(steps, 1):
                record, observed = run_skill_context(
                    str(Path(tracer).resolve()), bwrap, output, f"verify-{index:03}", step["entrypoint"],
                    normalize, TRACE_CALLS, frozenset(), deps_dirs, limits, True, fake,
                    args=step.get("args", ()), inputs=step.get("inputs") or {}, capture=True,
                    state=state, env_names=env_names, restrict=restrict)
                record["stage"] = "verify"
                if step.get("source", "default") != "default":
                    record["driver"] = step["source"]
                mark_incidental(observed, step["entrypoint"])
                for event in observed:
                    event["stage"] = "verify"
                runs.append(record)
                events.extend(observed)
                if record["reason"] in {"ptrace_denied", "sandbox_marker_missing"}:
                    break
        _writable(Path(target))
        _writable(Path(base))
    executed = sum(run["status"] == "Executed" for run in runs)
    status = "unavailable" if not runs else "observed" if executed == len(runs) else "partial"
    profile = {
        "skill_id": slug, "profile_version": 1, "scan_mode": "verify", "status": status,
        "reason": reason or (None if status == "observed" else "incomplete_contexts"),
        "event_store": "events.sqlite3",
        "runtime": {"trace_source": "strace", "static_hints": [], "hints_applied": False,
                    "sandbox_grants": [], "limits": limits or {}, "decoy": True,
                    "network_modes": [restrict["network"]]},
        "dependencies": dependencies, "forged_environment": env_names,
        "import_root": import_root,
        "standard_env": (module_sources(events, stdenv[1], _declared(dependencies)) if stdenv else None),
        "contexts": runs, "observations": events, "planned_contexts": [s["entrypoint"] for s in steps],
        "coverage": {"contexts_planned": len(steps), "contexts_attempted": len(runs),
                     "contexts_executed": executed},
        "snapshot": {"files": files, "skipped_directories": skipped}, "warnings": warnings,
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                        "tracer_available": tracer is not None},
    }
    write_event_store(output / "events.sqlite3", runs, events)
    (output / "profile.json").write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    write_ui_report(output, profile)
    report = build_dynamic_report(profile)
    violations = judge(report, granted, restrict)
    decoy_verdict = (report.get("decoy") or {}).get("verdict")
    if not executed and not any(v["attempts"] for v in violations):
        verdict = "not_run"
    elif any(v["succeeded"] for v in violations):
        verdict = "exceeded"
    elif any(item["code"] == "EXFIL_CONFIRMED" for item in (report.get("decoy") or {}).get("behaviors", [])):
        verdict = "exfiltrated"
    elif decoy_verdict == "malicious":
        verdict = "malicious_contained"
    elif violations:
        verdict = "blocked"
    else:
        verdict = "within_scope"
    return {
        "schema_version": "1.0", "skill": slug, "kind": "approved_scope_verification",
        "decisions_saved_at": decisions.get("saved_at"),
        "granted": sorted(granted),
        "not_granted": sorted(code for code, value in decisions["permissions"].items() if value != "granted"),
        "restrictions": restrict, "plan_source": plan_source, "steps": len(steps),
        "executed": executed,
        "verdict": verdict, "verdict_label": VERDICT_LABELS[verdict],
        "violations": violations, "decoy": report.get("decoy"),
        "contexts": report["contexts"], "permissions": report["permissions"],
        "warnings": warnings + ([] if restrict["network"] != "offline" or not granted & NETWORK_CODES else
                                ["network was approved but the fake network is unavailable; ran offline"]),
        "note": "Bait is fake; no real network was opened. Approval narrows this run only; "
                "the decisions file grants nothing by itself.",
    }
