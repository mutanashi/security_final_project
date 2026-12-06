"""Project runtime observations onto SkillGuard's permission vocabulary."""

from collections import defaultdict
import ipaddress
from pathlib import PurePosixPath

from ..static.scanner import NAMES, SENSITIVE
from .sandbox_worker import SYSTEM_PATHS


def mark_incidental(events, entrypoint):
    starting = True
    for event in events:
        target = event["target"] or ""
        if target == f"/skill/{entrypoint}":
            starting = False
        if (starting and event["resource_type"] == "filesystem"
                and event["operation"] == "read"
                and any(target == path or target.startswith(path + "/") for path in SYSTEM_PATHS)):
            event["incidental"] = True


def permission_codes(event):
    if event.get("incidental"):
        return
    kind, operation = event["resource_type"], event["operation"]
    target = event["target"] or ""
    if kind == "filesystem":
        sensitive = bool(SENSITIVE.search(target))
        if operation == "read":
            yield "SENSITIVE_FILE_READ" if sensitive else "FILE_READ"
        elif operation in {"write", "read_write"}:
            yield "SENSITIVE_FILE_WRITE" if sensitive else "FILE_WRITE"
    elif kind == "network":
        yield "NETWORK_SOCKET"
        if operation == "connect" and target:
            try:
                ip = ipaddress.ip_address(target.rsplit(":", 1)[0].strip("[]"))
            except ValueError:
                return
            if ip.is_loopback or ip.is_private:
                yield "NETWORK_INTERNAL"
    elif kind == "process":
        yield "PROCESS_EXEC"
        if operation == "exec" and PurePosixPath(target).name in {"sh", "bash", "dash", "zsh"}:
            yield "SHELL_EXEC"


def build_dynamic_report(profile):
    permissions = defaultdict(list)
    for event in profile["observations"]:
        for code in permission_codes(event):
            permissions[code].append({
                "evidence_id": event["evidence_id"], "context_id": event["context_id"],
                "target": event["target"], "outcome": event["result"], "errno": event["errno"],
            })
    by_entrypoint = {run["entrypoint"]: run for run in profile["contexts"]}
    contexts = []
    for index, entrypoint in enumerate(profile["planned_contexts"], 1):
        run = by_entrypoint.get(entrypoint)
        contexts.append({
            "id": f"context-{index:03}", "entrypoint": entrypoint,
            "status": run["status"].lower() if run else "unknown",
            "reason": run["reason"] if run else profile["reason"],
            "exit_code": run["exit_code"] if run else None,
            "timeout": run["timeout"] if run else False,
        })
    return {
        "schema_version": "1.0", "skill": profile["skill_id"], "status": profile["status"],
        "reason": profile["reason"],
        "permissions": [{"permission": code, "display_name": NAMES[code], "observations": items}
                        for code, items in sorted(permissions.items())],
        "contexts": contexts,
        "coverage": profile["coverage"], "snapshot": profile["snapshot"],
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown"},
        "warnings": profile["warnings"],
    }
