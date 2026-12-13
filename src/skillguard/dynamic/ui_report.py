"""Project a dynamic profiler's evidence into the versioned UI contract."""

from collections import Counter
import json
from pathlib import Path
import re
import unicodedata


OUTCOMES = ("success", "denied", "error")
# Unicode letters and digits are allowed so non-ASCII file names (e.g. 密鑰.txt) are shown.
WORKSPACE_TARGET = re.compile(r"/workspace/(?:[\w.-]+/)*[\w.-]+")
# Control (Cc) and format (Cf: zero-width, bidi overrides, BOM) characters can hide
# or reorder what the reader sees, so any target containing one is not displayed.
HIDDEN_CATEGORIES = {"Cc", "Cf"}


def display_target(event):
    target = event.get("target")
    if isinstance(target, str) and len(target) <= 160:
        if any(unicodedata.category(ch) in HIDDEN_CATEGORIES for ch in target):
            return None
        if event["resource_type"] == "filesystem" and WORKSPACE_TARGET.fullmatch(target):
            if not {".", ".."}.intersection(target.split("/")):
                return target
        if event["resource_type"] == "network" and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}", target):
            return target
    return None


def build_ui_report(profile):
    coverage = profile["coverage"]
    contexts = profile["contexts"]
    attempted = coverage["contexts_attempted"]
    executed = coverage["contexts_executed"]
    planned = coverage.get("contexts_planned")
    status = ("unavailable" if not executed else "partial"
              if attempted != executed or (planned is not None and executed < planned) else "observed")
    if profile["limitations"].get("tracer_available") is False:
        reason = "tracer_unavailable"
    elif not executed:
        reason = "no_verified_execution"
    elif status == "partial":
        reason = "incomplete_contexts"
    else:
        reason = None

    status = profile.get("status", status)
    reason = profile.get("reason", reason)

    events = [
        {"id": event["evidence_id"], "context_id": event["context_id"],
         "resource_type": event["resource_type"], "operation": event["operation"],
         "target": display_target(event), "outcome": event["result"], "errno": event.get("errno")}
        for event in profile["observations"]
    ]
    counts = Counter(event["outcome"] for event in events)
    functional = profile.get("result", {})
    return {
        "schema_version": 1,
        "skill_id": profile["skill_id"],
        "scan_mode": profile["scan_mode"],
        "status": status,
        "reason": reason,
        "summary": {"events": len(events), "outcomes": {key: counts[key] for key in OUTCOMES},
                    "functional_contexts_passed": sum(
                        context.get("functional_check_passed") is True for context in contexts
                    ),
                    "functional_task_passed": functional.get("functional_task_passed"),
                    "termination": functional.get("termination")},
        "coverage": {**coverage, "contexts_planned": planned,
                     "contexts_unverified": attempted - executed},
        "contexts": [
            {"id": context["context_id"], "status": context["status"].lower(),
             "reason": context.get("reason"), "values": context.get("values", {}),
             "functional_check_passed": context.get("functional_check_passed")}
            for context in contexts
        ],
        "events": events,
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown"},
    }


def write_ui_report(output: Path, profile):
    path = output / "ui-report.json"
    temporary = output / ".ui-report.json.tmp"
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(build_ui_report(profile), stream, indent=2)
        stream.write("\n")
    temporary.replace(path)
    return path
