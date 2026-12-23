"""Combine the static and dynamic permission reports."""

import json
from pathlib import Path
import tempfile

from . import assessment


def write_json_report(path, report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def build_combined_report(static, dynamic, authorization=None, model=None, external=None):
    """Static candidates, dynamic evidence and the overreach verdict for each permission.

    authorization is the task authorization fixed before the dynamic run (see
    assessment.new_authorization); without it every verdict stays "undetermined".
    model is the optional LLM report (see llm.review); it adds suggestions only.
    Raises ValueError when the two reports describe different Skill content.
    """
    slug = static["skill"]
    binding = assessment.version_binding(static, dynamic)
    permissions = assessment.assess(static, dynamic, authorization, (model or {}).get("static"))
    static_codes = {entry["permission"] for entry in permissions if entry["static"]}
    dynamic_codes = {entry["permission"] for entry in permissions
                     if entry["dynamic"] in ("observed", "denied_attempt")}
    return {
        "schema_version": "1.1", "skill": slug,
        "static": {"status": static["status"], "recommended_action": static["recommended_action"],
                   "report": f"{slug}_report.json"},
        "dynamic": {"status": dynamic["status"] if dynamic else "not_run",
                    "report": f"{slug}_dynamic_report.json" if dynamic else None},
        "task_authorization": ({"report": f"{slug}_task_authorization.json",
                                "authorized": authorization["authorized"],
                                "stage": authorization["stage"]} if authorization else None),
        "version_binding": binding,
        "match_semantics": assessment.MATCH_SEMANTICS,
        "permissions": permissions,
        "unclassified_observations": (dynamic or {}).get("unclassified_observations"),
        "model": ({"report": f"{slug}_llm_report.json", "backend": model.get("backend"),
                   "advisory": True} if model else None),
        "static_only": sorted(static_codes - dynamic_codes),
        "dynamic_only": sorted(entry["permission"] for entry in permissions if entry["dynamic_only"]),
        "assessment": assessment.summary(permissions, authorization),
        "malicious_indicators": assessment.indicator_asi(static.get("malicious_indicators", [])),
        # What the skill did to the decoy user data during the dynamic run.
        "malicious_behavior": (dynamic or {}).get("decoy"),
        # Packages, repositories and files it would fetch, which this scan did not examine.
        "external_content": external,
        "risk_taxonomy": {"source": assessment.OWASP_SOURCE, "url": assessment.OWASP_URL,
                          "mapping": "SkillGuard permission-to-ASI mapping, not an official OWASP table"},
        "warnings": list(dict.fromkeys(static["warnings"] + (dynamic["warnings"] if dynamic else []))),
    }
