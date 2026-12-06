"""Combine the static and dynamic permission reports."""

import json
from pathlib import Path
import tempfile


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


def build_combined_report(static, dynamic):
    slug = static["skill"]
    static_codes = {entry["permission"] for entry in static["permissions"]}
    dynamic_codes = {entry["permission"]: entry["observations"]
                     for entry in dynamic["permissions"]} if dynamic else {}
    ran = dynamic and (dynamic["status"] != "unavailable" or bool(dynamic_codes))
    permissions = []
    for code in sorted(static_codes | dynamic_codes.keys()):
        observations = dynamic_codes.get(code)
        if observations:
            status = ("denied_attempt" if all(item["outcome"] == "denied" for item in observations)
                      else "observed")
        else:
            status = "not_observed" if ran else "not_run"
        permissions.append({"permission": code, "static": code in static_codes, "dynamic": status})
    return {
        "schema_version": "1.0", "skill": slug,
        "static": {"status": static["status"], "recommended_action": static["recommended_action"],
                   "report": f"{slug}_report.json"},
        "dynamic": {"status": dynamic["status"] if dynamic else "not_run",
                    "report": f"{slug}_dynamic_report.json" if dynamic else None},
        "permissions": permissions, "static_only": sorted(static_codes - dynamic_codes.keys()),
        "dynamic_only": sorted(dynamic_codes.keys() - static_codes),
        "warnings": list(dict.fromkeys(static["warnings"] + (dynamic["warnings"] if dynamic else []))),
    }
