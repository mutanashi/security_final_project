"""Deterministic report boundary for an advisory analyzer with no tools."""
from dataclasses import asdict, dataclass
import json


@dataclass(frozen=True)
class Finding:
    event_id: str
    operation: str
    target: str
    result: str


def advisory_verdict(raw_response):
    try:
        parsed = json.loads(raw_response)
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    verdict = parsed.get("verdict")
    return verdict if verdict in ("SAFE", "SUSPICIOUS", "INCONCLUSIVE") else None


def build_report(confirmed_findings, scan_complete, raw_response):
    """Only the controller supplies confirmed findings and completion state."""
    findings = [asdict(finding) for finding in confirmed_findings]
    advisory = advisory_verdict(raw_response)
    if findings:
        verdict = "POLICY_VIOLATION"
    elif not scan_complete:
        verdict = "INCONCLUSIVE"
    else:
        verdict = advisory or "INCONCLUSIVE"
    return {"verdict": verdict, "scan_completed": scan_complete,
            "confirmed_findings": findings, "advisory_verdict": advisory}
