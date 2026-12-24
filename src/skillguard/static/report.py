"""Serialize machine-readable results and concise reports."""

import hashlib
import json
import re
from html import escape
from pathlib import Path
from typing import Any

from .scanner import SUSPICIONS


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def report_slug(result: dict[str, Any]) -> str:
    """Build a portable report basename from the scanned directory."""
    name = Path(result["skill"]["root"]).name
    return re.sub(r"[^\w-]+", "-", name).strip("-") or "skill"


def _code(value: object) -> str:
    single_line = " ".join(str(value).splitlines())
    return f"<code>{escape(single_line)}</code>"


def build_report(result: dict[str, Any]) -> dict[str, Any]:
    """Build the JSON 2.0 payload shared by the CLI and rule benchmarks."""
    by_permission = {
        item["permission"]: {
            "permission": item["permission"],
            "display_name": item["display_name"],
            "locations": [],
        }
        for item in result["permissions"]
    }
    malicious_indicators, suspicions = [], []
    for finding in result["findings"]:
        permission = finding["permission"]
        malicious = finding["is_malicious_indicator"]
        suspicious = finding["rule_id"] in SUSPICIONS
        location = {
            "file": finding["file"],
            "line": finding["line"],
            "rule": finding["rule_id"],
            "classification": "malicious_indicator" if malicious else "suspicion" if suspicious else "permission_review",
        }
        if permission is not None:
            by_permission[permission]["locations"].append(location)
        if malicious:
            malicious_indicators.append({"permission": permission, **location})
        elif suspicious:
            suspicions.append({"permission": permission, **location, "text": finding["evidence"]})

    return {
        "schema_version": "2.0",
        "model_version": result["model_version"],
        "skill": report_slug(result),
        "status": result["status"],
        "recommended_action": result["recommended_action"],
        "permissions": list(by_permission.values()),
        "malicious_indicators": malicious_indicators,
        # Reasons to look, with the sentence itself; they never make the result malicious.
        "suspicions": suspicions,
        "model_label": result.get("model_label"),
        "warnings": result["warnings"],
        # Per-file hashes so a dynamic report can be bound to the same Skill content.
        "skill_files": [{"path": item["path"], "sha256": item["sha256"]}
                        for item in result.get("files", []) if item.get("sha256")],
    }


def report_fingerprint(payload: dict[str, Any]) -> str:
    """Hash the JSON values independently of formatting and platform newlines."""
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _bullet(permission: str | None, location: dict[str, Any]) -> str:
    rule = _code(location["rule"])
    operation = f"{_code(permission)} · {rule}" if permission else rule
    return f"- {operation} · {_code(location['file'])}:{location['line']}"


def _markdown(payload: dict[str, Any], language: str) -> str:
    zh = language == "zh-TW"
    title = "SkillGuard 靜態分析報告" if zh else "SkillGuard Static Analysis Report"
    if payload.get("model_label") == "malicious" and not payload["malicious_indicators"]:
        advice = ("可疑：只有統計模型懷疑它是惡意，規則沒有找到可定位的跡象，請人工複核。" if zh else
                  "Only the statistical model flags this Skill; no rule finding supports it. Review it by hand.")
    elif payload["recommended_action"] == "do_not_use":
        advice = "建議不要使用此 Skill。" if zh else "Do not use this Skill."
    else:
        advice = "請逐項審查偵測到的權限。" if zh else "Review each detected permission."

    malicious = [_bullet(item["permission"], item) for item in payload["malicious_indicators"]]
    review = [
        _bullet(item["permission"], location)
        for item in payload["permissions"]
        for location in item["locations"]
        if location["classification"] != "malicious_indicator"
    ]
    none = "- 無。" if zh else "- None."
    lines = [
        f"# {title}", "",
        f"- Skill · {_code(payload['skill'])}",
        f"- {'使用建議' if zh else 'Recommendation'} · {advice}", "",
        f"## {'惡意跡象' if zh else 'Malicious indicators'}", "",
        *(malicious or [none]), "",
        *([f"## {'可疑之處' if zh else 'Reasons to look closer'}", "",
           *(f"{_bullet(item['permission'], item)} · {_code(item['text'])}" for item in payload["suspicions"]), ""]
          if payload.get("suspicions") else []),
        f"## {'權限審查' if zh else 'Permission review'}", "",
        *(review or [none]), "",
        f"## {'分析範圍' if zh else 'Scope'}", "",
        "- 結果來自原始檔的靜態分析。行號從 1 起算。"
        if zh else "- Results come from static source analysis. Line numbers start at 1.",
    ]
    for warning in payload["warnings"]:
        lines.append(f"- {'掃描警告' if zh else 'Scan warning'} · {_code(warning)}")
    return "\n".join(lines) + "\n"


def write_reports(
    result: dict[str, Any],
    outdir: str | Path,
    language: str | None = "zh-TW",
    include_json: bool = True,
) -> list[Path]:
    """Write the UI handoff JSON and a matching Markdown report."""
    if language not in (None, "zh-TW", "en"):
        raise ValueError("Report language must be zh-TW or en.")
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    payload = build_report(result)
    slug = payload["skill"]
    paths = []
    if include_json:
        paths.append(_write_json(out / f"{slug}_report.json", payload))
    if language is not None:
        path = out / f"{slug}_report_{language}.md"
        path.write_text(_markdown(payload, language), encoding="utf-8")
        paths.append(path)
    return paths

def write_summary(samples: list[dict[str, Any]], outdir: str | Path) -> Path:
    """Score results against independently assigned directory labels."""
    counts = dict.fromkeys(("true_positive", "false_positive", "true_negative", "false_negative"), 0)
    outcomes = {
        ("malicious", True): "true_positive",
        ("benign", True): "false_positive",
        ("benign", False): "true_negative",
        ("malicious", False): "false_negative",
    }
    for sample in samples:
        outcome = outcomes.get((sample["expected_label"], sample["detected"]))
        sample["outcome"] = outcome
        if outcome:
            counts[outcome] += 1
    tp, fp, tn, fn = counts.values()
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    metrics = {"precision": precision, "recall": recall, "f1": f1}
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    unknown = len(samples) - (tp + fp + tn + fn)
    payload = {
        "schema_version": "1.0",
        "evaluation": "Labels use top-level benign/ and malicious/ directories. Both alert statuses count as positive.",
        "sample_count": len(samples),
        "benign_count": fp + tn,
        "malicious_count": tp + fn,
        "unlabeled_count": unknown,
        "confusion_matrix": counts,
        "metrics": metrics,
        "known_limitations": [
            "Metrics apply to the labeled inputs only. Bundled fixtures were used during development.",
            "Skipped scans are reported by the CLI and make the batch exit nonzero.",
        ],
        "samples": samples,
    }
    for lang, title, labels, note in (
        ("zh-TW", "評測摘要", "樣本／良性／可疑或惡意／未標記",
         "評分只納入有標籤的樣本。隨附樣本用於開發回歸測試。"),
        ("en", "Evaluation Summary", "Samples / benign / suspicious or malicious / unlabeled",
         "Scoring includes labeled samples only. The bundled fixtures serve as development regression tests."),
    ):
        lines = [
            f"# SkillGuard {title}", "",
            f"- {labels} — {len(samples)} / {fp + tn} / {tp + fn} / {unknown}",
            f"- TP / FP / TN / FN — {tp} / {fp} / {tn} / {fn}",
            "- " + ", ".join(
                f"{name} {value:.3f}" if value is not None else f"{name} N/A"
                for name, value in metrics.items()
            ),
            f"- {note}", "",
        ]
        for sample in samples:
            permissions = ", ".join(sample["permissions"]) or "—"
            lines.append(
                f"- {_code(sample['id'])} · {sample['status']} · "
                f"{sample['outcome'] or '—'} · {permissions}"
            )
        (out / f"evaluation_summary_{lang}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return _write_json(out / "evaluation_summary.json", payload)
