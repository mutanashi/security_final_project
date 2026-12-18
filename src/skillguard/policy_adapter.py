"""Evidence and review snapshots. No execution authority."""
import hashlib
import json
from pathlib import Path
import re
import uuid

from .combined import build_combined_report, write_json_report
from .permission_review import CATALOG, build_review
from .dynamic.policy import PERMISSIONS
from .static.scanner import RISK
from .risk_guidance import GUIDANCE


SEVERITY = {"critical":"極高", "high":"高", "medium":"中", "low":"低"}
ORDER = tuple(SEVERITY)


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("重複 JSON 欄位")
    return result


def read(path):
    if path.is_symlink():
        raise ValueError("拒絕符號連結")
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("預期 JSON 物件")
    return data


def paths(folder, slug):
    if not re.fullmatch(r"[\w-]+", slug):
        raise ValueError("無效的 Skill ID")
    base = Path(folder) / slug
    return {
        key: base.with_name(slug + suffix) for key, suffix in (
            ("static", "_report.json"), ("dynamic", "_dynamic_report.json"),
            ("combined", "_combined_report.json"), ("scan", "_scan_binding.json"),
            ("policy", "_assessment.json"),
            ("html", "_user_report.html"), ("markdown", "_user_report.md"))}


def invalidate(p):
    for key in ("markdown", "html", "policy"):
        p[key].unlink(missing_ok=True)


def start_scan(folder, slug):
    p = paths(folder, slug)
    invalidate(p)
    write_json_report(p["scan"], {"state": "incomplete"})


def finish_scan(folder, static, dynamic, combined):
    p = paths(folder, static["skill"])
    write_json_report(p["scan"], {"id": uuid.uuid4().hex, "sources": {
        "static": digest(static), "dynamic": digest(dynamic), "combined": digest(combined)}})


def validate(doc, version, slug):
    if doc.get("schema_version") != version or doc.get("skill") != slug:
        raise ValueError("Skill 或 Schema 不符")


def inputs(folder, slug):
    p = paths(folder, slug)
    static, combined, scan = (read(p[k]) for k in ("static", "combined", "scan"))
    if static is None:
        raise ValueError("缺少靜態報告")
    validate(static, "2.0", slug)
    if combined is not None:
        validate(combined, "1.0", slug)
    dynamic = None
    if combined is None or combined["dynamic"]["report"] is not None:
        dynamic = read(p["dynamic"])
    if dynamic is not None:
        validate(dynamic, "1.2", slug)
        if dynamic["status"] not in ("observed", "partial", "unavailable"):
            raise ValueError("未知動態狀態")
        hashes = dynamic.get("snapshot", {}).get("files", [])
        if len({x["path"] for x in hashes}) != len(hashes) or any(
                not re.fullmatch("[a-f0-9]{64}", x["sha256"]) for x in hashes):
            raise ValueError("動態快照格式不符")
    for doc, field in ((static, "locations"), (dynamic, "observations")):
        if doc is None:
            continue
        if not isinstance(doc["permissions"], list):
            raise ValueError("權限清單格式錯誤")
        seen = set()
        for item in doc["permissions"]:
            code = item["permission"]
            if code not in CATALOG or code in seen:
                raise ValueError("未知或重複權限 ID")
            seen.add(code)
            if not isinstance(item[field], list) or not all(isinstance(x, dict) for x in item[field]):
                raise ValueError("無效證據")
    if not isinstance(static["malicious_indicators"], list) or not isinstance(static["warnings"], list):
        raise ValueError("靜態報告缺少必要清單")
    if dynamic is not None and combined is None:
        raise ValueError("缺少合併報告，無法核對動態來源")
    if combined is not None and digest(build_combined_report(static, dynamic)) != digest(combined):
        raise ValueError("合併報告與來源不一致")
    sources = {"static": digest(static), "dynamic": digest(dynamic), "combined": digest(combined)}
    if scan is not None and (set(scan) != {"id", "sources"} or not re.fullmatch("[a-f0-9]{32}", scan.get("id", ""))
                             or scan.get("sources") != sources):
        raise ValueError("掃描未完成或摘要不符")
    binding = {"scan": scan, "sources": sources}
    review = build_review(static, dynamic)
    review["_source"] = binding
    return review, static, dynamic or {}


def safe_ref(value, path=False):
    if isinstance(value, str) and re.fullmatch(r"context-\d{3,6}:\d{1,10}", value) and not path:
        return value
    if not isinstance(value, str) or len(value) > 96 or "://" in value:
        return "已遮蔽"
    if path and value.lower().startswith(("home/", "users/", "mnt/")):
        return "已遮蔽"
    if re.search(r"(?i)token|password|secret|credential|private.key|api.key|sk-|ghp_|[a-z0-9]{24}", value):
        return "已遮蔽"
    pieces = value.split("/") if path else [value]
    return value if all(re.fullmatch(r"[\w-][\w.-]*", x) for x in pieces) else "已遮蔽"


def normalize(folder, slug):
    review, static, dynamic = inputs(folder, slug)
    matched = {i["permission"]: i for i in review["normal"] + review["advanced"]}
    hits = {i["permission"] for i in static["permissions"]}
    grants = dynamic.get("sandbox_grants")
    if grants is not None and (not isinstance(grants, list) or any(
            not isinstance(g, str) or g not in PERMISSIONS for g in grants)):
        raise ValueError("未知的動態測試環境設定")
    post = dynamic.get("network", {}).get("post_execution", {})
    contexts = dynamic.get("contexts", [])
    coverage = dynamic.get("coverage", {})
    uncertain = (len(contexts) != coverage.get("contexts_planned", 0)
                 or any(c.get("timeout") or c.get("status") != "executed"
                        or c.get("exit_code") != 0 for c in contexts))
    result = []
    for code, info in CATALOG.items():
        item = matched.get(code, {})
        observations = []
        for i, obs in enumerate(item.get("observations", [])):
            outcome = obs.get("outcome")
            if outcome not in ("success", "error", "denied") or obs.get("phase") not in ("during", "post"):
                uncertain = True
            observations.append(dict(index=i, evidence=safe_ref(obs.get("evidence_id")),
                                     outcome=outcome if outcome in ("success", "denied", "failed", "attempted", "error") else "unknown",
                                     phase=obs.get("phase") if obs.get("phase") in ("during", "post") else "unknown"))
        locations = [{"file": safe_ref(loc.get("file"), True),
                      "line": loc.get("line") if type(loc.get("line")) is int else None}
                     for loc in item.get("static_locations", [])]
        impact, advice = GUIDANCE[code]
        result.append(dict(permission=code, label=info["label"], risk=RISK[code],
                           detected=code in matched, static=code in hits, locations=locations,
                           dynamic=item.get("dynamic_status", "not_observed" if dynamic.get("status") in
                                            ("observed", "partial") else "not_run"),
                           observations=observations,
                           impact=impact, advice=advice))
    return dict(schema_version="2.0", sandbox_grants=grants, uncertain=uncertain, skill=safe_ref(slug),
                static=safe_ref(static["status"]), recommendation=safe_ref(static["recommended_action"]),
                indicators=len(static["malicious_indicators"]), warnings=len(review["warnings"])+len(dynamic.get("warnings", [])),
                dynamic=safe_ref(dynamic.get("status", "not_run")),
                gap={"sandbox_marker_missing": "未收到沙箱執行標記", "no_executable_entrypoint": "未找到可執行入口",
                     "incomplete_contexts": "部分入口未執行", "snapshot_incomplete": "快照不完整"}.get(dynamic.get("reason")),
                indicators_index=[{"file": safe_ref(x.get("file"), True),
                                   "line": x.get("line") if type(x.get("line")) is int else None}
                                  for x in static["malicious_indicators"]],
                coverage={k: v for k, v in dynamic.get("coverage", {}).items()
                          if k in ("contexts_planned", "contexts_attempted", "contexts_executed") and type(v) is int},
                post={k: len(post.get(k, [])) for k in ("residual_processes", "anomalies", "persistence_artifacts")},
                post_observed=post.get("observed") is True,
                snapshot_hash=digest(dynamic["snapshot"]["files"]) if dynamic.get("snapshot", {}).get("files") else None,
                source=review["_source"], permissions=result)


def verdict(data, found):
    from collections import Counter
    counts = Counter(x["risk"] for x in found)
    reasons = []
    flagged = (data["recommendation"] == "do_not_use"
               or data["static"] == "MALICIOUS_INDICATORS_DETECTED")
    if data["indicators"]:
        reasons.append(f"靜態規則偵測到 {data['indicators']} 筆惡意跡象")
    if counts["critical"]:
        reasons.append(f"偵測到 {counts['critical']} 類極高風險操作")
    if counts["high"] >= 2:
        reasons.append(f"偵測到 {counts['high']} 類高風險操作")
    severe = bool(reasons)
    if not severe and found and found[0]["risk"] != "low":
        for risk in ("high", "medium"):
            if counts[risk]:
                names = "、".join(x["label"] for x in found if x["risk"] == risk)
                reasons.append(f"{counts[risk]} 類{SEVERITY[risk]}風險操作包含{names}")
    if flagged and not data["indicators"] and not reasons:
        reasons.append("靜態模型發出警告，尚待人工複核")
    if data["post"]["anomalies"]:
        reasons.append("主程序退出後仍有網路活動，請先查明連線用途")
    cov = data["coverage"]
    if data["dynamic"] == "not_run":
        reasons.append("僅完成靜態掃描，實際行為未驗證")
    elif (data["dynamic"] != "observed" or cov.get("contexts_planned", 0) <= 0
            or cov.get("contexts_executed") != cov.get("contexts_planned") or not data["post_observed"]):
        reasons.append("動態檢測未完整涵蓋執行入口與退出後活動")
    if data["static"] != "NO_SUSPICIOUS_BEHAVIOR" and not severe and not flagged:
        reasons.append("靜態掃描結果需要複核")
    if data["post"]["residual_processes"] or data["post"]["persistence_artifacts"]:
        reasons.append("需核對退出後殘留的程序或持久化跡象")
    if data.get("uncertain"):
        reasons.append("部分入口逾時、失敗或缺少執行證據")
    if not data["source"]["scan"]:
        reasons.append("缺少掃描識別，無法確認來源是否屬於同一版本")
    if data["warnings"] and not severe and not flagged:
        reasons.append("掃描器發出警告，請核對原始報告")
    if data["gap"]:
        reasons.append(data["gap"])
    if severe:
        return "critical", "高危險，不建議使用", "。".join(reasons) + "。"
    if reasons:
        return "medium", "有風險", "。".join(reasons) + "。"
    return "low", "可安心使用（限本次檢測）", "已檢查所有列入測試的入口，未發現中度以上風險。未測行為仍屬未知。"


def adapt(folder, slug):
    try:
        data = normalize(folder, slug)
        found = sorted((x for x in data["permissions"] if x["detected"]),
                       key=lambda x: (ORDER.index(x["risk"]), x["permission"]))
        level, label, reason = verdict(data, found)
        data["assessment"] = dict(level=level, label=label, reason=reason, rule_version="1.1",
                                  high_risk_ids=[x["permission"] for x in found if x["risk"] in ("high", "critical")],
                                  counts={k: sum(x["risk"] == k for x in found) for k in ORDER})
        return data
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("報告欄位不完整") from exc


def generate(folder, slug):
    from .user_report import render
    from .html_report import html_report
    import tempfile
    p = paths(folder, slug)
    invalidate(p)
    try:
        model = adapt(folder, slug)
        markdown = render(model)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(markdown, encoding="utf-8")
            html = Path(tmp) / "report.html"
            html.write_text(html_report(model), encoding="utf8")
            write_json_report(p["policy"], model)
            html.replace(p["html"])
            report.replace(p["markdown"])
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError("報告欄位不完整") from exc
    finally:
        if not p["markdown"].exists():
            invalidate(p)
    return p["markdown"]
