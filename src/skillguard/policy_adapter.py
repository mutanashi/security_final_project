"""Evidence and review snapshots. No execution authority."""
import hashlib
import json
from pathlib import Path
import re
import uuid

from .combined import build_combined_report, write_json_report
from .permission_review import CATALOG, build_review, report_paths
from .static.scanner import RISK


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
    return {**report_paths(folder, slug), **{
        key: base.with_name(slug + suffix) for key, suffix in (
            ("combined", "_combined_report.json"), ("scan", "_scan_binding.json"),
            ("binding", "_review_binding.json"), ("policy", "_policy_review.json"),
            ("markdown", "_user_report.md"))}}


def invalidate(p):
    for key in ("markdown", "policy"):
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
    if dynamic is not None:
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
    decisions = read(p["decisions"])
    saved = read(p["binding"])
    active = False
    if decisions is not None:
        validate(decisions, "1.0", slug)
        choices = decisions["permissions"]
        if not isinstance(choices, dict) or any(
                k not in CATALOG or v not in ("granted", "not_granted") for k, v in choices.items()):
            raise ValueError("未知權限或決策值")
        if decisions.get("tiers") != {k: CATALOG[k]["tier"] for k in choices}:
            raise ValueError("權限分級不符")
        if not isinstance(decisions.get("saved_at"), str):
            raise ValueError("缺少審查時間")
        active = saved == {"source": binding, "decision": digest(decisions)}
    review = build_review(static, dynamic, decisions if active else None)
    review["_source"] = binding
    review["_previous"] = decisions is not None and not active
    if active and set(choices) - {i["permission"] for i in review["normal"] + review["advanced"]}:
        raise ValueError("決策含未偵測權限")
    return review, static, dynamic or {}, decisions, active


def load_review(folder, slug):
    try:
        return inputs(folder, slug)[0]
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError("報告欄位不完整") from exc


def bind_save(folder, review, payload):
    p = paths(folder, review["skill"])
    source = review["_source"]
    current = load_review(folder, review["skill"])
    if current["_source"] != source:
        raise ValueError("掃描已變更，請重新審查")
    if set(payload["permissions"]) != {i["permission"] for i in current["normal"] + current["advanced"]}:
        raise ValueError("審查清單與偵測結果不符")
    invalidate(p)
    write_json_report(p["decisions"], payload)
    write_json_report(p["binding"], {"source": source, "decision": digest(payload)})
    generate(folder, review["skill"])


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


def adapt(folder, slug):
    review, static, dynamic, decisions, active = inputs(folder, slug)
    matched = {i["permission"]: i for i in review["normal"] + review["advanced"]}
    hits = {i["permission"] for i in static["permissions"]}
    raw = (decisions or {}).get("permissions", {})
    post = dynamic.get("network", {}).get("post_execution", {})
    result = []
    for code, info in CATALOG.items():
        item = matched.get(code, {})
        observations = []
        for i, obs in enumerate(item.get("observations", [])):
            outcome = obs.get("outcome")
            observations.append(dict(index=i, evidence=safe_ref(obs.get("evidence_id")),
                                     outcome=outcome if outcome in ("success", "denied", "failed", "attempted", "error") else "unknown",
                                     phase=obs.get("phase") if obs.get("phase") in ("during", "post") else "unknown"))
        locations = [{"file": safe_ref(loc.get("file"), True),
                      "line": loc.get("line") if type(loc.get("line")) is int else None}
                     for loc in item.get("static_locations", [])]
        current = active and code in raw and code in matched
        decision = ("unverified" if code in raw and not current else
                    "needs_scope" if raw.get(code) == "granted" else
                    "not_granted" if current else "unreviewed")
        advice = {"FILE_READ": "選取可讀檔案或目錄", "FILE_WRITE": "指定輸出目錄，另行確認覆寫",
                  "NETWORK_HTTP": "確認必要外部網域",
                  "ENV_WRITE": "確認變數名稱及可修改的程序",
                  "SHELL_EXEC": "確認命令、參數及子程序"}.get(code, "逐項確認操作、目標與必要性")
        if decision == "not_granted":
            advice = "維持未授權，必要時重新審查"
        elif decision == "unverified":
            advice = "重新核對本次報告"
        result.append(dict(permission=code, label=info["label"], tier=info["tier"], risk=RISK[code],
                           detected=code in matched, static=code in hits, locations=locations,
                           dynamic=item.get("dynamic_status", "not_observed" if dynamic.get("status") in
                                            ("observed", "partial") else "not_run"),
                           observations=observations, original=raw.get(code), applicable=current,
                           decision=decision, scope=None, overwrite=False, authorized=False,
                           advice=advice))
    return dict(schema_version="1.0", executable=False, skill=safe_ref(slug),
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
                source=review["_source"], decisions_hash=digest(decisions) if decisions else None,
                review_state="missing" if decisions is None else "matched" if active else "unverified",
                permissions=result)


def generate(folder, slug):
    from .user_report import render
    import tempfile
    p = paths(folder, slug)
    invalidate(p)
    try:
        model = adapt(folder, slug)
        markdown = render(model)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(markdown, encoding="utf-8")
            write_json_report(p["policy"], model)
            report.replace(p["markdown"])
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError("報告欄位不完整") from exc
    finally:
        if not p["markdown"].exists():
            p["policy"].unlink(missing_ok=True)
    return p["markdown"]
