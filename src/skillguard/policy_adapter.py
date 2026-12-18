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


def entrypoint_reads_only(events, dynamic):
    """Check the observed read scope, without guessing which process initiated it."""
    contexts = dynamic.get("contexts", [])
    files = {f["path"] for f in dynamic.get("snapshot", {}).get("files", [])}
    entries = {c.get("id"): c.get("entrypoint") for c in contexts}
    if not entries or len(entries) != len(contexts) or dynamic.get("status") != "observed":
        return False
    seen = set()
    for event in events:
        key = event.get("context_id")
        path = entries.get(key)
        if (not key or not path or path not in files or event.get("phase") != "during"
                or safe_ref(path, True) != path or not path.endswith(".py")):
            return False
        if event.get("target") == "/skill/" + path and event.get("outcome") == "success":
            seen.add(key)
        elif not (event.get("target") == "/etc/localtime" and event.get("outcome") == "error"
                  and event.get("errno") == "ENOENT"):
            return False
    return seen == set(entries)


def observation_detail(obs):
    """Keep only known error names and coarse target classes, never raw paths."""
    err = obs.get("errno")
    allowed = ("ENOENT", "ENOTDIR", "EACCES", "EPERM", "EROFS", "EISDIR",
               "EEXIST", "ENOSPC", "ECONNREFUSED", "ENETUNREACH", "ETIMEDOUT")
    path = obs.get("target")
    kind = None
    if isinstance(path, str) and ".." not in path.split("/"):
        if path == "/etc/localtime":
            kind = "timezone"
        elif re.fullmatch(r"/usr/lib/python3[.]\d+/.+", path):
            kind = "cache" if path.endswith(".pyc") else "library"
        elif path == "/skill" or path.startswith("/skill/"):
            kind = "skill"
        elif path.startswith("/workspace/"):
            kind = "workspace"
    return dict(errno=err if err in allowed else None, target_kind=kind)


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
            observations.append(dict(**observation_detail(obs), index=i, evidence=safe_ref(obs.get("evidence_id")),
                                     outcome=outcome if outcome in ("success", "denied", "failed", "attempted", "error") else "unknown",
                                     phase=obs.get("phase") if obs.get("phase") in ("during", "post") else "unknown"))
        locations = [{"file": safe_ref(loc.get("file"), True),
                      "line": loc.get("line") if type(loc.get("line")) is int else None}
                     for loc in item.get("static_locations", [])]
        impact, advice = GUIDANCE[code]
        scoped = (code == "FILE_READ" and code not in hits and review["_source"]["scan"] is not None
                  and not uncertain and entrypoint_reads_only(item.get("observations", []), dynamic))
        if scoped:
            impact = "本次只成功讀取 Skill 自身的入口程式"
            advice = "若日後要求讀取其他文件，請重新檢測"
        if code == "SENSITIVE_FILE_WRITE" and any(
                o.get("target") == "/workspace/.env" and o.get("outcome") == "success"
                for o in item.get("observations", [])):
            impact = "測試時成功寫入工作區的 .env，可能覆蓋既有設定"
            advice = "先檢查輸出內容，改用 .env.example 或空白工作區"
        result.append(dict(permission=code, label=info["label"], base_risk=RISK[code],
                           risk="low" if scoped else RISK[code], entrypoint_only=scoped,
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
    for item in found:
        if item["risk"] != "critical":
            continue
        label = item.get("label", "極高風險操作")
        outcomes = {o["outcome"] for o in item.get("observations", [])}
        if "success" in outcomes:
            reasons.append(f"沙箱記錄到「{label}」成功，屬極高風險")
        elif outcomes == {"denied"}:
            reasons.append(f"沙箱已阻擋「{label}」，此操作屬極高風險")
        elif outcomes:
            reasons.append(f"沙箱記錄到「{label}」的嘗試，屬極高風險")
        else:
            reasons.append(f"靜態規則偵測到「{label}」，屬極高風險")
    # One connection can carry both network labels. Do not count it twice.
    high = [x for x in found if x["risk"] == "high"]
    refs = [{o["evidence"] for o in x.get("observations", [])} for x in high]
    shared = (len(high) >= 2 and all(not x.get("static") for x in high)
              and all(r and r == refs[0] and "已遮蔽" not in r for r in refs))
    if counts["high"] >= 2 and not shared:
        reasons.append(f"偵測到 {counts['high']} 類高風險操作")
    if any(x.get("permission") == "NETWORK_SOCKET" and any(
            e["phase"] == "post" and e["outcome"] == "success" for e in x["observations"])
            for x in found):
        reasons.append("主程序退出後仍有成功的網路操作，請先查明背景程序用途")
    severe = bool(reasons)
    if not severe and found and found[0]["risk"] != "low":
        for risk in ("high", "medium"):
            if counts[risk]:
                names = "、".join(x["label"] for x in found if x["risk"] == risk)
                reasons.append(f"{counts[risk]} 類{SEVERITY[risk]}風險操作包含{names}")
    if shared:
        reasons.append("同一組動態事件對應多個高風險類別，不重複升級")
    if data["post"]["anomalies"] and not severe:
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
    if flagged and not reasons:
        reasons.append("檢測發現疑點，使用前請先核對程式內容")
    if severe:
        return "critical", "高危險，不建議使用", "。".join(reasons) + "。"
    if reasons:
        return "medium", "有風險", "。".join(reasons) + "。"
    if any(x.get("entrypoint_only") for x in found):
        return "low", "可安心使用", "本次只成功讀取 Skill 自身的入口程式，未偵測到中度以上風險操作。"
    return "low", "可安心使用", "已檢查所有列入測試的入口，未發現中度以上風險。未測行為仍屬未知。"


def adapt(folder, slug):
    try:
        data = normalize(folder, slug)
        found = sorted((x for x in data["permissions"] if x["detected"]),
                       key=lambda x: (ORDER.index(x["risk"]), x["permission"]))
        level, label, reason = verdict(data, found)
        data["assessment"] = dict(level=level, label=label, reason=reason, rule_version="1.2",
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
