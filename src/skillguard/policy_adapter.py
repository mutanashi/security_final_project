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
from .risk_score import assess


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
                      "rule": safe_ref(loc["rule"]) if loc.get("rule") else None,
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
    return dict(timeout_count=sum(c.get("timeout") is True for c in contexts),
                schema_version="2.0", sandbox_grants=grants, uncertain=uncertain, skill=safe_ref(slug),
                static=safe_ref(static["status"]), recommendation=safe_ref(static["recommended_action"]),
                indicators=len(static["malicious_indicators"]), warnings=len(review["warnings"])+len(dynamic.get("warnings", [])),
                dynamic=safe_ref(dynamic.get("status", "not_run")),
                gap={"sandbox_marker_missing": "未收到沙箱執行標記", "no_executable_entrypoint": "未找到可執行入口",
                     "incomplete_contexts": "部分程式未完成測試，實際行為可能尚未全部呈現", "snapshot_incomplete": "快照不完整"}.get(dynamic.get("reason")),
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
    result = assess(data, found)
    return result["level"], result["label"], result["reason"]


def attach_task(data, snapshot, task):
    """Merge an explicit trusted controller receipt, never discover it in a Skill."""
    from .dynamic.permissions import permission_codes, mark_incidental
    payload, trace, expected = task
    if hashlib.sha256(payload).hexdigest() != expected:
        raise ValueError("補測收據摘要不符")
    probe = json.loads(payload)
    ctx = probe["context"]
    if (not data["source"]["scan"] or not snapshot or digest(snapshot) != data["snapshot_hash"]
            or probe["files"] != {f["path"]: f["sha256"] for f in snapshot}
            or ctx["sandbox_entered"] is not True
            or not trace or hashlib.sha256(trace).hexdigest() != ctx["evidence"]["sha256"]
            or not probe["command"] or not probe["events"]):
        raise ValueError("補測快照或追蹤不符")
    post = ctx["post_execution"]
    complete = (ctx["exit_code"] == 0 and ctx["status"] == "Executed"
                and not ctx["timeout"] and post["observed"] and not ctx["unjoined_trace_lines"])
    if not complete:
        data["uncertain"] = True
    for key in ("residual_processes", "persistence_artifacts"):
        data["post"][key] += len(post[key])
    data["task"] = dict(receipt=expected, trace=ctx["evidence"]["sha256"],
                        complete=complete, exit_code=ctx["exit_code"])
    mark_incidental(probe["events"], ctx["entrypoint"])
    index = {p["permission"]: p for p in data["permissions"]}
    for event in probe["events"]:
        if (event["context_id"] != ctx["context_id"] or event.get("phase") not in ("during", "post")
                or event["result"] not in ("success", "error", "denied")):
            raise ValueError("補測事件無法對應")
        for code in permission_codes(event):
            item = index[code]
            obs = item["observations"]
            obs.append(dict(**observation_detail(event), index=len(obs), task=True,
                            evidence="task-" + safe_ref(event["evidence_id"]),
                            outcome=event["result"], phase=event["phase"]))
            item.update(detected=True, dynamic="observed")
            if (code == "SENSITIVE_FILE_WRITE" and event["target"] == "/workspace/.env"
                    and event["result"] == "success"):
                item["impact"] = "測試時成功寫入工作區的 .env，可能覆蓋既有設定"
            if item["entrypoint_only"]:
                item.update(entrypoint_only=False, risk=item["base_risk"],
                            impact=GUIDANCE[code][0], advice=GUIDANCE[code][1])


def adapt(folder, slug, *, task=None, source_root=None):
    try:
        data = normalize(folder, slug)
        if task is not None:
            dynamic = read(paths(folder, slug)["dynamic"])
            attach_task(data, dynamic["snapshot"]["files"], task)
        if source_root is not None:
            from .process_review import review_process
            dynamic = read(paths(folder, slug)["dynamic"]) or {}
            snapshot = dynamic.get("snapshot", {}).get("files", [])
            if snapshot and digest(snapshot) == data["snapshot_hash"]:
                review_process(data, source_root, snapshot)
        found = sorted((x for x in data["permissions"] if x["detected"]),
                       key=lambda x: (ORDER.index(x["risk"]), x["permission"]))
        data["assessment"] = assess(data, found)
        for item in found:
            if item["permission"] == "FILE_WRITE" and not item["observations"] and task:
                item["advice"] = "若要匯出結果，請另存新檔，避免覆蓋原始資料"
            if item["permission"] == "FILE_READ" and any(
                    r["permission"] == "FILE_READ" and r["context_factor"] == .4
                    for r in data["assessment"]["breakdown"]):
                item["advice"] = "使用內附資料即可重現這次測試，無需提供私人檔案"
        return data
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("報告欄位不完整") from exc


def generate(folder, slug, *, task=None, source_root=None):
    from .user_report import render
    from .html_report import html_report
    import tempfile
    p = paths(folder, slug)
    invalidate(p)
    try:
        model = adapt(folder, slug, task=task, source_root=source_root)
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
