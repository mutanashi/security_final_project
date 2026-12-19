"""Adapter risk rule 2.4. Points are heuristics, never probabilities or grants."""
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP

BASE = {"critical": 95, "high": 70, "medium": 35, "low": 10}
WEIGHTS = (100, 25, 10)
# Dynamic schema 1.2, see dynamic.permissions.permission_codes.
TRACKED_OPERATIONS = frozenset({
    "FILE_READ", "FILE_WRITE", "SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE",
    "NETWORK_SOCKET", "NETWORK_INTERNAL", "PROCESS_EXEC", "SHELL_EXEC",
})


def evidence(item):
    outcomes = {o["outcome"] for o in item.get("observations", [])}
    if "success" in outcomes:
        return 100, "沙箱實測成功"
    if "denied" in outcomes:
        return 95, "沙箱記錄到受阻嘗試"
    if outcomes:
        return 90, "有操作紀錄，未確認成功"
    locations = item.get("locations", [])
    # A password example in reference material is weak API-key evidence.
    # Keep all Markdown findings visible and retain the major-risk floors.
    if (item.get("permission") == "API_KEY_ACCESS" and item.get("static")
            and locations and all(str(loc.get("file", "")).lower().endswith(".md")
                                  for loc in locations)):
        return 75, "僅在 Markdown 文件中命中，未確認金鑰用途"
    if (item.get("permission") == "FILE_DELETE" and locations
            and all(loc.get("rule") == "file_delete" for loc in locations)):
        # Python's suffix rule also matches collection.remove(). Do not discard it.
        return 50, "僅有方法名稱匹配，無法確認操作對象"
    if not item.get("static", True):
        return 100, "來源不足，不折減"
    if item.get("permission") in TRACKED_OPERATIONS:
        return 90, "靜態命中，未證實相關功能已完整測試"
    return 90, "靜態命中，沙箱未追蹤此類操作"


def context(item, complete):
    if complete and item.get("entrypoint_only"):
        return 15, "僅成功讀取自身入口程式"
    events = item.get("observations", [])
    if (complete and item.get("permission") == "FILE_READ" and not item.get("static")
            and any(o.get("target_kind") == "skill" and o["outcome"] == "success" for o in events)
            and all(o.get("phase") == "during" and (
                (o["outcome"] == "success" and o.get("target_kind") in {"skill", "library", "cache"})
                or (o["outcome"] == "error" and o.get("errno") == "ENOENT"
                    and o.get("target_kind") in {"timezone", "cache", "skill", "library"})
            ) for o in events)):
        return 40, "沙箱僅讀取 Skill 內附檔案與 Python 函式庫"
    if (complete and item.get("permission") == "FILE_WRITE" and not item.get("static")
            and events and all(o.get("target_kind") == "workspace" and o["outcome"] == "success"
                               for o in events)):
        return 80, "僅觀察到隔離工作區寫入"
    return 100, "未證明操作範圍受限"


def limitations(data):
    cov = data["coverage"]
    planned = cov.get("contexts_planned", 0)
    if data["dynamic"] == "not_run":
        yield "僅完成靜態掃描，實際行為未驗證"
    elif data["dynamic"] == "unavailable":
        yield "無法執行動態測試" + (f"，{data['gap']}" if data["gap"] else "")
    elif data["gap"]:
        yield data["gap"]
    elif (data["dynamic"] != "observed" or planned <= 0
          or cov.get("contexts_executed") != planned or cov.get("contexts_attempted", planned) != planned):
        yield "動態測試只涵蓋部分行為"
    elif not data["post_observed"]:
        yield "無法確認主程序結束後的活動"
    elif data.get("uncertain"):
        yield "部分操作的執行結果無法確認"
    if not data["source"]["scan"]:
        yield "缺少掃描識別，無法確認來源是否屬於同一版本"


def breakdown(found, complete):
    records = []
    for i, item in enumerate(found):
        code = item.get("permission", f"item-{i}")
        base = BASE[item.get("base_risk", item["risk"])]
        e, why = evidence(item)
        c, scope = context(item, complete)
        refs = {o["evidence"] for o in item.get("observations", [])}
        # A static hit is independent of the dynamic event IDs.
        if item.get("static") or any("已遮蔽" in ref for ref in refs):
            refs = set()
        records.append((base * e * c, code, refs, dict(
            permission=code, base=base, evidence_factor=e / 100, evidence_reason=why,
            context_factor=c / 100, context_reason=scope)))
    seen = set()
    rank = 0
    # Ordinary file I/O offers limited corroboration for an unrelated
    # static-only permission or API-key warning.
    secondary_io = {1: 10, 2: 5}
    static_only = {x.get("permission") for x in found if x.get("static") and not x.get("observations")}
    weak_lead = False
    # Resolve ties in favour of directly observed evidence, then stable ID.
    for points, code, refs, row in sorted(records, key=lambda r: (-r[0], -r[3]["evidence_factor"], r[1])):
        duplicate = bool(refs and refs <= seen)
        weight = 0 if duplicate or rank >= 3 else WEIGHTS[rank]
        if rank == 0:
            weak_lead = (code in {"PERMISSION_MODIFICATION", "API_KEY_ACCESS"}
                         and code in static_only)
        if weak_lead and code in {"FILE_READ", "FILE_WRITE"} and weight:
            weight = secondary_io[rank]
            row["weight_reason"] = "一般讀寫無法獨立佐證首項靜態警示"
        if not duplicate:
            seen.update(refs)
            rank += 1
        yield dict(row, points=points / 10000, duplicate=duplicate, weight=weight / 100,
                   contribution=points * weight / 1000000)


def major_findings(data, found):
    major = []
    if data["indicators"]:
        major.append(f"靜態規則偵測到 {data['indicators']} 筆惡意跡象")
    for item in found:
        observations = item.get("observations", [])
        if item["risk"] == "critical":
            outcomes = {o["outcome"] for o in observations}
            label = item.get("label", "極高風險操作")
            if "success" in outcomes:
                major.append(f"沙箱記錄到「{label}」成功")
            elif outcomes == {"denied"}:
                major.append(f"沙箱已阻擋「{label}」")
            elif outcomes:
                major.append(f"沙箱記錄到「{label}」的嘗試")
            else:
                major.append(f"靜態檢測發現「{label}」")
        if item.get("permission") in ("NETWORK_SOCKET", "NETWORK_INTERNAL") and any(
                o["phase"] == "post" and o["outcome"] == "success" for o in observations):
            major.append("主程序退出後仍有成功的網路操作")
    return list(dict.fromkeys(major))


def assess(data, found):
    gaps = list(limitations(data))
    task = data.get("task")
    # Limit the task verdict to the controller's own observations. It must
    # never suppress post-execution alerts or critical package findings.
    task_result = None
    if task:
        subset = []
        for x in found:
            events = [o for o in x["observations"] if o.get("task")]
            if events:
                subset.append(dict(x, static=False, observations=events, entrypoint_only=False))
        if subset:
            scoped = dict(data, task=None, static="NO_SUSPICIOUS_BEHAVIOR",
                          recommendation=None, warnings=0, indicators=0, dynamic="observed",
                          coverage=dict(contexts_planned=1, contexts_executed=1),
                          gap=None, uncertain=not task["complete"], post_observed=task["complete"])
            task_result = assess(scoped, subset)

    # Coverage and impact are independent. Preserve conservative fallback for
    # unbound scans and scans without any usable task observations.
    bound = bool(task_result and task["complete"] and data["source"]["scan"])
    review = [] if bound else list(gaps)
    if data["static"] != "NO_SUSPICIOUS_BEHAVIOR" or data["recommendation"] == "do_not_use":
        review.append("靜態檢測發現需要複核的項目")
    if data["warnings"]:
        review.append("檢測有警告，請核對原始報告")
    if any(data["post"].values()):
        review.append("請核對主程序退出後的活動")
    if any(x.get("observations") == [] and not x.get("static", True) for x in found):
        review.append("缺少操作證據")

    major = sorted(major_findings(data, found))
    if data.get("task") and not data["task"]["complete"]:
        review.append("指定任務未完整執行")
    rows = list(breakdown(found, not gaps))
    if bound:
        for row in rows:
            item = next(x for x in found if x["permission"] == row["permission"])
            # Re-check every default and task event before narrowing the read scope.
            if (gaps and item["permission"] == "FILE_READ"
                    and any(o.get("task") for o in item["observations"])):
                factor, detail = context(item, True)
                if factor == 40:
                    points = row["base"] * row["evidence_factor"] * factor / 100
                    row.update(context_factor=factor / 100, context_reason=detail,
                               points=points, contribution=points * row["weight"])
            # A static write is still possible, but is not a second observed
            # action in a read-only task. Keep its standalone score.
            if (item["permission"] == "FILE_WRITE" and item["static"]
                    and not item["observations"] and row["weight"] and rows[0]["permission"] == "FILE_READ"
                    and {x["permission"] for x in task_result["breakdown"]} == {"FILE_READ"}):
                row.update(standalone=True, weight=0, contribution=0, weight_reason="未觀察到寫入，保留獨立評分")
    raw = sum((Decimal(str(r["contribution"])) for r in rows), Decimal(0))
    floor = 70 if major else 30 if review else 0
    if task_result:
        floor = max(floor, task_result["score"])
        for row in rows:
            if row.get("standalone"):
                floor = max(floor, row["points"])
    score = min(Decimal(100), max(Decimal(str(floor)), raw)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if score >= 70:
        level, label = "critical", "高危險，不建議使用"
    elif score >= 30:
        level, label = "medium", "有風險"
    else:
        level, label = "low", "可安心使用"
    if level == "low" and gaps:
        label = "已觀察操作風險低"
    reasons = list(major)
    if not reasons and level != "low" and found:
        names = {x["permission"]: x["label"] for x in found if "label" in x and "permission" in x}
        top = [names[r["permission"]] for r in rows if r["weight"] and r["permission"] in names]
        if top:
            lead = next(x for x in found if x.get("label") == top[0])
            if lead.get("static") and not lead.get("observations"):
                if bound and lead.get("permission") in TRACKED_OPERATIONS:
                    if lead["permission"] == "PROCESS_EXEC":
                        reasons.append("靜態檢測標記了可能啟動其他程式的程式碼，但沙箱未觀察到這項行為")
                    else:
                        reasons.append(f"靜態檢測標記了「{top[0]}」，沙箱未觀察到這項操作")
                    if any(x.get("permission") == "FILE_WRITE" and any(
                            o.get("task") and o.get("target_kind") == "workspace"
                            and o["outcome"] == "success" for o in x["observations"]) for x in found):
                        reasons.insert(0, "沙箱確認 Skill 在工作區寫入了檔案")
                else:
                    reasons.append(f"靜態檢測標記了「{top[0]}」，尚未確認是否實際發生")
            else:
                reasons.append("主要風險來自" + "、".join(top))
    if level == "low":
        reasons.append("本次只成功讀取 Skill 自身的入口程式" if any(x.get("entrypoint_only") for x in found)
                       else "本次檢測未發現中度以上風險操作")
    elif gaps and not bound and not task_result:
        reasons.extend(gaps)
    elif raw < 30 and review and not task_result:
        reasons.extend(review[:1])
    if task_result:
        if bound and level == "low" and any(r.get("context_factor") == .4 for r in rows):
            reasons = ["成功讀取的檔案限於 Skill 內附資料與 Python 函式庫"]
        if bound and any(r.get("standalone") for r in rows):
            reasons.append("程式具備寫入功能，本次未觀察到寫入")
        if not bound:
            reasons.append("沙箱未能完成這次操作，結果可能不完整")
    counts = Counter(x["risk"] for x in found)
    return dict(level=level, label=label, reason="。".join(dict.fromkeys(reasons)) + "。", rule_version="2.4",
                coverage_limits=gaps, task_assessment=task_result, score=float(score), raw_score=float(raw), score_floor=floor, calibrated=False,
                combination_bonus=0, major_reasons=major, review_reasons=review,
                breakdown=rows, counts={k: counts[k] for k in BASE},
                high_risk_ids=sorted(x["permission"] for x in found
                                     if x["risk"] in ("high", "critical") and "permission" in x))
