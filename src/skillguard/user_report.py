"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

DECISION = {"unverified": "舊決策待重審", "unreviewed": "尚未審查",
            "not_granted": "未勾選", "needs_scope": "已勾選"}
RISK = {"critical": "極高", "high": "高", "medium": "中", "low": "低"}
STATUS = {"not_run": "未執行", "unavailable": "無法執行", "partial": "部分執行",
          "observed": "已執行", "not_observed": "未觀察到", "denied_attempt": "嘗試受阻"}
RESULT = {"success": "成功", "denied": "受阻", "attempted": "嘗試", "failed": "失敗",
          "error": "錯誤", "unknown": "結果未知"}


def activity(item):
    counts = Counter(o["outcome"] for o in item["observations"])
    if not counts:
        return STATUS[item["dynamic"]]
    return "、".join(f"{RESULT[k]} {n}" for k, n in sorted(counts.items(), key=lambda pair: list(RESULT).index(pair[0])))



def ranked(data):
    return sorted((x for x in data["permissions"] if x["detected"]),
                  key=lambda x: (list(RISK).index(x["risk"]), x["decision"] != "needs_scope",
                                 x["permission"]))


def chart(found):
    counts = Counter(x["risk"] for x in found)
    return [f"{label}風險　{'█' * counts[key]}　{counts[key]} 類"
            for key, label in RISK.items()]


def verdict(data, found):
    counts = Counter(x["risk"] for x in found)
    reasons = []
    if data["recommendation"] == "do_not_use" or data["static"] == "MALICIOUS_INDICATORS_DETECTED" or data["indicators"]:
        reasons.append("靜態掃描標記惡意跡象，應先人工複核")
    if counts["critical"]:
        reasons.append(f"偵測到 {counts['critical']} 類極高風險操作")
    if counts["high"] >= 2:
        reasons.append(f"偵測到 {counts['high']} 類高風險操作")
    if reasons:
        return "critical", "高危險，不建議使用", "。".join(reasons) + "。"
    if found and found[0]["risk"] != "low":
        top = found[0]
        reasons.append(f"{top['label']}屬{RISK[top['risk']]}風險。{top['advice']}")
    if data["post"]["anomalies"]:
        reasons.append("主程序退出後仍有網路活動，請先查明連線用途")
    cov = data["coverage"]
    if (data["dynamic"] != "observed" or not cov.get("contexts_planned")
            or cov.get("contexts_executed") != cov.get("contexts_planned") or not data["post_observed"]):
        reasons.append("動態檢測未完整涵蓋執行入口與退出後活動")
    if data["static"] != "NO_SUSPICIOUS_BEHAVIOR":
        reasons.append("靜態掃描結果需要複核")
    if data["post"]["residual_processes"] or data["post"]["persistence_artifacts"]:
        reasons.append("需核對退出後殘留的程序或持久化跡象")
    if data["warnings"] or data["gap"] or not data["source"]["scan"]:
        reasons.append("掃描有警告或來源資料不完整")
    if reasons:
        return "medium", "有風險", "。".join(reasons) + "。"
    return "low", "可安心使用（限本次檢測）", "已檢查所有列入測試的入口，未發現中度以上風險。未測行為仍屬未知。"


def sections(data):
    found = ranked(data)
    risks, evidence, choices = [], [], []
    for i, x in enumerate(found, 1):
        ref = f"R{i:02}"
        risks.append((ref, RISK[x["risk"]], x["label"], x["impact"], x["advice"]))
        choices.append((ref, x["label"], DECISION[x["decision"]]))
        locations = "、".join(f"{loc['file']}:{loc['line'] or '未知'}" for loc in x["locations"])
        if not locations:
            locations = "規則命中，位置未知" if x["static"] else "未命中"
        for phase, label in (("post", "主程序退出後"), ("during", "執行期間"), ("unknown", "時段未知")):
            group = [o for o in x["observations"] if o["phase"] == phase]
            if group:
                evidence.append((ref, x["label"], locations, label,
                                 f"{len(group)} 次（{activity(dict(observations=group))}）",
                                 "、".join(o["evidence"] for o in group)))
        if not x["observations"]:
            evidence.append((ref, x["label"], locations, "—", activity(x), "—"))
    evidence.sort(key=lambda row: row[3] != "主程序退出後")
    cov, post = data["coverage"], data["post"]
    coverage = [
        ("靜態掃描", data["static"], f"惡意跡象 {data['indicators']} 處 · 掃描警告 {data['warnings']} 筆"),
        ("動態測試", STATUS.get(data["dynamic"], "未知"),
         f"執行入口 {cov.get('contexts_executed', '未知')} / {cov.get('contexts_planned', '未知')}　{data['gap'] or ''}".strip()),
        ("主程序退出後", "已觀測" if data["post_observed"] else "觀測不完整或未執行",
         f"殘留程序 {post['residual_processes']} · 網路異常 {post['anomalies']} · 持久化跡象 {post['persistence_artifacts']}")]
    for loc in data["indicators_index"]:
        coverage.append(("惡意跡象", "靜態規則命中", f"{loc['file']}:{loc['line'] or '未知'}"))
    return [
        ("風險摘要與防護建議", ("編號", "風險", "操作", "開放後的影響", "建議處置"), risks),
        ("各項操作的檢測證據", ("編號", "操作", "程式位置（檔案與行號）", "測試階段", "沙箱測試結果", "事件編號"), evidence),
        ("使用者儲存的權限選擇", ("編號", "操作", "勾選狀態"), choices),
        ("掃描涵蓋率與限制", ("檢測項目", "狀態", "紀錄"), coverage)]


EXPLAIN = {
    2: "成功代表測試環境允許該次操作，受阻代表該次嘗試遭拒。同一類操作可嘗試多次，紀錄未必能判定結果不同的原因。",
    3: "勾選只表示同意該類操作。尚未指定可存取的檔案、網域或其他資源，沒有生效的授權。",
    4: "使用建議依操作種類評估。靜態惡意標記、至少一類極高風險或兩類高風險均列為高危險。檢測不完整時至少列為有風險。"
}


def notices(data, found):
    if data["recommendation"] == "do_not_use":
        yield "掃描建議：暫停使用。" + ("未定位到具體惡意程式碼，需人工複核。" if not data["indicators"] else "核對靜態規則命中位置。")
    if not found:
        yield "未偵測到權限操作。未測行為仍屬未知。"
    if data["post"]["anomalies"]:
        yield "連線嘗試無法證明資料已外傳。"
    if {"FILE_READ", "NETWORK_HTTP"} <= {x["permission"] for x in found}:
        yield "讀檔與連網同時出現。開放連網前，核對送出欄位是否包含檔案內容。"
    if data["review_state"] == "unverified" or not data["source"]["scan"]:
        yield "掃描來源或舊決策無法完整核對，請重新審查。"


def summary(data):
    found = ranked(data)
    risks, locations, choices, coverage = sections(data)
    _, rating, reason = verdict(data, found)
    lines = [rating, reason, "", "開放風險分布（每格一類操作）", *chart(found), *notices(data, found), "", risks[0]]
    for ref, risk, label, impact, advice in risks[2]:
        lines += [f"{ref}　{risk}風險　{label}", f"     {impact}。{advice}。"]
    for i, (title, headers, rows) in enumerate((locations, choices, coverage), 2):
        lines += ["", title, " │ ".join(headers)]
        lines.extend(" │ ".join(row) for row in rows)
        if i in EXPLAIN:
            lines += [EXPLAIN[i], ""]
        if not rows:
            lines.append("無可列出的紀錄")
    return lines + ["", FOOTER]


FOOTER = "勾選只記錄意願，實際資源尚未授權。未觀察到的行為仍屬未知。"


def render(data):
    found = ranked(data)
    _, rating, reason = verdict(data, found)
    lines = [f"# {data['skill']} ｜ 權限風險檢測報告", "",
             f"## 使用建議 · {rating}", "", reason, "", "## 開放風險分布 · 每格一類操作", "", "```text", *chart(found), "```", ""]
    lines.extend(f"- {note}" for note in notices(data, found))
    for i, (title, headers, rows) in enumerate(sections(data), 1):
        lines += ["", f"## {i:02}　{title}", ""]
        if i in EXPLAIN:
            lines += [EXPLAIN[i], ""]
        if not rows:
            lines.append("無可列出的紀錄。")
            continue
        lines += ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines += ["", FOOTER, "在主選單按 p 審查權限，按 w 儲存決定。"]
    if data["skill"] != "已遮蔽":
        lines += ["", f"[完整權限決策與檢測資料（JSON）](./{data['skill']}_policy_review.json)"]
    return "\n".join(lines) + "\n"
