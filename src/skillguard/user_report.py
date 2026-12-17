"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

DECISION = {"unverified": "舊決策待重審", "unreviewed": "尚未審查",
            "not_granted": "未勾選，未授權", "needs_scope": "已勾選，尚未授權"}
RISK = {"critical": "極高", "high": "高", "medium": "中", "low": "低"}
STATUS = {"not_run": "未執行", "unavailable": "無法執行", "partial": "部分執行",
          "observed": "已執行", "not_observed": "未觀察到", "denied_attempt": "嘗試受阻"}
RESULT = {"success": "成功", "denied": "受阻", "attempted": "嘗試", "failed": "失敗",
          "error": "錯誤", "unknown": "結果未知"}


def activity(item):
    counts = Counter(o["outcome"] for o in item["observations"])
    if not counts:
        return STATUS[item["dynamic"]]
    return "、".join(f"{RESULT[k]} {n}" for k, n in sorted(counts.items()))



def ranked(data):
    return sorted((x for x in data["permissions"] if x["detected"]),
                  key=lambda x: (list(RISK).index(x["risk"]), x["decision"] != "needs_scope",
                                 x["permission"]))


def chart(found):
    counts = Counter(x["risk"] for x in found)
    return [f"{label}風險　{'█' * counts[key]}　{counts[key]} 類"
            for key, label in RISK.items()]


def sections(data):
    found = ranked(data)
    ids = {x["permission"]: f"R{i:02}" for i, x in enumerate(found, 1)}
    risks, locations, events = [], [], []
    for x in found:
        ref = ids[x["permission"]]
        risks.append((ref, RISK[x["risk"]], x["label"], x["impact"], x["advice"], DECISION[x["decision"]]))
        locations.append((ref, x["label"], "命中" if x["static"] else "未命中",
                          "、".join(f"{loc['file']}:{loc['line'] or '未知'}" for loc in x["locations"]) or "—",
                          activity(x), x["permission"]))
        for obs in x["observations"]:
            phase = {"post": "主程序退出後", "during": "執行期間"}.get(obs["phase"], "時段未知")
            events.append((ref, x["label"], phase, RESULT[obs["outcome"]], obs["evidence"]))
    events.sort(key=lambda row: row[2] != "主程序退出後")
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
        ("權限風險與處置建議", ("編號", "風險", "操作", "開放後的影響", "建議處置", "審查決定"), risks),
        ("程式碼命中位置與測試結果", ("編號", "操作", "靜態規則", "相對檔案路徑:行號", "動態結果", "權限 ID"), locations),
        ("實際執行事件", ("編號", "操作", "發生階段", "結果", "動態事件 ID"), events),
        ("掃描涵蓋率與限制", ("檢測項目", "狀態", "紀錄"), coverage)]


def notices(data, found):
    if data["recommendation"] == "do_not_use":
        yield "掃描建議：暫停使用。" + ("未定位到具體惡意程式碼，需人工複核。" if not data["indicators"] else "核對靜態規則命中位置。")
    if not found:
        yield "未偵測到權限操作。未測行為仍屬未知。"
    if data["post"]["anomalies"]:
        yield f"主程序退出後記錄 {data['post']['anomalies']} 筆網路異常。先查明背景程序的連線用途，現有紀錄不足以證明外傳。"
    if {"FILE_READ", "NETWORK_HTTP"} <= {x["permission"] for x in found}:
        yield "讀檔與連網同時出現。開放連網前，核對送出欄位是否包含檔案內容。"
    if data["review_state"] == "unverified" or not data["source"]["scan"]:
        yield "掃描來源或舊決策無法完整核對，請重新審查。"


def summary(data):
    found = ranked(data)
    risks, locations, events, coverage = sections(data)
    lines = ["開放風險分布（每格一類操作）", *chart(found), *notices(data, found), "", risks[0]]
    for ref, risk, label, impact, advice, choice in risks[2]:
        lines += [f"{ref}　{risk}風險　{label}　│　{choice}", f"     {impact}。{advice}。"]
    for title, headers, rows in (locations, events, coverage):
        lines += ["", title, " │ ".join(headers)]
        lines.extend(" │ ".join(row) for row in rows)
        if not rows:
            lines.append("無可列出的紀錄")
    return lines + ["", FOOTER]


FOOTER = "勾選只記錄意願，實際資源尚未授權。未觀察到的行為仍屬未知。"


def render(data):
    found = ranked(data)
    lines = [f"# {data['skill']} ｜ 權限風險檢測報告", "",
             "## 開放風險分布 · 每格一類操作", "", "```text", *chart(found), "```", ""]
    lines.extend(f"- {note}" for note in notices(data, found))
    for i, (title, headers, rows) in enumerate(sections(data), 1):
        lines += ["", f"## {i:02}　{title}", ""]
        if not rows:
            lines.append("無可列出的紀錄。")
            continue
        lines += ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines += ["", FOOTER, "在主選單按 p 審查權限，按 w 儲存決定。"]
    if data["skill"] != "已遮蔽":
        lines += ["", f"[完整權限決策與檢測資料（JSON）](./{data['skill']}_policy_review.json)"]
    return "\n".join(lines) + "\n"
