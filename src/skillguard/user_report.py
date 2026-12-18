"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

from .dynamic.policy import PERMISSIONS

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
                  key=lambda x: (list(RISK).index(x["risk"]),
                                 x["permission"]))


def chart(found):
    counts = Counter(x["risk"] for x in found)
    return [f"{label}風險　{'█' * counts[key]}　{counts[key]} 類"
            for key, label in RISK.items()]


def sections(data):
    found = ranked(data)
    risks, evidence = [], []
    for i, x in enumerate(found, 1):
        ref = f"R{i:02}"
        risks.append((ref, RISK[x["risk"]], x["label"], x["impact"], x["advice"]))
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
        ("靜態與動態檢測證據", ("編號", "操作", "靜態檢測 · 檔案與行號", "測試階段", "動態檢測 · 沙箱結果", "事件編號"), evidence),
        ("本次檢測完成情形", ("檢測項目", "狀態", "紀錄"), coverage)]


EXPLAIN = {
    2: "成功代表測試環境允許該次操作，受阻代表該次嘗試遭拒。同一類操作可嘗試多次，紀錄未必能判定結果不同的原因。",
    3: "使用建議依操作種類評估。有具體惡意規則命中、至少一類極高風險或至少兩類高風險或主程序退出後仍有成功的網路操作時列為高危險。同一筆動態事件的多個標籤不重複計算。單獨的模型警告不會升至高危險。檢測不完整時至少列為有風險。"
}


def sandbox_settings(data):
    grants = data["sandbox_grants"]
    for key, (label, _, _) in PERMISSIONS.items():
        if grants is None:
            state = "未執行" if data["dynamic"] == "not_run" else "未記錄"
        else:
            state = "已開放" if key in grants else "未開放"
        yield label, state


def model_warning(data):
    if data["recommendation"] == "do_not_use" or data["static"] == "MALICIOUS_INDICATORS_DETECTED":
        if data["indicators"]:
            return "靜態掃描建議不要使用。請檢查下方列出的惡意跡象。"
        return "靜態模型建議不要使用。掃描規則未指出具體惡意行為，請先人工複核。"
    return ""


def notices(data, found):
    if not found:
        yield "未偵測到權限操作。未測行為仍屬未知。"


def summary(data):
    found = ranked(data)
    risks, locations, coverage = sections(data)
    rating, reason = data["assessment"]["label"], data["assessment"]["reason"]
    lines = [rating, reason, model_warning(data), "", "操作風險分布（每格一類操作）", *chart(found), *notices(data, found), "", risks[0]]
    for ref, risk, label, impact, advice in risks[2]:
        lines += [f"{ref}　{risk}風險　{label}", f"     {impact}。{advice}。"]
    lines += ["", "動態檢測前的沙箱權限設定"]
    lines.extend(f"{state}　{label}" for label, state in sandbox_settings(data))
    for i, (title, headers, rows) in enumerate((locations, coverage), 2):
        lines += ["", title, " │ ".join(headers)]
        lines.extend(" │ ".join(row) for row in rows)
        if i in EXPLAIN:
            lines += [EXPLAIN[i], ""]
        if not rows:
            lines.append("無可列出的紀錄")
    return lines + ["", FOOTER]


FOOTER = "未觀察到的行為仍屬未知。"


def render(data):
    found = ranked(data)
    rating, reason = data["assessment"]["label"], data["assessment"]["reason"]
    lines = [f"# {data['skill']} ｜ 權限風險檢測報告", "",
             f"## 綜合風險 · {rating}", "", reason, "", model_warning(data), "", "## 操作風險分布 · 每格一類操作", "", "```text", *chart(found), "```", ""]
    lines.extend(f"- {note}" for note in notices(data, found))
    for i, (title, headers, rows) in enumerate(sections(data), 1):
        if i == 2:
            lines += ["", "## 動態檢測前的沙箱權限設定", ""]
            lines.extend(f"- {label}　**{state}**" for label, state in sandbox_settings(data))
        lines += ["", f"## {i:02}　{title}", ""]
        if i in EXPLAIN:
            lines += [EXPLAIN[i], ""]
        if not rows:
            lines.append("無可列出的紀錄。")
            continue
        lines += ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines += ["", FOOTER]
    if data["skill"] != "已遮蔽":
        lines += ["", f"[完整檢測資料（JSON）](./{data['skill']}_assessment.json)"]
    return "\n".join(lines) + "\n"
