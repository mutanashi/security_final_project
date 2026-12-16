"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

DECISION = {"unverified": "舊決策待重審", "unreviewed": "尚未審查",
            "not_granted": "未勾選，未授權", "needs_scope": "同意類別，範圍待確認"}
RISK = {"low": "低", "medium": "中", "high": "高", "critical": "極高"}
STATUS = {"not_run": "未執行", "unavailable": "無法執行", "partial": "部分執行",
          "observed": "已執行", "not_observed": "未觀察到", "denied_attempt": "嘗試受阻"}
RESULT = {"success": "成功", "denied": "受阻", "attempted": "嘗試", "failed": "失敗",
          "error": "錯誤", "unknown": "結果未知"}


def activity(item):
    counts = Counter(o["outcome"] for o in item["observations"])
    if not counts:
        return STATUS[item["dynamic"]]
    return "、".join(f"{RESULT[k]} {n}" for k, n in sorted(counts.items()))


def summary(data):
    found = [x for x in data["permissions"] if x["detected"]]
    pending = [x for x in found if x["decision"] == "needs_scope"]
    high = [x["label"] for x in found if x["risk"] in ("high", "critical")]
    recommendation = {"do_not_use": "建議不要使用", "review_permissions": "逐項審查權限"}.get(
        data["recommendation"], data["recommendation"])
    lines = [f"偵測 {len(found)} 類　同意 {len(pending)} 類　可執行授權 0",
             f"靜態分類 {data['static']}　掃描建議 {recommendation}　動態檢查 {STATUS.get(data['dynamic'], '未知')}",
             f"惡意跡象 {data['indicators']} 處，掃描警告 {data['warnings']} 筆。未觀察到的行為仍屬未知。"]
    if data["recommendation"] == "do_not_use":
        lines.insert(0, "⚠ 掃描器建議不要使用。請先核對惡意跡象。")
    if data["recommendation"] == "do_not_use" and not data["indicators"]:
        lines.append("掃描器未提供可定位的惡意跡象，請人工核對分類。")
    if data["source"]["scan"] is None:
        lines.append("來源缺少掃描識別，無法驗證 Skill 版本及跨報告關聯。")
    if data["gap"]:
        lines.append("涵蓋缺口：" + data["gap"])
    if high:
        lines.append("優先檢查高風險項目：" + "、".join(high))
    if data["review_state"] == "unverified":
        lines.append("舊選擇與本次報告無法核對，請按 p 重新審查。")
    elif any(x["decision"] == "unreviewed" for x in found) or data["review_state"] == "missing":
        lines.append("尚有未審查項目。請在選單按 p 審查，按空白勾選，按 w 儲存。")
    if pending:
        lines.append("同意類別，範圍待確認：" + "、".join(x["label"] for x in pending))
    return lines


def render(data):
    found = [x for x in data["permissions"] if x["detected"]]
    cov, post = data["coverage"], data["post"]
    lines = [f"# SkillGuard　／　{data['skill']}", "", "## 01　權限審查摘要", ""]
    lines += ["- " + x for x in summary(data)]
    lines += ["", "## 02　檢查範圍", "",
              f"- 實際執行入口 {cov.get('contexts_executed', '未知')} ／ 規劃 {cov.get('contexts_planned', '未知')}。",
              "- 靜態命中代表程式可能執行該操作。動態結果只反映測試環境，連線紀錄無法證明資料已外傳。",
              "- **主程序退出後**　" + ("已觀測" if data["post_observed"] else "觀測不完整或未執行") +
              f"。已記錄殘留程序 {post['residual_processes']}、網路異常 {post['anomalies']}、持久化跡象 {post['persistence_artifacts']}。",
              "- 測試開關和觀察目標均不授權。報表沒有執行效力。",
              "", "## 03　偵測與使用者決定", "",
              "| 權限 | 分級 | 風險 | 靜態 | 動態 | 決定 | 下一步 |",
              "|---|---|---|---|---|---|---|"]
    for x in found:
        tier = "普通" if x["tier"] == "normal" else "進階"
        hit = "命中" if x["static"] else "未命中"
        lines.append(f"| {x['label']} | {tier} | {RISK[x['risk']]} | {hit} | {activity(x)} | "
                     f"{DECISION[x['decision']]} | {x['advice']} |")
    if not found:
        lines.append("| 未偵測到權限 | — | 未知 | — | — | 未授權 | 檢查涵蓋範圍 |")
    lines += ["", "## 04　確認範圍前", "",
              "- 讀取只限選定檔案或目錄，另行確認能否列舉。寫入需指定輸出目錄，覆寫、刪除及 chmod 都未預先同意。",
              "- HTTP 需確認必要網域，另行檢查上傳和內網存取。啟動程序不代表允許任意 Shell 指令。",
              "- 環境變數可能含金鑰。不要把掃描位置、暫存區或整個專案當成核准範圍。",
              "", "## 05　證據索引", "",
              "可在同目錄原始報告的 permissions 欄位依 ID 查找。分享時請保留原始紀錄於本機。", ""]
    for loc in data["indicators_index"]:
        lines.append(f"- 惡意跡象 · `{loc['file']}` 第 {loc['line'] or '未知'} 行")
    for x in found:
        lines.append(f"### {x['label']} · `{x['permission']}`")
        lines.append("")
        for loc in x["locations"]:
            lines.append(f"- 靜態 · `{loc['file']}` 第 {loc['line'] or '未知'} 行")
        for o in x["observations"]:
            phase = {"post": "**主程序退出後**", "during": "執行期間"}.get(o["phase"], "時段未知")
            lines.append(f"- 動態 · {phase} · {RESULT[o['outcome']]} · `{o['evidence']}`（索引 {o['index']}）")
        lines.append("")
    if data["skill"] != "已遮蔽":
        lines.append(f"[查看完整 25 類審查資料](./{data['skill']}_policy_review.json)")
    return "\n".join(lines) + "\n"
