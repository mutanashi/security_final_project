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


def alerts(data, found):
    if data["recommendation"] == "do_not_use":
        yield "掃描器建議暫停使用。請先核對下方的靜態檢查結果。"
    if not found:
        yield "未偵測到權限操作。請確認哪些入口實際跑過，未觀察到的行為仍屬未知。"
    if data["post"]["anomalies"]:
        yield "主程序退出後仍有網路活動，請先查明背景程序為何連線。連線紀錄無法證明資料已外傳。"
    if data["dynamic"] != "observed":
        yield "動態檢查" + STATUS.get(data["dynamic"], "狀態未知") + "，未測行為仍屬未知。"
    if data["review_state"] == "unverified":
        yield "舊決策無法對應本次掃描，請重新審查。"


def summary(data):
    found = ranked(data)
    lines = [*alerts(data, found), "", "開放風險由高到低", *chart(found), ""]
    for x in found:
        lines.extend([f"【{RISK[x['risk']]}風險】{x['label']}　{DECISION[x['decision']]}",
                      f"  {x['impact']}。{x['advice']}。"])
    lines.extend(["", "各操作的程式位置與執行結果"])
    for x in found:
        lines.append(f"{x['label']}　動態檢查：{activity(x)}")
        lines.extend(f"  {loc['file']} 第 {loc['line'] or '未知'} 行" for loc in x["locations"])
        lines.extend("  " + observation(o) for o in x["observations"])
    return lines


def observation(o):
    phase = {"post": "主程序退出後", "during": "執行期間"}.get(o["phase"], "時段未知")
    return f"{phase} · {RESULT[o['outcome']]} · 動態事件編號 {o['evidence']}"


def render(data):
    found = ranked(data)
    cov, post = data["coverage"], data["post"]
    lines = [f"# {data['skill']} ｜ 開放這些權限有什麼風險？", ""]
    if found:
        top = found[0]
        lines += [f"> **優先檢查：{top['label']}（{RISK[top['risk']]}風險）**",
                  f"> {top['impact']}。{top['advice']}。", ""]
    lines.extend(f"- {note}" for note in alerts(data, found))
    if found:
        lines += ["", "| 開放風險 | 偵測到的操作 | 允許後可能發生什麼 | 建議做法 | 你的決定 |",
                  "|---|---|---|---|---|"]
        for x in found:
            lines.append(f"| **{RISK[x['risk']]}** | {x['label']} | {x['impact']} | {x['advice']} | "
                         f"{DECISION[x['decision']]} |")
    lines += ["", f"## {len(found)} 類操作的風險分布", "", "每個 █ 代表一類操作。重複執行只計一次，未授權的操作也列入。", "",
              "```text", *chart(found), "```", "",
              "風險等級沿用掃描器對操作的評估。勾選只記錄你的意願，不開放任何資源。"]
    ids = {x["permission"] for x in found}
    if {"FILE_READ", "NETWORK_HTTP"} <= ids:
        lines += ["", "**讀檔與連網同時出現**　請核對送出的欄位是否含檔案內容。未確認前，先不要開放連網。"]
    lines += ["", "## 哪些程式碼命中規則？測試時實際做了什麼？", "",
              f"- 靜態分類 `{data['static']}`，惡意跡象 {data['indicators']} 處，掃描警告 {data['warnings']} 筆。",
              f"- 動態檢查{STATUS.get(data['dynamic'], '狀態未知')}。規劃測試 {cov.get('contexts_planned', '未知')} 個入口，"
              f"實際執行 {cov.get('contexts_executed', '未知')} 個。未觀察到不代表安全。",
              "- **主程序退出後**　" + ("已觀測" if data["post_observed"] else "觀測不完整或未執行") +
              f"。已記錄殘留程序 {post['residual_processes']}、網路異常 {post['anomalies']}、持久化跡象 {post['persistence_artifacts']}。"]
    if data["gap"]:
        lines.append("- 動態檢查未完成的原因：" + data["gap"])
    if data["recommendation"] == "do_not_use" and not data["indicators"]:
        lines.append("- 掃描器建議不要使用，但未提供可定位的惡意跡象，請人工核對。")
    if not data["source"]["scan"]:
        lines.append("- 缺少掃描識別，無法驗證報告是否來自同一份 Skill。")
    for loc in data["indicators_index"]:
        lines.append(f"- 惡意跡象 · `{loc['file']}` 第 {loc['line'] or '未知'} 行")
    for x in found:
        lines += ["", f"### {x['label']} · {RISK[x['risk']]}風險 · `{x['permission']}`", "",
                  "- 靜態檢查：" + ("程式碼命中規則" if x["static"] else "未命中規則")]
        for loc in x["locations"]:
            lines.append(f"  - `{loc['file']}` 第 {loc['line'] or '未知'} 行")
        lines.append("- 動態檢查：" + activity(x))
        lines.extend("  - " + observation(o) for o in x["observations"])
        if x["permission"].startswith("NETWORK_"):
            lines.append("- 連線嘗試無法證明資料已外傳。")
    lines += ["", "## 還有哪些權限需要你確認？", ""]
    pending = [x for x in found if x["decision"] == "needs_scope"]
    for x in pending:
        lines.append(f"- **{x['label']}**　{x['advice']}。")
    if any(x["decision"] in ("unreviewed", "unverified") for x in found):
        lines.append("- 請在主選單按 p 審查尚未確認的操作，按空白勾選，按 w 儲存。")
    elif not pending:
        lines.append("沒有待確認的授權。未勾選的操作維持未授權。")
    if data["skill"] != "已遮蔽":
        lines += ["", f"[查看 25 類權限的完整決策與檢測資料（JSON）](./{data['skill']}_policy_review.json)"]
    return "\n".join(lines) + "\n"
