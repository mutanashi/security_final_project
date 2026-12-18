"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

from .dynamic.policy import PERMISSIONS

RISK = {"critical": "極高", "high": "高", "medium": "中", "low": "低"}
STATUS = {"not_run": "未執行", "unavailable": "無法執行", "partial": "部分執行",
          "observed": "已執行", "not_observed": "未觀察到", "denied_attempt": "嘗試受阻"}
RESULT = {"success": "成功", "denied": "受阻", "attempted": "嘗試", "failed": "失敗",
          "error": "錯誤", "unknown": "結果未知"}


def ranked(data):
    return sorted((x for x in data["permissions"] if x["detected"]),
                  key=lambda x: (list(RISK).index(x["risk"]),
                                 x["permission"]))


def chart(found):
    counts = Counter(x["risk"] for x in found)
    return [f"{label}風險　{'█' * counts[key]}　{counts[key]} 類"
            for key, label in RISK.items()]


def findings(data):
    for idx, item in enumerate(ranked(data), 1):
        places = "、".join(f"{x['file']} 第 {x['line']} 行" if x['line'] else x['file']
                          for x in item["locations"])
        if not places:
            places = "找到相關程式碼，位置未記錄" if item["static"] else "未找到對應程式碼"
        runs = []
        for phase, label in (("during", "執行期間"), ("post", "主程序退出後"), ("unknown", "時間未記錄")):
            events = [o for o in item["observations"] if o["phase"] == phase]
            if events:
                counts = Counter(o["outcome"] for o in events)
                results = "、".join(f"{name} {counts[key]} 次" for key, name in RESULT.items() if counts[key])
                runs.append(f"{label}共 {len(events)} 次（{results}）" if len(counts) > 1 else label + results)
        if not runs:
            runs.append("未進行測試" if data["dynamic"] == "not_run" else
                        "缺少測試結果" if data["dynamic"] in ("unavailable", "partial") else "測試期間未觀察到")
        yield f"R{idx:02}", item, places, runs


def scan_notes(data):
    cov, post = data["coverage"], data["post"]
    planned = cov.get("contexts_planned")
    executed = cov.get("contexts_executed")
    if data["dynamic"] == "not_run":
        execution = "未進行動態測試"
    elif data["dynamic"] == "unavailable":
        execution = "無法執行" + (f" · {data['gap']}" if data["gap"] else "")
    elif not planned or executed is None:
        execution = data["gap"] or "缺少執行紀錄"
    else:
        execution = f"已執行 {executed} / {planned} 個入口"
        if data["gap"]:
            execution += f" · {data['gap']}"
    after = f"殘留程序 {post['residual_processes']} · 網路異常 {post['anomalies']} · 持久化跡象 {post['persistence_artifacts']}"
    if not data["post_observed"]:
        after = "觀測不完整 · " + after if any(post.values()) else "沒有完整的觀測紀錄"
    yield "動態測試", execution.replace("個入口", "個測試程式")
    yield "主程序退出後", after
    for loc in data["indicators_index"]:
        yield "靜態掃描發現惡意跡象", f"{loc['file']} 第 {loc['line'] or '未知'} 行"


EVIDENCE_NOTE = "沙箱統計包含執行環境的操作，無法逐筆對應到程式碼行號。"


def sandbox_settings(data):
    grants = data["sandbox_grants"]
    for key, (label, _, _) in PERMISSIONS.items():
        if grants is None:
            state = "未執行" if data["dynamic"] == "not_run" else "未記錄"
        else:
            state = "已開放" if key in grants else "未開放"
        yield label, state


def notices(data, found):
    if not found:
        yield "未偵測到權限操作。未測行為仍屬未知。"


def summary(data):
    found = ranked(data)
    lines = [data["assessment"]["label"], data["assessment"]["reason"], "",
             "操作風險分布（每格一類操作）", *chart(found), *notices(data, found)]
    for _, item, places, runs in findings(data):
        lines += ["", f"{item['label']} · {RISK[item['risk']]}風險", item["impact"], item["advice"],
                  f"程式碼檢查　{places}", *("沙箱實測　" + run for run in runs)]
    if found:
        lines += ["", EVIDENCE_NOTE]
    lines += ["", "動態檢測前的沙箱權限設定"]
    lines.extend(f"{state}　{label}" for label, state in sandbox_settings(data))
    lines.extend(f"{key}　{value}" for key, value in scan_notes(data))
    return lines


def render(data):
    found = ranked(data)
    lines = [f"# {data['skill']} ｜ 權限風險檢測報告", "", f"## {data['assessment']['label']}",
             "", data["assessment"]["reason"], "", "## 操作風險分布 · 每格一類操作", "",
             "```text", *chart(found), "```", ""]
    lines.extend(f"- {note}" for note in notices(data, found))
    for _, item, places, runs in findings(data):
        lines += ["", f"## {item['label']} · {RISK[item['risk']]}風險", "",
                  f"- 可能影響　{item['impact']}", f"- 建議做法　{item['advice']}",
                  f"- 程式碼檢查　{places}", *("- 沙箱實測　" + run for run in runs)]
    if found:
        lines += ["", EVIDENCE_NOTE]
    lines += ["", "## 動態檢測前的沙箱權限設定", ""]
    lines.extend(f"- {label}　**{state}**" for label, state in sandbox_settings(data))
    lines += ["", "## 測試範圍與結果", ""]
    lines.extend(f"- {key}　{value}" for key, value in scan_notes(data))
    if data["skill"] != "已遮蔽":
        lines += ["", f"[完整檢測資料與事件編號（JSON）](./{data['skill']}_assessment.json)"]
    return "\n".join(lines) + "\n"
