"""Traditional Chinese review, shared by the TUI and standalone Markdown."""
from collections import Counter

from .dynamic.policy import PERMISSIONS
from .risk_score import TRACKED_OPERATIONS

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


FOOTER = "SkillGuard　 · 　權限風險評估報告書"
TARGETS = {"cache": "Python 快取檔", "library": "Python 函式庫", "timezone": "系統時區檔",
           "skill": "Skill 內的檔案或目錄", "workspace": "工作區檔案或目錄"}
ERRORS = {"EACCES": "存取權限不足", "EPERM": "系統不允許此操作", "EROFS": "檔案系統唯讀",
          "ENOTDIR": "路徑中的目錄無效", "EISDIR": "目標是目錄", "EEXIST": "目標已存在",
          "ENOSPC": "儲存空間不足", "ECONNREFUSED": "連線遭拒", "ENETUNREACH": "無法連上網路",
          "ETIMEDOUT": "連線逾時"}


def result_notes(events):
    groups = {}
    for event in events:
        outcome = event["outcome"]
        target = TARGETS.get(event.get("target_kind"))
        err = event.get("errno")
        if outcome == "success":
            if not target:
                continue
            note = target
        elif outcome in ("denied", "failed", "error"):
            if err == "ENOENT":
                note = "找不到" + (" " if target and target.startswith("Python") else "") + (target or "指定路徑")
            else:
                note = ERRORS.get(err, "原因未記錄或無法辨識")
        else:
            continue
        groups.setdefault(outcome, Counter())[note] += 1
    for key in ("success", "denied", "failed", "error"):
        if key in groups and (key != "success" or len(groups) > 1):
            yield ("成功明細" if key == "success" else RESULT[key] + "原因") + "　" + "、".join(
                f"{note} {n} 次" for note, n in groups[key].most_common())


def no_observation(data, code):
    status = data["dynamic"]
    if status == "not_run":
        return "僅做靜態檢測，未執行沙箱測試"
    if data.get("timeout_count") and code in TRACKED_OPERATIONS:
        if (data.get("task") or {}).get("complete"):
            return {"FILE_WRITE": "未觀察到寫入", "FILE_READ": "未觀察到讀取"}.get(code, "未觀察到此操作")
        return "測試逾時，結果未定"
    if status == "unavailable":
        return "本次沙箱測試無法執行"
    if code not in TRACKED_OPERATIONS:
        return "目前沙箱不追蹤此操作，僅有靜態檢測依據"
    if status == "partial" or data.get("uncertain"):
        return "在已取得的沙箱紀錄中未觀察到此操作"
    return "測試期間未觀察到此操作"


def findings(data):
    for idx, item in enumerate(ranked(data), 1):
        places = "、".join(f"{x['file']} 第 {x['line']} 行" if x['line'] else x['file']
                          for x in item["locations"])
        if not places:
            if item["static"]:
                places = "靜態檢測已辨識此操作，未記錄行號"
            elif item["observations"]:
                places = "僅在沙箱實測中觀察到，靜態檢測未辨識此類操作"
            else:
                places = "缺少程式碼位置與實測紀錄"
        runs = []
        for phase, label in (("during", "執行期間"), ("post", "主程序退出後"), ("unknown", "時間未記錄")):
            events = [o for o in item["observations"] if o["phase"] == phase]
            if events:
                counts = Counter(o["outcome"] for o in events)
                results = "、".join(f"{name} {counts[key]} 次" for key, name in RESULT.items() if counts[key])
                runs.append(f"{label}共 {len(events)} 次（{results}）" if len(counts) > 1 else label + results)
                runs.extend(result_notes(events))
        if not runs:
            runs.append(no_observation(data, item["permission"]))
        yield f"R{idx:02}", item, places, runs


def scan_notes(data):
    if data.get("timeout_count"):
        yield "預設沙箱測試", f"{data['timeout_count']} 個程式逾時"
    post = data["post"]
    if data["dynamic"] not in ("unavailable", "not_run") or any(post.values()):
        if any(post.values()):
            after = f"殘留程序 {post['residual_processes']} · 網路異常 {post['anomalies']} · 持久化跡象 {post['persistence_artifacts']}"
        elif data["post_observed"]:
            after = "已觀測的程序未發現殘留程序、網路異常或持久化跡象"
        else:
            after = "無法確認後續活動"
        yield "主程序退出後", after
    for loc in data["indicators_index"]:
        yield "靜態掃描發現惡意跡象", f"{loc['file']} 第 {loc['line'] or '未知'} 行"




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
    lines += ["", "各項操作的檢測結果", ""]
    lines.extend(f"{key}　{value}" for key, value in scan_notes(data))
    for _, item, places, runs in findings(data):
        lines += ["", f"{item['label']} · {RISK[item['risk']]}風險", item["impact"], item["advice"],
                  f"靜態檢測　{places}", "沙箱實測　" + runs[0], *("          " + run for run in runs[1:])]
    lines += ["", "動態檢測前的沙箱權限設定"]
    lines.extend(f"{state}　{label}" for label, state in sandbox_settings(data))
    return lines + ["", FOOTER]


def render(data):
    found = ranked(data)
    lines = [f"# {data['skill']} ｜ 權限風險檢測報告", "", f"## {data['assessment']['label']}",
             "", data["assessment"]["reason"], "", "## 操作風險分布 · 每格一類操作", "",
             "```text", *chart(found), "```", ""]
    lines.extend(f"- {note}" for note in notices(data, found))
    lines += ["", "## 各項操作的檢測結果", ""]
    lines.extend(f"- {key}　{value}" for key, value in scan_notes(data))
    for _, item, places, runs in findings(data):
        lines += ["", f"### {item['label']} · {RISK[item['risk']]}風險", "",
                  f"- 可能影響　{item['impact']}", f"- 建議做法　{item['advice']}",
                  f"- 靜態檢測　{places}", "- 沙箱實測　" + runs[0], *("  - " + run for run in runs[1:])]
    lines += ["", "## 動態檢測前的沙箱權限設定", ""]
    lines.extend(f"- {label}　**{state}**" for label, state in sandbox_settings(data))
    if data["skill"] != "已遮蔽":
        lines += ["", f"[技術報表（JSON）](./{data['skill']}_assessment.json)"]
    lines += ["", "---", "", FOOTER]
    return "\n".join(lines) + "\n"
