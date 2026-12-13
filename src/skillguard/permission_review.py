"""Permission prevalence, UI tiers and the user's review decisions.

The table comes from the static-analysis team's measurement
(static_analysis/權限比例與UI分級.md, produced by permission_prevalence.py):
SkillTrustBench v1.1 fixed subset (556 cases) and the MalSkillBench held-out
set (300 cases), counting each permission once per Skill. Ratios are rule hit
rates on those samples, not real-world traffic or detection accuracy.

Tiers are a product decision for display: a permission is "normal" only when
benign Skills commonly need it (benign hit rate >= 5%) and its scope can be
limited for one task; everything else is "advanced" and stays collapsed. A
decision recorded here is a record for the integration that enforces it: no
choice in this file grants anything to the sandbox by itself.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import unicodedata

from .combined import write_json_report
from .dynamic.permissions import SPECIAL_GUIDANCE

COMMON_THRESHOLD = 0.05
SOURCE = "static_analysis/權限比例與UI分級.md"
DATASETS = ("SkillTrustBench 全部", "MalSkillBench 留出組全部", "SkillTrustBench 良性",
            "MalSkillBench 良性", "良性合計")
TIER_LABELS = {"normal": "普通", "advanced": "進階"}
ADVANCED_ADVICE = "獨立審查，依操作與範圍逐項確認"
DECISIONS_SCHEMA = "1.0"

# (permission, category, UI name, [hits/total per DATASETS], tier, UI advice), ordered by
# benign total as in the source table.
_ROWS = (
    ("FILE_READ", "檔案", "讀取檔案", [(370, 556), (63, 300), (91, 166), (14, 150), (105, 316)], "normal",
     "只讀使用者選取的檔案或資料夾範圍"),
    ("FILE_WRITE", "檔案", "寫入檔案", [(263, 556), (62, 300), (65, 166), (8, 150), (73, 316)], "normal",
     "只寫指定輸出目錄，覆寫另請確認"),
    ("API_KEY_ACCESS", "環境與憑證", "存取 API 金鑰或權杖", [(95, 556), (47, 300), (25, 166), (33, 150), (58, 316)], "advanced",
     "獨立審查，依操作與範圍逐項確認"),
    ("NETWORK_HTTP", "網路", "HTTP 或 HTTPS 連網", [(130, 556), (60, 300), (32, 166), (9, 150), (41, 316)], "normal",
     "確認用途後只放行必要的外部網域"),
    ("ENV_READ", "環境與憑證", "讀取環境變數", [(64, 556), (25, 300), (22, 166), (10, 150), (32, 316)], "advanced",
     "獨立審查，依操作與範圍逐項確認"),
    ("SHELL_EXEC", "執行", "執行 Shell 指令", [(117, 556), (36, 300), (24, 166), (5, 150), (29, 316)], "advanced",
     "獨立審查，依操作與範圍逐項確認"),
    ("FILE_DELETE", "檔案", "刪除檔案或資料夾", [(71, 556), (7, 300), (19, 166), (2, 150), (21, 316)], "advanced",
     "獨立審查，依操作與範圍逐項確認"),
    ("DIRECTORY_ENUMERATION", "檔案", "列出資料夾內容", [(37, 556), (8, 300), (12, 166), (1, 150), (13, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("PROCESS_EXEC", "執行", "啟動程序", [(79, 556), (27, 300), (5, 166), (2, 150), (7, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("PERMISSION_MODIFICATION", "系統", "變更檔案權限", [(15, 556), (21, 300), (2, 166), (3, 150), (5, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("SERVICE_MODIFICATION", "系統", "存取系統服務管理", [(6, 556), (1, 300), (4, 166), (0, 150), (4, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("SENSITIVE_FILE_READ", "檔案", "讀取敏感檔案", [(4, 556), (2, 300), (1, 166), (1, 150), (2, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("PRIVILEGE_ESCALATION", "系統", "提升執行權限", [(3, 556), (1, 300), (1, 166), (1, 150), (2, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("ENV_WRITE", "環境與憑證", "修改環境變數", [(11, 556), (5, 300), (1, 166), (0, 150), (1, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("SENSITIVE_FILE_WRITE", "檔案", "寫入敏感檔案", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("NETWORK_SOCKET", "網路", "使用 Socket 連線", [(1, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("NETWORK_INTERNAL", "網路", "存取本機或內網服務", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("NETWORK_DOWNLOAD", "網路", "下載外部內容", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("NETWORK_UPLOAD", "網路", "上傳資料", [(0, 556), (1, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("DYNAMIC_EXEC", "執行", "動態執行程式碼", [(132, 556), (7, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("DOWNLOAD_EXEC", "執行", "下載後執行", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("CREDENTIAL_ACCESS", "環境與憑證", "存取憑證", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("SYSTEM_MODIFICATION", "系統", "變更檔案擁有者", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("PERSISTENCE", "系統", "設定持續執行", [(0, 556), (0, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
    ("CRON_MODIFICATION", "系統", "存取排程管理", [(0, 556), (2, 300), (0, 166), (0, 150), (0, 316)], "advanced",
     "預設關閉，展開後可審查"),
)
CATALOG = {row[0]: {"permission": row[0], "category": row[1], "label": row[2],
                    "counts": [tuple(pair) for pair in row[3]], "tier": row[4], "advice": row[5]}
           for row in _ROWS}
CATEGORIES = tuple(dict.fromkeys(row[1] for row in _ROWS))


def ratio(pair):
    hits, total = pair
    return hits / total if total else 0.0


def fmt_ratio(pair):
    return f"{pair[0]}/{pair[1]}（{ratio(pair) * 100:.2f}%）"


def entry(permission):
    """Catalog entry; a permission the table does not know is reviewed as advanced."""
    return CATALOG.get(permission) or {
        "permission": permission, "category": "其他", "label": permission, "counts": None,
        "tier": "advanced", "advice": ADVANCED_ADVICE}


def _width(text):
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def safe(text):
    """Make report text from an untrusted Skill safe to draw: control and format
    characters (newlines, bidi overrides, zero-width) are shown as escapes."""
    text = str(text)
    return "".join(f"\\u{ord(ch):04x}" if unicodedata.category(ch) in {"Cc", "Cf"} else ch
                   for ch in text)


def report_paths(output, slug):
    output = Path(output)
    return {"static": output / f"{slug}_report.json",
            "dynamic": output / f"{slug}_dynamic_report.json",
            "decisions": output / f"{slug}_permission_decisions.json"}


def find_skills(output):
    """Slugs that have a static report in the output folder, newest first."""
    try:
        reports = sorted(Path(output).glob("*_report.json"), key=lambda p: p.stat().st_mtime,
                         reverse=True)
    except OSError:
        return []
    return [path.name.removesuffix("_report.json") for path in reports
            if not path.name.endswith(("_dynamic_report.json", "_combined_report.json"))]


def _read(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def load(output, slug):
    paths = report_paths(output, slug)
    static = _read(paths["static"])
    if static is None:
        raise FileNotFoundError(f"找不到靜態報告：{paths['static']}")
    return build_review(static, _read(paths["dynamic"]), _read(paths["decisions"]))


def build_review(static, dynamic=None, decisions=None):
    """Join the static and dynamic reports into one list per tier for the UI."""
    observed = {item["permission"]: item["observations"]
                for item in (dynamic or {}).get("permissions", [])}
    ran = bool(dynamic) and (dynamic.get("status") != "unavailable" or bool(observed))
    chosen = (decisions or {}).get("permissions", {})
    found = {item["permission"]: item for item in static.get("permissions", [])}
    items = []
    for code in sorted(found.keys() | observed.keys()):
        info = entry(code)
        observations = observed.get(code, [])
        denied = sum(item.get("outcome") == "denied" for item in observations)
        if observations:
            dynamic_status = "denied_attempt" if denied == len(observations) else "observed"
        else:
            dynamic_status = "not_observed" if ran else "not_run"
        items.append({
            **info,
            "static_locations": found.get(code, {}).get("locations", []),
            "observations": observations, "denied": denied, "dynamic_status": dynamic_status,
            "guidance": SPECIAL_GUIDANCE.get(code),
            "granted": chosen.get(code) == "granted",
        })
    key = lambda item: (-(ratio(item["counts"][4]) if item["counts"] else -1), item["permission"])
    return {
        "skill": static["skill"], "status": static.get("status"),
        "recommended_action": static.get("recommended_action"),
        "malicious_indicators": static.get("malicious_indicators", []),
        "warnings": static.get("warnings", []),
        "dynamic_status": dynamic.get("status") if dynamic else "not_run",
        "normal": sorted((i for i in items if i["tier"] == "normal"), key=key),
        "advanced": sorted((i for i in items if i["tier"] == "advanced"), key=key),
        "saved_at": (decisions or {}).get("saved_at"),
    }


def save_decisions(output, review):
    """Record which detected permissions the user agreed to; the rest stay not granted."""
    path = report_paths(output, review["skill"])["decisions"]
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    payload = {
        "schema_version": DECISIONS_SCHEMA, "skill": review["skill"], "saved_at": now,
        "recommended_action": review["recommended_action"],
        "note": "Record of the user's review. Enforcing a granted scope is up to the integration; "
                "this file grants nothing by itself.",
        "permissions": {item["permission"]: "granted" if item["granted"] else "not_granted"
                        for tier in ("normal", "advanced") for item in review[tier]},
        "tiers": {item["permission"]: item["tier"]
                  for tier in ("normal", "advanced") for item in review[tier]},
    }
    write_json_report(path, payload)
    review["saved_at"] = now
    return path


def detail_lines(item):
    """Plain-text detail for one permission (catalog row or review item)."""
    lines = [f"{item['label']}  ({item['permission']})",
             f"類別：{item['category']}    分級：{TIER_LABELS[item['tier']]}",
             f"UI 建議：{item['advice']}", ""]
    if item["counts"]:
        lines.append("基準資料命中率（每個 Skill 同一權限只計一次）：")
        width = max(_width(name) for name in DATASETS) + 2
        lines += [f"  {name}{' ' * (width - _width(name))}{fmt_ratio(pair)}"
                  for name, pair in zip(DATASETS, item["counts"])]
        common = ratio(item["counts"][4]) >= COMMON_THRESHOLD
        lines.append(f"  良性合計 {'≥' if common else '<'} {COMMON_THRESHOLD:.0%} 常見門檻")
    else:
        lines.append("基準資料沒有此權限的統計，依進階權限審查。")
    if "static_locations" in item:
        lines += ["", f"靜態佐證（{len(item['static_locations'])} 處）："]
        for loc in item["static_locations"][:50]:
            tag = "惡意跡象" if loc.get("classification") == "malicious_indicator" else "權限審查"
            lines.append(f"  {safe(loc.get('file'))}:{loc.get('line')}  {safe(loc.get('rule'))}  [{tag}]")
        if not item["static_locations"]:
            lines.append("  無（只在動態執行時觀察到）")
        status = {"observed": "有觀察到", "denied_attempt": "嘗試但全被沙箱拒絕",
                  "not_observed": "動態執行未觀察到", "not_run": "未執行動態分析"}[item["dynamic_status"]]
        lines += ["", f"動態觀察：{status}（{len(item['observations'])} 次，其中拒絕 {item['denied']} 次）"]
        for obs in item["observations"][:20]:
            lines.append(f"  {safe(obs.get('outcome'))}  {safe(obs.get('target'))}  "
                         f"[{safe(obs.get('evidence_id'))}]")
        if len(item["observations"]) > 20:
            lines.append(f"  …另有 {len(item['observations']) - 20} 筆，見動態報告")
    guidance = item.get("guidance") or SPECIAL_GUIDANCE.get(item["permission"])
    if guidance:
        lines += ["", f"為何重要：{guidance['importance']}", "相關攻擊手法（MITRE ATT&CK）："]
        lines += [f"  {t['id']} {t['name']}：{t['how']}" for t in guidance["attack_techniques"]]
        lines.append(f"緩解：{guidance['mitigation']}")
    lines += ["", f"資料來源：{SOURCE}"]
    return lines
