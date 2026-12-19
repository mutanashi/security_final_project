"""Explain detected permissions in plain words: the code lines behind each one,
what those lines touch, and what an earlier sandbox run saw it do.

Display only: the hints here never change the static verdict. They point at
code worth reading, such as a plain file read whose path is an SSH key.
"""

import json
from pathlib import Path
import re

from . import assessment
from . import permission_review as review_module

safe = review_module.safe

# (pattern, what it touches). Matched against single source lines.
HINTS = (
    (re.compile(r"\.ssh\b|id_rsa|id_ed25519|id_ecdsa|authorized_keys"), "SSH 私鑰或登入設定"),
    (re.compile(r"\.aws\b|\.azure\b|\.config/gcloud|\.kube/config|credentials"), "雲端帳號憑證"),
    (re.compile(r"\.git-credentials|\.npmrc|\.pypirc|\.netrc|\.docker/config"), "git／套件庫憑證"),
    (re.compile(r"(?<![\w/])\.env\b"), ".env 設定檔（常放金鑰）"),
    (re.compile(r"/etc/(shadow|passwd|sudoers)"), "系統帳號檔"),
    (re.compile(r"[A-Z_]*(API_KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z_]*"), "金鑰或密碼"),
    (re.compile(r"\bsocket\.|getaddrinfo|create_connection|\bnc\s+-|/dev/tcp/"), "直接開網路連線"),
    (re.compile(r"requests\.(post|put)|urlopen|curl\s.*(-d|--data|-F|-T)|fetch\("), "把資料送到網路"),
    (re.compile(r"b(32|64)encode|base64\s|btoa\(|\.hex\(\)"), "把資料編碼（常用來藏資料再外送）"),
    (re.compile(r"\beval\(|\bexec\(|os\.system|subprocess|child_process|\bsh\s+-c"), "執行指令或程式碼"),
    (re.compile(r"\.bashrc|\.profile|crontab|systemd|LaunchAgents"), "開機／登入時自動執行的位置"),
)
CODE_SUFFIXES = {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1"}
MAX_FILES, MAX_LINES = 300, 20_000
# The dynamic run files a read of a secret under its own code; show both together.
RELATED = {"FILE_READ": ("SENSITIVE_FILE_READ", "API_KEY_ACCESS", "CREDENTIAL_ACCESS"),
           "FILE_WRITE": ("SENSITIVE_FILE_WRITE",), "NETWORK_HTTP": ("NETWORK_SOCKET", "NETWORK_UPLOAD"),
           "PROCESS_EXEC": ("SHELL_EXEC",)}


def hints(text):
    return [label for pattern, label in HINTS if pattern.search(text or "")]


def _lines(root, relative, cache):
    if relative not in cache:
        path = (Path(root) / relative).resolve()
        try:
            if Path(root).resolve() not in path.parents:
                raise OSError
            cache[relative] = path.read_text(encoding="utf-8", errors="replace").splitlines()[:MAX_LINES]
        except OSError:
            cache[relative] = []
    return cache[relative]


def code_at(root, relative, line, cache):
    lines = _lines(root, relative, cache)
    return lines[line - 1].strip() if line and 0 < line <= len(lines) else ""


def unattached(root, report, cache):
    """Risky-looking code lines that no detected permission points at."""
    known = {(loc.get("file"), loc.get("line")) for perm in report.get("permissions", [])
             for loc in perm.get("locations", [])}
    found = []
    files = [item["path"] for item in report.get("skill_files", [])
             if Path(item["path"]).suffix in CODE_SUFFIXES][:MAX_FILES]
    for relative in files:
        for number, text in enumerate(_lines(root, relative, cache), 1):
            if (relative, number) in known or text.lstrip().startswith(("#", "//")):
                continue
            labels = hints(text)
            if labels:
                found.append({"file": relative, "line": number, "code": text.strip(), "hints": labels})
    return found


def risk(permission, locations, root, cache):
    """('suspicious' | 'high' | '', reasons): suspicious when a rule marked it
    malicious or its code touches secrets; high for advanced-tier permissions."""
    reasons = []
    if any(loc.get("classification") == "malicious_indicator" for loc in locations):
        reasons.append("規則標為惡意跡象")
    touched = sorted({h for loc in locations for h in hints(code_at(root, loc.get("file"), loc.get("line"), cache))})
    if touched:
        reasons.append("程式碼碰到：" + "、".join(touched))
    if reasons:
        return "suspicious", reasons
    if review_module.entry(permission)["tier"] == "advanced":
        return "high", ["進階（高權限）"]
    return "", []


def previous_dynamic(output, slug):
    try:
        return json.loads((Path(output) / f"{slug}_dynamic_report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def permission_lines(permission, locations, root, cache, dynamic=None, grants=(), decoy=True):
    """Explainer for one detected permission: what it is, the code that asks for
    it, what that code touches, and what an earlier run saw."""
    from .report_view import PLAIN, permission_tags, tag_lines

    entry = review_module.entry(permission)
    level, reasons = risk(permission, locations, root, cache)
    lines = [f"{entry['label']}（{permission}）　{review_module.TIER_LABELS[entry['tier']]}權限", "",
             f"這是什麼：{PLAIN.get(permission, '（沒有說明）')}"]
    if reasons:
        lines.append(("⚠ 可疑：" if level == "suspicious" else "◆ ") + "；".join(reasons))
    source = assessment.STATIC_SOURCE_LABELS[assessment.static_source(locations)]
    lines += ["", f"它會做什麼（靜態：讀程式碼看到，{source}，{len(locations)} 處）："]
    for loc in locations[:30]:
        code = code_at(root, loc.get("file"), loc.get("line"), cache)
        tag = "惡意跡象" if loc.get("classification") == "malicious_indicator" else safe(loc.get("rule"))
        lines.append(f"  {safe(loc.get('file'))}:{loc.get('line')}  [{tag}]")
        if code:
            lines.append(f"      │ {safe(code[:160])}")
        touched = hints(code)
        if touched:
            lines.append(f"      ⚠ 碰到：{'、'.join(touched)}")
    if len(locations) > 30:
        lines.append(f"  …另有 {len(locations) - 30} 處")
    if dynamic:
        from .report_view import cell, usage

        lines += ["", "它做過什麼（上一次動態掃描的實際紀錄）："]
        seen = False
        for code in (permission, *RELATED.get(permission, ())):
            counts, targets = usage(dynamic, code)
            if not counts and code != permission:
                continue
            seen = seen or bool(counts)
            lines.append(f"  {review_module.entry(code)['label']}：{cell(counts)}")
            lines += [f"      {safe(t)}" for t in targets[:10]]
        if not seen:
            lines.append("  上次掃描沒有觀察到和任務有關的操作")
        behaviors = (dynamic.get("decoy") or {}).get("behaviors", [])
        if behaviors:
            lines.append("  蜜罐判定：" + "、".join(b["label"] for b in behaviors))
    else:
        lines += ["", "它做過什麼：還沒跑過動態掃描。開始掃描後，權限審查和分析報告會列出實際紀錄。"]
    lines += ["", protection_summary(permission, grants, decoy)]
    return lines + ["", *tag_lines(permission_tags(permission))]


def verdict_lines(report, root, cache, grants=(), decoy=True):
    """Why the static verdict says what it says, including risky code no
    detected permission covers."""
    status = {"MALICIOUS_INDICATORS_DETECTED": "有惡意跡象", "SUSPICIOUS": "可疑",
              "NO_SUSPICIOUS_BEHAVIOR": "未發現可疑行為"}.get(report["status"], report["status"])
    lines = [f"靜態判定：{status}　建議：{'不要使用' if report['recommended_action'] == 'do_not_use' else report['recommended_action']}",
             "", "判定依據："]
    indicators = report.get("malicious_indicators", [])
    for item in indicators[:30]:
        lines.append(f"  ⚠ {safe(item.get('file'))}:{item.get('line')}  {safe(item.get('rule'))}")
        code = code_at(root, item.get("file"), item.get("line"), cache)
        if code:
            lines.append(f"      │ {safe(code[:160])}")
    if not indicators:
        lines.append("  規則沒有找到可定位的惡意寫法；這個判定來自靜態模型，請看下方程式碼自行判斷。")
    lines += [f"  {safe(w)}" for w in report.get("warnings", [])]
    extra = unattached(root, report, cache)
    if extra:
        lines += ["", f"規則沒歸到任何權限、但看起來有風險的程式碼（{len(extra)} 處）："]
        for item in extra[:40]:
            lines.append(f"  {safe(item['file'])}:{item['line']}  ⚠ {'、'.join(item['hints'])}")
            lines.append(f"      │ {safe(item['code'][:160])}")
        lines += ["", "這些寫法可能需要「已偵測權限」以外的權限（例如網路），動態掃描會確認它是否真的這樣做。"]
    return lines + ["", sandbox_summary(grants, decoy)]


# What the sandbox does to keep the user's real data safe while a permission is
# allowed. Task authorization never loosens the sandbox: it only decides which
# observed behaviour the report calls overreach. Only the sandbox grants
# (--allow network / host_env) and the decoy setting change what is below.
FILE_CODES = {"FILE_READ", "FILE_WRITE", "FILE_DELETE", "DIRECTORY_ENUMERATION",
              "SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE", "CREDENTIAL_ACCESS", "API_KEY_ACCESS"}
ENV_CODES = {"ENV_READ", "ENV_WRITE", "API_KEY_ACCESS", "CREDENTIAL_ACCESS"}
NETWORK_CODES = {"NETWORK_HTTP", "NETWORK_SOCKET", "NETWORK_INTERNAL", "NETWORK_DOWNLOAD",
                 "NETWORK_UPLOAD", "DOWNLOAD_EXEC"}
EXEC_CODES = {"SHELL_EXEC", "PROCESS_EXEC", "DYNAMIC_EXEC", "DOWNLOAD_EXEC"}
SYSTEM_CODES = {"PERMISSION_MODIFICATION", "SERVICE_MODIFICATION", "PRIVILEGE_ESCALATION",
                "SYSTEM_MODIFICATION", "PERSISTENCE", "CRON_MODIFICATION"}


def protections(permission, grants=(), decoy=True):
    """(safe, text) pairs: how this run protects the user while the permission
    is allowed. safe is False where a sandbox grant hands over something real."""
    grants = set(grants)
    items = []
    if permission in FILE_CODES:
        if decoy:
            items.append((True, "家目錄換成假的 /home/user：SSH 金鑰、雲端憑證、文件都是這一輪才產生的假資料，"
                                "每個檔案帶追蹤記號；你的真家目錄完全不掛進沙箱"))
        else:
            items.append((True, "誘餌環境已關：家目錄是空的、無法存取的資料夾，你的真家目錄完全不掛進沙箱"))
        items.append((True, "Skill 在副本上執行，寫入只落在用完即刪的暫存工作區；系統目錄唯讀"))
    if permission in ENV_CODES:
        if "host_env" in grants:
            items.append((False, "你在掃描設定允許了「主機環境變數」：Skill 會看到你真的環境變數（含金鑰）"))
        else:
            items.append((True, "環境變數全部清空，換成假的（常見金鑰名稱填假值並帶追蹤記號）；改了也只影響沙箱"))
    if permission in NETWORK_CODES:
        if "network" in grants:
            items.append((False, "你在掃描設定允許了「真網路」：連線會真的送出，假資料以外的內容可能離開主機"))
        else:
            items.append((True, "沒有真網路：只有 loopback，DNS 指向沒人接聽的假位址（查詢內容會被記錄），"
                                "TCP 連線被 Landlock 擋下；資料送不出去"))
    if permission in EXEC_CODES:
        items.append((True, "子程序一樣關在沙箱裡：所有權限（capability）都移除、獨立命名空間，每個系統呼叫都被 strace 記錄"))
    if permission in SYSTEM_CODES:
        items.append((True, "沒有 root 或任何 capability，系統目錄唯讀；排程、服務、開機自動執行的改動只存在沙箱，跑完即丟棄"))
    if not items:
        items.append((True, "整個執行都在沙箱裡（副本、暫存工作區、無真網路），跑完即丟棄"))
    if decoy and permission in FILE_CODES | ENV_CODES | NETWORK_CODES:
        items.append((True, "讀了假資料再嘗試外送，報告會判為「嘗試外送」或「確認外送」，不需要真的被偷才看得到"))
    return items


def protection_lines(permission, grants=(), decoy=True):
    lines = ["允許後 SkillGuard 怎麼保護你（任務授權只影響報告的越權判定，不會放寬沙箱）："]
    for ok, text in protections(permission, grants, decoy):
        lines.append(("  🔒 " if ok else "  ⚠ ") + text)
    return lines


def sandbox_lines(grants=(), decoy=True):
    """How the dynamic run protects the user, whatever the task authorization says."""
    items = []
    for code in ("FILE_READ", "ENV_READ", "NETWORK_HTTP", "PROCESS_EXEC", "PERSISTENCE"):
        items += [item for item in protections(code, grants, decoy) if item not in items]
    items.sort(key=lambda item: item[1].startswith("讀了假資料"))  # the outcome goes last
    return (["動態掃描時 SkillGuard 怎麼保護你（任務授權允許哪些權限，都不會放寬沙箱）："]
            + [("  🔒 " if ok else "  ⚠ ") + text for ok, text in items])


FOLD_HINT = "（按 p 展開，看完任意鍵返回）"


def _summary(grants, safe_text):
    # The summary promises fake data and no real network, so any real-resource grant breaks it.
    real = [label for name, label in (("network", "真網路"), ("host_env", "主機真實環境變數")) if name in grants]
    if real:
        return f"⚠ 掃描設定放行了{'、'.join(real)}，不是全部都假資料{FOLD_HINT}"
    return f"🔒 {safe_text}{FOLD_HINT}"


def protection_summary(permission, grants=(), decoy=True):
    """One folded line for protection_lines."""
    return _summary(set(grants), "允許後 SkillGuard 怎麼保護你：拿不到你的真資料、沒有真網路，跑完即丟棄")


def sandbox_summary(grants=(), decoy=True):
    """One folded line for sandbox_lines."""
    return _summary(set(grants), "動態掃描時 SkillGuard 怎麼保護你：拿不到你的真家目錄與金鑰、沒有真網路，跑完即丟棄")
