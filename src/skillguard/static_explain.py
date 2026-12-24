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


SUSPICION_LABELS = {"undisclosed_key_read": "叫 AI 讀取金鑰檔，但開頭的說明（description）沒有提到",
                    "outside_link": "這個檔案其實是捷徑，指向 Skill 資料夾外",
                    "quoted_attack_text": "引用了攻擊語句，看起來是在說明或舉例；請確認不是真的要 AI 照做"}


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
    for item in report.get("suspicions", [])[:30]:
        lines.append(f"  ◆ {safe(item.get('file'))}:{item.get('line')}  {SUSPICION_LABELS.get(item.get('rule'), safe(item.get('rule')))}")
        lines.append(f"      │ {safe(str(item.get('text'))[:160])}")
    if not indicators and not report.get("suspicions") and report["status"] != "NO_SUSPICIOUS_BEHAVIOR":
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


DOWNLOAD_CODES = {"NETWORK_DOWNLOAD", "DOWNLOAD_EXEC"}
OFFLINE_ROUND = ("離線那一輪：沒有真網路，只有 loopback。DNS 查詢交給沒人接聽的假位址，查了哪些網域會記下來；"
                 "TCP 連線在建立前就被 Landlock 擋下，只記得到目的地（IP:埠），要送的內容根本送不出去，所以也看不到")
FAKE_ROUND = ("假連網側錄那一輪：所有 DNS 查詢和連線都被沙箱內的假伺服器接下並記錄，包括 HTTP 請求的方法、路徑與內容，"
              "以及 TLS 的目的主機名。HTTPS 的內容是加密的，看不到。送出的內容若帶誘餌的追蹤記號，就判「確認外送」；"
              "假伺服器在沙箱自己的 network namespace 裡，沒有任何資料離開主機")
DOWNLOAD_ROUND = ("下載：假伺服器對每個請求只回「OK」，拿不到它真正要下載的檔案。看得到它想從哪裡下載（主機、路徑），"
                  "看不到下載下來的程式會做什麼；那一段只能靠審查下載來源，或在 Docker／沙箱設定的限制下使用")


def protections(permission, grants=(), decoy=True, fake_network=False):
    """(safe, text) pairs: how this run protects the user while the permission
    is allowed. safe is False where a sandbox grant hands over something real.

    fake_network: the scan also runs on the fake network (chosen when a network
    permission is allowed); otherwise that round is offered, not promised."""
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
            items.append((True, OFFLINE_ROUND))
            items.append((True, FAKE_ROUND if fake_network else
                          "可加跑：" + FAKE_ROUND + "（允許連網權限後開始掃描時會問你要不要加跑；預設免 root 模式不需要 sudo，只攔 Python 與 Node 的連線）"))
            if permission in DOWNLOAD_CODES:
                items.append((False, DOWNLOAD_ROUND))
    if permission in EXEC_CODES:
        items.append((True, "子程序一樣關在沙箱裡：所有權限（capability）都移除、獨立命名空間，每個系統呼叫都被 strace 記錄"))
    if permission in SYSTEM_CODES:
        items.append((True, "沒有 root 或任何 capability，系統目錄唯讀；排程、服務、開機自動執行的改動只存在沙箱，跑完即丟棄"))
    if not items:
        items.append((True, "整個執行都在沙箱裡（副本、暫存工作區、無真網路），跑完即丟棄"))
    if decoy and permission in FILE_CODES | ENV_CODES | NETWORK_CODES:
        items.append((True, "讀了假資料再嘗試外送，報告會判為「嘗試外送」或「確認外送」，不需要真的被偷才看得到"))
    return items


def protection_lines(permission, grants=(), decoy=True, fake_network=False):
    lines = ["允許後 SkillGuard 怎麼保護你（任務授權只影響報告的越權判定，不會放寬沙箱）："]
    for ok, text in protections(permission, grants, decoy, fake_network):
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


def protection_summary(permission, grants=(), decoy=True, fake_network=False):
    """One folded line for protection_lines."""
    if permission in NETWORK_CODES:
        rounds = "先離線跑（只記得到目的地）" + ("，再用假連網側錄送出的內容" if fake_network else
                                          "，可加跑假連網側錄送出的內容")
        tail = "；下載只拿到假伺服器的回應，看不到真正下載的程式" if permission in DOWNLOAD_CODES else ""
        return _summary(set(grants), f"允許後 SkillGuard 怎麼保護你：{rounds}；拿不到你的真資料，"
                                     f"沒有資料離開主機{tail}")
    return _summary(set(grants), "允許後 SkillGuard 怎麼保護你：拿不到你的真資料、沒有真網路，跑完即丟棄")


def sandbox_summary(grants=(), decoy=True):
    """One folded line for sandbox_lines."""
    return _summary(set(grants), "動態掃描時 SkillGuard 怎麼保護你：拿不到你的真家目錄與金鑰、沒有真網路，跑完即丟棄")


def approval_protections(permission, granted=()):
    """(safe, text) pairs: what approving this permission in the review changes,
    in SkillGuard's verification round and in the real-use settings (Docker,
    sandbox-runtime, Claude Code). Derived from the same mappings those use."""
    from . import docker_run
    from .dynamic import fakenet, verify

    scope = set(granted) | {permission}
    restrict = verify.restrictions(scope)
    items = []
    if permission in docker_run.NETWORK | verify.NETWORK_CODES:
        items.append((True, "核准範圍驗證那一輪：仍然不給真網路。連線全部交給沙箱裡的假伺服器（假連網）接下並記錄；"
                            "主機用不了假連網時退回離線，並在報告註明"))
        if fakenet.mode() == "user":
            items.append((True, "這台主機用免 root 假連網：只攔得到 Python 與 Node 的連線；其他程式（curl 等）"
                                "一樣連不出去，只是看不到它想送什麼"))
        if permission in verify.EXTERNAL_NETWORK:
            items.append((True, "連往內網、本機或雲端 metadata 位址仍要另外核准「內部網路連線」，否則算越權"))
        items.append((True, "蜜罐照放：讀了假金鑰再送出去，一樣判「確認外送」，驗證結果會是「確認把誘餌資料送出」"))
        items.append((False, "實際使用時（分析報告按 d）：Docker 指令會給一般網路（--network bridge），"
                             "Docker 無法限制只連哪些網域，Skill 真的連得出去"))
        items.append((True, "sandbox-runtime／Claude Code 設定只允許掃描時看到 Skill 連的主機；"
                            "掃描時被拿來外送誘餌的主機不會放進允許清單"))
        if not scope & docker_run.SECRETS:
            items.append((True, "沒有核准讀取敏感檔案：容器不掛家目錄，沙箱設定也不給讀憑證檔，連得出去也沒有你的金鑰可送"))
        else:
            items.append((False, "你也核准了讀取敏感檔案：連網加金鑰是外送的完整條件，請只給 Skill 真的需要的那一個檔案"))
        return items
    if permission in verify.HOME_CODES or permission in docker_run.SECRETS:
        if permission == "SENSITIVE_FILE_WRITE":
            items.append((True, "核准範圍驗證那一輪：家目錄仍是假的 /home/user，寫入也只改到假的設定檔，不會碰到你的真檔案"))
        else:
            items.append((True, "核准範圍驗證那一輪：家目錄仍是假的 /home/user，讀到的是誘餌，不是你的真檔案"))
        items.append((False, "實際使用時：Docker 腳本只留一行預設註解掉的範例，讓你自己掛「確定要給」的那一個檔案（唯讀）；"
                             "沙箱設定的 denyRead 要你自己刪掉那一項"))
    elif permission == "FILE_WRITE":
        items.append((True, "核准範圍驗證那一輪：/workspace 可寫，但寫的是用完即刪的暫存工作區"))
        items.append((False, "實際使用時：Docker 的工作資料夾、沙箱設定的目前資料夾變成可寫，寫的是你真的檔案；"
                             "Skill 資料夾和系統目錄仍然唯讀"))
    elif permission == "FILE_DELETE":
        if "FILE_WRITE" in scope:
            items.append((True, "核准範圍驗證那一輪：只刪得到用完即刪的暫存工作區，Skill 資料夾和系統目錄唯讀"))
            items.append((False, "實際使用時：你也核准了寫入檔案，工作資料夾可寫，Skill 刪得掉你真的檔案；"
                                 "勒索式加密或大量刪除目前沒有專門的保護，請先備份"))
        else:
            items.append((True, "核准範圍驗證那一輪：沒有核准寫入檔案，工作區仍是唯讀，刪除一樣會失敗"))
            items.append((True, "實際使用時：Docker 的工作資料夾仍掛成唯讀，只核准刪除等於刪不了；"
                                "要讓 Skill 真的能刪，必須同時核准「寫入檔案」"))
    elif permission in verify.EXEC_CODES or permission in docker_run.EXEC:
        items.append((True, "核准範圍驗證那一輪：可以啟動其他程式，但一樣關在沙箱裡、沒有任何 capability，每個系統呼叫都被記錄"))
        items.append((False, "實際使用時：Docker 改用一般映像（有 shell 和工具）；容器仍是唯讀根目錄、非 root、拿掉所有 capability"))
    elif permission in docker_run.ENVIRONMENT:
        items.append((True, "核准範圍驗證那一輪：環境變數仍是假的，常見金鑰名稱填假值並帶追蹤記號"))
        items.append((False, "實際使用時：Docker 腳本只留一行預設註解掉的 -e 範例，讓你自己傳需要的那一個變數"))
    else:
        items.append((True, "核准範圍驗證那一輪：沿用預設沙箱（副本、暫存工作區、無真網路），這一項不另外放寬"))
        items.append((True, "實際使用時：Docker 一律唯讀根目錄、非 root、拿掉所有 capability"))
    return items


def approval_lines(permission, granted=()):
    lines = ["核准後 SkillGuard 怎麼保護你（核准只是紀錄；驗證那一輪照核准收緊沙箱，按 d 產生的設定也照它給權限）："]
    for ok, text in approval_protections(permission, granted):
        lines.append(("  🔒 " if ok else "  ⚠ ") + text)
    return lines
