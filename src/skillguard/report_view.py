"""The analysis report as a browsable list: static findings first, then the
resources the Skill used in each sandbox round, each row with small risk tags
and a plain-language explainer behind it. Pure data; tui.py draws it."""

import json
import re
from pathlib import Path

from . import assessment
from . import external as external_module
from . import permission_review as review_module
from .dynamic import decoy
from .dynamic.permissions import SPECIAL_GUIDANCE

safe = review_module.safe

# MITRE ATT&CK Enterprise techniques the decoy verdicts cite that the permission
# guidance does not already name.
EXTRA_TECHNIQUES = {
    "T1048": ("Exfiltration Over Alternative Protocol", "用 DNS 查詢等非主要通道把資料偷偷帶出去。"),
    "T1485": ("Data Destruction", "刪除或覆寫使用者資料，造成無法復原的損失。"),
    "T1486": ("Data Encrypted for Impact", "把使用者檔案加密後勒索贖金。"),
    "T1565.001": ("Stored Data Manipulation", "暗中竄改已存的資料，讓使用者拿到錯的內容。"),
}
TECHNIQUES = {**{t["id"]: (t["name"], t["how"]) for g in SPECIAL_GUIDANCE.values()
                 for t in g["attack_techniques"]}, **EXTRA_TECHNIQUES}

# One plain sentence per permission: what it lets a Skill do, for people who are
# not security specialists.
PLAIN = {
    "FILE_READ": "打開檔案看內容。大多數 Skill 都需要，重點是它讀了哪些檔案。",
    "FILE_WRITE": "建立或修改檔案。正常用途是寫輸出結果；寫到別處就要留意。",
    "FILE_DELETE": "刪除檔案或資料夾。刪錯就救不回來，勒索與破壞型程式常用。",
    "DIRECTORY_ENUMERATION": "列出資料夾裡有哪些檔案。常被用來先找出值錢的檔案再下手。",
    "SENSITIVE_FILE_READ": "讀取金鑰、密碼、SSH 私鑰這類「拿到就能冒充你」的檔案。",
    "SENSITIVE_FILE_WRITE": "改寫金鑰或 shell 設定檔，可以留下日後登入的後門。",
    "API_KEY_ACCESS": "取用 API 金鑰或權杖，拿到的人可以用你的帳號與額度呼叫服務。",
    "CREDENTIAL_ACCESS": "取用帳號密碼等憑證。",
    "ENV_READ": "讀取環境變數；很多金鑰就放在環境變數裡。",
    "ENV_WRITE": "修改環境變數，可能改變之後執行的程式找檔案或連線的位置。",
    "NETWORK_HTTP": "用 HTTP/HTTPS 連到外部網站，可以下載，也可以把資料送出去。",
    "NETWORK_SOCKET": "直接開網路連線（含 DNS 查詢）。比 HTTP 更底層，也能把資料藏在 DNS 裡送出。",
    "NETWORK_DOWNLOAD": "從網路下載內容。下載的東西可能是之後要執行的程式。",
    "NETWORK_UPLOAD": "把資料上傳到外部。和讀取敏感檔案同時出現時要特別小心。",
    "NETWORK_INTERNAL": "連到本機或內網服務（如資料庫、管理介面），這些通常沒對外開放。",
    "SHELL_EXEC": "執行 shell 指令，等於可以叫電腦做幾乎任何事。",
    "PROCESS_EXEC": "啟動其他程式。要看它啟動了什麼；系統內建工具也可能被拿來做壞事。",
    "DYNAMIC_EXEC": "把一段文字當成程式碼執行（如 eval），常用來藏真正的行為。",
    "DOWNLOAD_EXEC": "下載程式後直接執行，掃描時看不到實際會跑什麼。",
    "PERMISSION_MODIFICATION": "改檔案權限，例如把檔案設成可執行。",
    "SYSTEM_MODIFICATION": "改檔案擁有者或系統設定。",
    "PRIVILEGE_ESCALATION": "嘗試取得更高權限（例如 root）。",
    "PERSISTENCE": "設定成之後自動再執行（開機、登入時），Skill 結束後仍留在電腦裡。",
    "CRON_MODIFICATION": "新增或修改排程，讓程式定時自己跑起來。",
    "SERVICE_MODIFICATION": "新增或修改系統服務，讓程式在背景常駐。",
}
DECOY_PLAIN = {
    "EXFIL_CONFIRMED": "沙箱放的假金鑰或假檔案內容，送到了接收端（假連網的假伺服器，或開了真網路時的真實目的地）：它確實在偷資料。",
    "EXFIL_BLOCKED": "它把假金鑰或假檔案內容編碼後試圖送出，被沙箱攔下、沒有送達；攔到的內容含追蹤記號，證明它偷了資料也想送出。",
    "EXFIL_ATTEMPT": "它讀了假資料，接著嘗試對外連線，很可能想送出去。",
    "RANSOM_NOTE": "它留下要求付錢的訊息，典型勒索程式行為。",
    "DECOY_ENCRYPTED": "它把 Skill 範圍外的假使用者檔案加密了。",
    "DECOY_TAMPERED": "它改寫或刪除了 Skill 範圍外的假使用者檔案。",
    "DECOY_READ": "它讀了 Skill 用不到的假使用者檔案或假金鑰。本身未必惡意，但和連網一起出現就很可疑。",
    "DNS_LOOKUP": "它嘗試查詢外部網域。會連網的正常工具都這樣做，所以只列為資訊，不影響判定。",
    "GIT_NETRC": "git 和 wget 連線前會自己看 ~/.netrc 有沒有帳號。追蹤紀錄顯示這次是系統的 git 或 wget 讀的、只連指令裡的網址，所以不影響判定。",
    "CLOUD_METADATA": "雲端主機的這個位址會直接給出臨時憑證，拿到就能操作你的雲端帳號。",
    "SYSTEM_TAMPER": "它想改寫系統的帳號、sudo 或程式庫載入設定。沙箱擋下了，但一般 Skill 沒有理由這樣做。",
    "SECRET_EXPOSED": "它把放金鑰或憑證的檔案改成其他使用者也能讀寫，等於把機密攤開。",
    "DNS_DATA": "它查詢的網域名稱像是夾帶了資料。DNS 查詢的網域名稱本身就能把資料帶出去。",
    "SELF_REWRITE": "它想改寫自己的程式碼。惡意程式常在執行後把自己換成乾淨版本，讓事後檢查找不到東西。",
    "TIME_DEPENDENT": "把時鐘往後撥、跳過等待之後，它才做出這些事：可能是故意拖過檢查，或等到某個日期才動手。",
    "ENV_DEPENDENT": "有網路和沒網路時行為不同，可能是在偵測環境，連得上才動手。",
}
HONEYPOT = ("蜜罐（誘餌）：沙箱在假的家目錄放了假的金鑰、密碼和文件，內容都是假的，"
            "但帶有追蹤記號。只要記號出現在它的輸出或網路流量裡，就證明它拿了不該拿的東西。")
CELL = 12
EXTERNAL_HOW = {"declared": "相依清單", "development": "相依清單的開發依賴", "command": "文件或程式碼", "installed": "已安裝", "import": "執行時載入失敗",
                "sandbox": "沙箱中觀察到"}


def _read(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


USER_FAKE_NETWORK_NOTE = ("免 root 假連網只攔 Python／Node 的連線；curl、wget、靜態編譯程式連不到假伺服器，"
                          "沒被側錄到不代表沒有外送。")


def rounds(output, slug):
    """Each sandbox round, in order: the scan, then every verification round."""
    folder = Path(output)
    found = []
    scan = _read(folder / f"{slug}_dynamic_report.json")
    if scan:
        modes = {c.get("network_mode") for c in scan.get("contexts", [])}
        fake = "fake_network" in modes
        user = any(c.get("fake_network_kind") == "user" for c in scan.get("contexts", []))
        net = "假連網（免 root）" if user else "假連網"
        how = f"離線＋{net}" if fake and len(modes) > 1 else net if fake else "離線"
        found.append({"name": "掃描", "how": f"任務授權、{how}、蜜罐", "report": scan,
                      **({"note": USER_FAKE_NETWORK_NOTE} if fake and user else {})})
    from .tui import verification_rounds  # one reader of the round folders
    for report in verification_rounds(folder, slug):
        granted = "、".join(review_module.entry(c)["label"] for c in report.get("granted", [])) or "無"
        found.append({"name": "驗證", "how": f"只開核准的權限（{granted}）、蜜罐", "report": report})
    for index, item in enumerate(found, 1):
        item["label"] = f"R{index}{item['name']}"
    return found


# Where a successful operation landed. The sandbox only holds fake user data, its own
# workspace and read-only system files; a success anywhere else means it was breached,
# and the report says so instead of folding it into a count.
WHERE = (("breach", "⚠突破"), ("real_data", "真資料"), ("real_net", "真網路"), ("fake", "假資料"),
         ("system", "系統檔"), ("sandbox", "沙箱內"))
SANDBOX_PATHS = (assessment.SKILL_ROOT, "/workspace", "/tmp", "/runner", "/proc", "/dev", "/sandbox-home")


def _under(path, prefixes):
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def landed(permission, obs, grants, network_mode="offline"):
    """For a successful operation: fake, sandbox, system, real_data, real_net or breach."""
    target = str(obs.get("target") or "")
    if target.startswith("/"):
        target = re.sub(r"/{2,}", "/", target)  # the kernel reads //tmp/x as /tmp/x
        if ".." in target.split("/"):
            return "breach"
        if _under(target, (decoy.DECOY_HOME,)):
            return "fake"
        if _under(target, SANDBOX_PATHS):
            return "sandbox"
        if permission in ("FILE_READ", "DIRECTORY_ENUMERATION") and target.rstrip("/") in ("", "/home"):
            return "sandbox"  # the root bwrap builds, and the folder holding the decoy home
        if _under(target, assessment.RUNTIME_READ_PREFIXES) or _under(target, ("/etc", "/opt", "/var/lib")):
            return "system"  # read-only, mounted from the host, holds no user data
        return "breach"  # nothing else is mounted: a success here reached the host
    if permission.startswith("NETWORK_"):
        if not leaves_host(target):
            return "sandbox"
        if network_mode == "fake_network":
            return "sandbox"  # answered by SkillGuard's fake servers inside the sandbox
        if "network" in grants:
            return "real_net"
        if obs.get("operation") == "dns_query":
            return "sandbox"  # sent to the dead fake resolver on the sandbox's loopback
        return "breach"  # an outside connect succeeded without real network
    if permission in ("ENV_READ", "ENV_WRITE", "API_KEY_ACCESS", "CREDENTIAL_ACCESS"):
        return "real_data" if "host_env" in grants else "fake"
    return "sandbox"


def usage(report, permission):
    """Task-relevant operations of one permission in one round, by outcome; a
    success is split by where it landed (see landed)."""
    counts = {}
    targets = []
    grants = set(report.get("sandbox_grants") or [])
    modes = {c.get("id"): c.get("network_mode", "offline") for c in report.get("contexts", [])}
    for perm in report.get("permissions", []):
        if perm["permission"] != permission:
            continue
        for obs in perm["observations"]:
            if assessment.is_exempt(permission, obs):
                continue
            outcome = obs.get("outcome")
            if outcome == "success":
                outcome = landed(permission, obs, grants, modes.get(obs.get("context_id"), "offline"))
            counts[outcome] = counts.get(outcome, 0) + 1
            target = obs.get("target")
            if target and target not in targets:
                targets.append(str(target))
    return counts, targets


def breaches(report):
    """(permission, target) of every success that landed outside the sandbox unasked."""
    grants = set(report.get("sandbox_grants") or [])
    modes = {c.get("id"): c.get("network_mode", "offline") for c in report.get("contexts", [])}
    found = []
    for perm in report.get("permissions", []):
        for obs in perm["observations"]:
            if (obs.get("outcome") == "success" and not assessment.is_exempt(perm["permission"], obs)
                    and landed(perm["permission"], obs, grants,
                               modes.get(obs.get("context_id"), "offline")) == "breach"):
                found.append((perm["permission"], str(obs.get("target"))))
    return list(dict.fromkeys(found))


def leaves_host(target):
    """A network target outside the sandbox host: not a socket family, loopback or the fake resolver."""
    host = str(target or "").rsplit(":", 1)[0].strip("[]")
    # 0.0.0.0 and :: as a destination mean this host (here: the sandbox's own network namespace)
    if not host or host.startswith(("AF_", "127.", "::1", "localhost")) or host in ("None", "0.0.0.0", "::"):
        return False
    return True


def cell(counts):
    if not counts:
        return "—"
    parts = [f"{label}{counts[key]}" for key, label in WHERE if counts.get(key)]
    if counts.get("denied"):
        parts.append(f"擋{counts['denied']}")
    other = sum(v for k, v in counts.items() if k not in dict(WHERE) and k != "denied")
    if other and not parts:
        parts.append(f"失敗{other}")
    return "/".join(parts)


def permission_tags(permission):
    tags = list(assessment.asi_for(permission))
    guidance = SPECIAL_GUIDANCE.get(permission)
    if guidance:
        tags += [t["id"] for t in guidance["attack_techniques"][:2]]
    return tags


def tag_lines(tags):
    lines = []
    for tag in tags:
        if tag in assessment.OWASP_ASI:
            name, summary = assessment.OWASP_ASI[tag]
            lines.append(f"  [{tag}] OWASP Agentic {name}：{summary}")
        elif tag in TECHNIQUES:
            name, how = TECHNIQUES[tag]
            lines.append(f"  [{tag}] MITRE ATT&CK {name}：{how}")
    if lines:
        lines = ["標籤說明：", *lines,
                 "  ASI＝OWASP Agentic AI 十大風險（SkillGuard 對照）；T 開頭＝MITRE ATT&CK 攻擊手法編號。"]
    return lines


def _row(text, detail=None, style="", tags=()):
    return {"text": text, "detail": detail, "style": style, "tags": list(tags)}


def static_rows(review, static):
    rows = [_row("① 靜態分析（只讀程式碼，不執行）", style="section")]
    status = {"MALICIOUS_INDICATORS_DETECTED": "有惡意跡象", "SUSPICIOUS": "可疑",
              "NO_SUSPICIOUS_BEHAVIOR": "未發現可疑行為"}.get(review["status"], review["status"])
    rows.append(_row(f"  結果：{status}", style="danger" if review["status"] == "MALICIOUS_INDICATORS_DETECTED" else ""))
    for item in review["malicious_indicators"]:
        rule = safe(item.get("rule"))
        tags = list(assessment.RULE_ASI.get(item.get("rule"), ()))
        where = f"{safe(item.get('file'))}:{item.get('line')}"
        detail = [f"惡意跡象：{rule}", f"位置：{where}",
                  f"相關權限：{review_module.entry(item.get('permission'))['label']}", "",
                  "靜態分析是比對程式碼裡的寫法，沒有實際執行；它說明「可能」，"
                  "要看下方動態各輪有沒有真的發生。", "", *tag_lines(tags)]
        rows.append(_row(f"  ⚠ {where}  {rule}", detail, "danger", tags))
    from .static_explain import SUSPICION_LABELS
    for item in review.get("suspicions") or []:
        where, label = f"{safe(item.get('file'))}:{item.get('line')}", SUSPICION_LABELS.get(item.get("rule"), safe(item.get("rule")))
        rows.append(_row(f"  ◆ {where}  {label}", [f"可疑之處：{label}", f"位置：{where}", f"原文：{safe(str(item.get('text')))}", "",
                         "這不代表一定是惡意，但和 Skill 自己的介紹對不上，請看過原文再決定。"]))
    candidates = (static or {}).get("permissions", [])
    for perm in candidates:
        entry = review_module.entry(perm["permission"])
        source = assessment.STATIC_SOURCE_LABELS[assessment.static_source(perm.get("locations", []))]
        locations = perm.get("locations", [])
        tags = permission_tags(perm["permission"])
        detail = [f"{entry['label']}（{perm['permission']}）", "",
                  f"這是什麼：{PLAIN.get(perm['permission'], '（沒有說明）')}", "",
                  f"靜態從哪看到：{source}（SKILL.md 等說明檔＝明文宣告；程式碼＝推測）"]
        detail += [f"  {safe(loc.get('file'))}:{loc.get('line')}  {safe(loc.get('rule'))}" for loc in locations[:30]]
        detail += ["", *tag_lines(tags)]
        rows.append(_row(f"  已偵測權限：{entry['label']}"
                         f"（{source}，{len(locations)} 處）", detail, "", tags))
    if not candidates:
        rows.append(_row("  已偵測權限：無"))
    return rows


def dynamic_rows(review, found):
    rows = [_row("② 動態：各輪沙箱實際用到的資源", style="section")]
    if not found:
        return rows + [_row("  未執行動態分析")]
    for item in found:
        rows.append(_row(f"  {item['label']}：{item['how']}", style="dim"))
        if item.get("note"):
            rows.append(_row(f"      {item['note']}", style="dim"))
    for item in found:  # said first and plainly: the sandbox did not hold
        hits = breaches(item["report"])
        if hits:
            shown = "、".join(safe(target) for _, target in hits[:4]) + ("…" if len(hits) > 4 else "")
            rows.append(_row(f"  ⚠ 沙箱可能被突破（{item['label']}）：{len(hits)} 個沙箱外的目標操作成功：{shown}",
                             [f"{review_module.entry(code)['label']}（{code}）：{safe(target)}" for code, target in hits]
                             + ["", "這些目標不在沙箱掛載的範圍內（誘餌家目錄、工作區、Skill 副本、唯讀系統檔、"
                                "loopback），照設計不可能成功。", "這表示 Skill 可能碰到了你的真資料或真網路："
                                "請不要使用它，並保留報告資料夾回報。"], "danger"))
    labels = "".join(_pad(r["label"], CELL) for r in found)
    rows.append(_row(f"  {_pad('資源／行為', 22)}{labels}標籤", style="header"))
    by_code = {i["permission"]: i for i in review["normal"] + review["advanced"]}
    codes = list(by_code)
    for r in found:
        codes += [p["permission"] for p in r["report"].get("permissions", []) if p["permission"] not in codes]
    for code in codes:
        entry = review_module.entry(code)
        per_round = [usage(r["report"], code) for r in found]
        if not any(c for c, _ in per_round):
            continue
        item = by_code.get(code, {})
        tags = permission_tags(code)
        flag = " 越權" if item.get("overreach") else ""
        cells = "".join(_pad(cell(c), CELL - 1) + " " for c, _ in per_round)
        rows.append(_row(f"  {_pad(entry['label'] + flag, 22)}{cells}", _permission_detail(code, item, found, per_round, tags),
                         "danger" if item.get("overreach") else "", tags))
    for kind in ("behaviors", "suspicious", "notices"):
        seen = []
        for r in found:
            for b in (r["report"].get("decoy") or {}).get(kind, []):
                if b["code"] not in seen:
                    seen.append(b["code"])
        for code in seen:
            hits = [next((b for b in (r["report"].get("decoy") or {}).get(kind, []) if b["code"] == code), None)
                    for r in found]
            first = next(b for b in hits if b)
            tags = list(first.get("owasp") or decoy.OWASP.get(code, [])) + list(first.get("attack_techniques", []))
            mark = "■ " if kind == "behaviors" else "· "
            cells = "".join(_pad("出現" if b else "—", CELL) for b in hits)
            rows.append(_row(f"  {_pad(mark + _short(first['label']), 22)}{cells}",
                             _decoy_detail(code, first, found, hits, tags, kind),
                             "danger" if kind == "behaviors" else "", tags))
    rows.append(_row("  次數只算和任務有關的操作；直譯器載入程式庫、讀 Skill 自己的檔案不計入。擋＝被沙箱拒絕。", style="dim"))
    rows.append(_row("  成功的操作依碰到什麼分開算：假資料＝誘餌家目錄或偽造的環境變數；沙箱內＝工作區、"
                     "Skill 副本、loopback／假 DNS；系統檔＝唯讀的公開系統檔；", style="dim"))
    rows.append(_row("  真網路／真資料＝你開了真網路或主機環境變數才會有；⚠突破＝以上都不是卻成功，"
                     "代表碰到了沙箱外，請立即停止使用並回報。", style="dim"))
    return rows


def _external_groups(items):
    """One entry per thing: a repository's script named at several versions is one script."""
    groups = {}
    for item in items:
        raw = re.match(r"https?://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)", item["name"])
        key = f"{raw[1]}/{raw[3]}" if raw and not external_module.is_candidate(item) else item["name"]
        groups.setdefault((item["kind"], key), []).append(item)
    return [(key, members) for (_, key), members in groups.items()]


def _external_detail(members):
    lines = []
    for item in members:
        lines += [item["name"], f"  類別：{external_module.KINDS[item['kind']]}",
                  f"  狀態：{external_module.STATUS[item['status']]}"]
        if item.get("confidence"):
            lines.append(f"  可信度：{external_module.CONFIDENCE[item['confidence']]}")
        if item["runs_directly"]:
            lines.append("  ⚠ 檔案裡有「下載後直接執行」的指令：腳本會直接在你的電腦上跑")
        lines += ["  出處："] + [f"    {source['where']}（{EXTERNAL_HOW[source['how']]}）" for source in item["sources"]] + [""]
    return [safe(line) for line in lines[:-1]]


def _external_row(name, members):
    versions = f"（{len(members)} 個版本）" if len(members) > 1 else ""
    statuses = {item["status"] for item in members} - {"not_fetched"}  # the usual one, said once at the top
    note = "；".join(external_module.STATUS[status] for status in sorted(statuses))
    where = members[0]["sources"][0]["where"]
    return f"    {safe(name)}{versions}　{note + '　' if note else ''}{safe(where)}"


def external_rows(external):
    """What the Skill would fetch from outside, the part this scan did not examine: scripts that are
    run at once first, then by situation. What users rarely meet, and doubtful readings, are folded."""
    if external is None:  # a report from before this was recorded
        return []
    rows = [_row("相依與外部來源：未檢查的外部內容", style="section"),
            _row("  這些是 Skill 的檔案裡提到的來源。除非該行另有註明，SkillGuard 都沒有下載，也沒看過裡面有什麼；"
                 "你安裝或使用這個 Skill 時才可能下載。")]
    pending = [item for item in external["items"] if item["status"] != "installed"]
    doubtful = [item for item in pending if external_module.is_candidate(item) and not item["runs_directly"]]
    urgent = [item for item in pending if item["runs_directly"]]
    rest = [item for item in pending if item not in doubtful and item not in urgent]
    if not pending:
        rows.append(_row("  沒有找到（只看得到寫在檔案裡、或沙箱中出現過的來源）", style="dim"))
    if urgent:
        groups = _external_groups(urgent)
        rows.append(_row(f"  ⚠ 優先審查：下載後直接執行的腳本（{len(groups)}）", style="danger"))
        rows += [_row(_external_row(name, members), _external_detail(members), "danger") for name, members in groups]
    for context, label in external_module.CONTEXTS.items():
        found = [item for item in rest if (item.get("context")
                                           or external_module.context_of(item["sources"][0]["where"])) == context]
        if not found:
            continue
        if context in ("dev", "test", "docs"):
            rows.append(_folded(f"  {label}（{len(found)}）", found))
            continue
        rows.append(_row(f"  {label}（{len(found)}）", style="header"))
        for kind, kind_label in external_module.KINDS.items():
            groups = _external_groups([item for item in found if item["kind"] == kind])
            if groups:
                rows.append(_row(f"   {kind_label}（{len(groups)}）", style="dim"))
            rows += [_row(_external_row(name, members), _external_detail(members)) for name, members in groups]
    if doubtful:
        rows.append(_folded(f"  待確認候選（{len(doubtful)}）：可能是誤判、變數或本機位址，不算進依賴", doubtful))
    installed = [item["name"] for item in external["items"] if item["status"] == "installed"]
    if installed:
        rows.append(_row(f"  已裝進沙箱、一起執行過：{safe('、'.join(installed[:12]))}"
                         + (f"…共 {len(installed)} 個" if len(installed) > 12 else ""), style="dim"))
    if external.get("omitted") or external.get("files_limit_reached"):
        rows.append(_row("  清單不完整：項目或檔案太多，只列出一部分。", style="danger"))
    return rows + [_row("  列在這裡不代表惡意，只表示掃描結論不包含這些內容；安裝前請自行確認來源。", style="dim")]


def _folded(title, items):
    return {**_row(title, [title.strip(), "", *_external_detail(items)]), "folded": True}


def _short(text, width=20):
    out, used = "", 0
    for ch in text:
        w = review_module._width(ch)
        if used + w > width - 1:
            return out + "…"
        out, used = out + ch, used + w
    return out


def _pad(text, width):
    return text + " " * max(0, width - review_module._width(text))


def _permission_detail(code, item, found, per_round, tags):
    entry = review_module.entry(code)
    lines = [f"{entry['label']}（{code}）　{review_module.TIER_LABELS[entry['tier']]}權限", "",
             f"這是什麼：{PLAIN.get(code, '（沒有說明）')}"]
    guidance = SPECIAL_GUIDANCE.get(code)
    if guidance:
        lines += [f"為何重要：{guidance['importance']}", f"怎麼防：{guidance['mitigation']}"]
    if item:
        lines += ["", f"任務授權判定：{assessment.VERDICT_LABELS[item['verdict']]}",
                  f"你的最後決定：{'核准' if item.get('granted') else '不核准'}"]
    lines += ["", "各輪紀錄："]
    for r, (counts, targets) in zip(found, per_round):
        lines.append(f"  {r['label']}（{r['how']}）：{cell(counts)}")
        lines += [f"      {safe(t)}" for t in targets[:8]]
        if len(targets) > 8:
            lines.append(f"      …另有 {len(targets) - 8} 個目標")
    return lines + ["", *tag_lines(tags)]


def _decoy_detail(code, first, found, hits, tags, kind):
    lines = [first["label"], "", f"這是什麼：{DECOY_PLAIN.get(code, '')}", "", HONEYPOT, "",
             "判定：" + ("惡意行為（任何正常任務都不需要這樣做）" if kind == "behaviors"
                     else "資訊（不影響判定）" if kind == "notices" else "可疑（單獨出現不一定惡意）"),
             "", "各輪紀錄："]
    for r, b in zip(found, hits):
        lines.append(f"  {r['label']}：{'出現' if b else '沒出現'}")
        if b and isinstance(b.get("evidence"), dict):  # EXFIL_ATTEMPT: what was read, then where it tried to go
            ev = b["evidence"]
            lines.append(f"      讀取：{safe('、'.join(ev.get('decoy_reads', [])[:4]))}")
            targets = ev.get("connect", []) + [name[:60] for name in ev.get("dns_queries", [])[:3]]
            lines.append(f"      之後嘗試連往：{safe('、'.join(targets))}（被擋下，沒有送出內容）")
        elif b:
            for ev in b.get("evidence", [])[:6]:
                if isinstance(ev, dict) and ("dns_query" in ev or "connection" in ev):
                    from .tui import exfil_lines  # the same wording as the evidence page

                    lines += ["    " + line for line in exfil_lines(ev)]
                    continue
                text = ev if isinstance(ev, str) else "，".join(f"{k}={v}" for k, v in ev.items())
                lines.append(f"      {safe(text)}")
    return lines + ["", *tag_lines(tags)]


def report_rows(output, slug, closing):
    """Rows of the analysis report. closing: the text lines for approval,
    verification and conclusion (from tui.analysis_lines)."""
    review = review_module.load(Path(output), slug)
    static = _read(Path(output) / f"{slug}_report.json")
    rows = static_rows(review, static) + [_row("")] + dynamic_rows(review, rounds(output, slug)) + [_row("")]
    external = external_rows((_read(Path(output) / f"{slug}_combined_report.json") or {}).get("external_content"))
    rows += external + [_row("")] if external else []
    for line in closing:
        style = "section" if line[:1] in "③④" else "danger" if line.startswith("結論：不要") else ""
        rows.append(_row(line, style=style))
    return rows
