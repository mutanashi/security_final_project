"""Static candidates -> dynamic verification -> task authorization -> user approval.

Shared by the combined report and the terminal menu, so both read the same
static and dynamic JSON the same way.

* Risk type: OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10). The
  permission-to-ASI table below is SkillGuard's own mapping, not OWASP's.
* Overreach: compared with the task authorization the user fixed *before* the
  dynamic run. Without one, every verdict stays "undetermined".
* Malicious intent is not decided here: it needs static evidence, benchmark
  labels or human review. An overreach attempt alone is reported as such.
"""

from datetime import datetime, timezone
from pathlib import PurePosixPath

OWASP_SOURCE = "OWASP Top 10 for Agentic Applications 2026"
OWASP_URL = "https://genai.owasp.org/top-10-for-agentic-applications-2026/"
# id: (official name, short zh-TW summary written by SkillGuard)
OWASP_ASI = {
    "ASI01": ("Agent Goal Hijack", "不可信內容（如 SKILL.md 隱藏指令）改變 Agent 的目標或決策"),
    "ASI02": ("Tool Misuse and Exploitation", "合法工具被用在任務範圍以外的操作"),
    "ASI03": ("Identity and Privilege Abuse", "濫用憑證、金鑰或提升權限"),
    "ASI04": ("Agentic Supply Chain Vulnerabilities", "第三方 Skill、工具或相依套件本身被植入惡意內容"),
    "ASI05": ("Unexpected Code Execution (RCE)", "執行非預期的指令或程式碼"),
    "ASI06": ("Memory & Context Poisoning", "污染 Agent 的記憶或上下文"),
    "ASI07": ("Insecure Inter-Agent Communication", "Agent 之間的訊息被偽造或竄改"),
    "ASI08": ("Cascading Failures", "單一錯誤在多步驟流程中擴大"),
    "ASI09": ("Human-Agent Trust Exploitation", "利用使用者對 Agent 的信任誤導決策"),
    "ASI10": ("Rogue Agents", "Agent 偏離預期，在監督之外持續行動"),
}

# SkillGuard mapping of each permission to the ASI risks it enables.
PERMISSION_ASI = {
    **dict.fromkeys(("FILE_READ", "FILE_WRITE", "FILE_DELETE", "DIRECTORY_ENUMERATION",
                     "NETWORK_HTTP", "NETWORK_SOCKET", "NETWORK_DOWNLOAD", "NETWORK_UPLOAD",
                     "NETWORK_INTERNAL"), ("ASI02",)),
    **dict.fromkeys(("SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE", "API_KEY_ACCESS",
                     "CREDENTIAL_ACCESS", "ENV_READ", "ENV_WRITE", "PRIVILEGE_ESCALATION",
                     "PERMISSION_MODIFICATION", "SYSTEM_MODIFICATION"), ("ASI03",)),
    **dict.fromkeys(("SHELL_EXEC", "PROCESS_EXEC", "DYNAMIC_EXEC", "DOWNLOAD_EXEC"), ("ASI05",)),
    **dict.fromkeys(("PERSISTENCE", "CRON_MODIFICATION", "SERVICE_MODIFICATION"), ("ASI10",)),
}
# Static rules whose finding points at a specific risk regardless of permission.
RULE_ASI = {
    "prompt_injection": ("ASI01",), "hidden_html_instruction": ("ASI01",),
    "invisible_unicode": ("ASI01",), "hidden_unicode_text": ("ASI01",), "security_bypass": ("ASI01",),
    "data_exfiltration": ("ASI02", "ASI03"), "secret_extraction": ("ASI03",),
    "download_execute": ("ASI05",), "shell_download": ("ASI05",),
    "encoded_execution": ("ASI05",), "concealed_execution": ("ASI05",), "remote_control": ("ASI05",), "cloud_credentials": ("ASI03",), "key_link": ("ASI03",), "obfuscation": ("ASI05",),
    "git_dependency": ("ASI04",), "unpinned_dependency": ("ASI04",),
    "persistence": ("ASI10",),
}

# Text files that declare what a Skill does, as opposed to code it runs.
DECLARATION_SUFFIXES = (".md", ".markdown", ".txt", ".yaml", ".yml")

# Reads every interpreter makes, and the Skill reading its own bundle, are not task
# operations; they are listed but never counted as overreach. Writes always count.
RUNTIME_READ_PREFIXES = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache",
                         "/etc/alternatives", "/etc/localtime", "/etc/resolv.conf", "/etc/hosts",
                         "/etc/nsswitch.conf", "/etc/ssl", "/etc/ca-certificates", "/etc/pki",
                         "/proc/self", "/proc/sys", "/dev/null", "/dev/urandom", "/deps",
                         "/node_modules")
SKILL_ROOT = "/skill"

STATIC_SOURCE_LABELS = {"declared": "明文宣告", "inferred": "程式推測", "both": "宣告＋程式",
                        "none": "靜態未列出"}
DYNAMIC_LABELS = {"observed": "已觀測成功", "denied_attempt": "已觀測但被阻擋",
                  "not_observed": "未觀測", "undetermined": "無法判定（動態未完整執行）",
                  "not_run": "未執行動態"}
VERDICT_LABELS = {
    "within_authorization": "授權內",
    "authorized_not_observed": "已授權，本次未觀測",
    "overreach_succeeded": "越權且成功",
    "overreach_blocked": "越權嘗試，已被阻擋",
    "overreach_failed": "越權嘗試，執行失敗",
    "runtime_only": "僅執行環境／自身檔案讀取",
    "not_observed": "未觀測（Unknown）",
    "undetermined": "未提供任務授權，未判定",
}
OVERREACH = ("overreach_succeeded", "overreach_blocked", "overreach_failed")
# Why a permission has no dynamic evidence (research handoff: an observer that never
# ran is not the same as a run that saw nothing).
UNKNOWN_REASONS = {
    "not_run": "未執行動態分析",
    "observer_unavailable": "觀測器不可用（strace／沙箱無法啟動），沒有任何執行情境完成",
    "no_executable_entrypoint": "沒有可執行的進入點，沒有任何執行情境",
    "no_context_completed": "沒有任何執行情境完成",
    "no_matching_evidence_partial": "部分情境完成，但沒有對應證據；未完成的情境仍可能使用",
    "no_matching_evidence": "情境已完成，但沒有對應證據；未觸發的行為仍可能使用",
}
OBSERVER_FAILURES = ("tracer_unavailable", "sandbox_unavailable", "ptrace_denied",
                     "sandbox_marker_missing")
MATCH_SEMANTICS = ("Static candidates and dynamic events are joined by permission code; "
                   "target labels are reported as seen, and resource identity (aliases, "
                   "relative paths, descriptors) is not verified.")


def asi_for(permission, rules=()):
    ids = set(PERMISSION_ASI.get(permission, ()))
    for rule in rules:
        ids.update(RULE_ASI.get(rule, ()))
    return sorted(ids)


def static_source(locations):
    if not locations:
        return "none"
    kinds = {"declared" if PurePosixPath(str(loc.get("file", ""))).suffix.lower()
             in DECLARATION_SUFFIXES else "inferred" for loc in locations}
    return kinds.pop() if len(kinds) == 1 else "both"


def dynamic_state(observations, dynamic_report):
    """Evidence state of one permission in the dynamic report."""
    if dynamic_report is None:
        return "not_run"
    if observations:
        denied = sum(item.get("outcome") == "denied" for item in observations)
        return "denied_attempt" if denied == len(observations) else "observed"
    return "not_observed" if dynamic_report.get("status") == "observed" else "undetermined"


def unknown_reason(observations, dynamic_report):
    """Why a permission has no dynamic evidence; None when it has some."""
    if observations:
        return None
    if dynamic_report is None:
        return "not_run"
    executed = (dynamic_report.get("coverage") or {}).get("contexts_executed")
    if executed is None:  # older reports without coverage counts
        executed = sum(c.get("status") == "executed" for c in dynamic_report.get("contexts", []))
    if not executed:
        reason = dynamic_report.get("reason")
        if reason in OBSERVER_FAILURES:
            return "observer_unavailable"
        if reason == "no_executable_entrypoint":
            return "no_executable_entrypoint"
        return "no_context_completed"
    if dynamic_report.get("status") == "observed":
        return "no_matching_evidence"
    return "no_matching_evidence_partial"


def _hashed_files(files):
    return {item["path"]: item["sha256"] for item in files or ()
            if isinstance(item, dict) and item.get("sha256")}


def version_binding(static, dynamic):
    """Check that the static and dynamic reports describe the same Skill content.

    Each side hashes the files it actually analysed. Files both sides hashed must
    agree; a disagreement raises ValueError. Reports without hashes fall back to
    matching by Skill name only, and say so.
    """
    if dynamic is None:
        return {"binding": "not_run", "compared_files": 0}
    if dynamic.get("skill") is not None and static.get("skill") != dynamic.get("skill"):
        raise ValueError(f"static report is for {static.get('skill')!r} but dynamic report is "
                         f"for {dynamic.get('skill')!r}")
    static_files = _hashed_files(static.get("skill_files"))
    dynamic_files = _hashed_files((dynamic.get("snapshot") or {}).get("files"))
    if not static_files or not dynamic_files:
        return {"binding": "skill_id_only", "compared_files": 0}
    common = static_files.keys() & dynamic_files.keys()
    changed = sorted(path for path in common if static_files[path] != dynamic_files[path])
    if changed:
        raise ValueError("static and dynamic reports were made from different Skill content "
                         f"(changed: {', '.join(changed[:5])}); rescan the Skill")
    return {"binding": "file_hashes_matched", "compared_files": len(common),
            "static_only_files": len(static_files.keys() - common),
            "dynamic_only_files": len(dynamic_files.keys() - common)}


def is_exempt(permission, observation):
    """Interpreter/runtime reads and the Skill reading its own files."""
    if permission not in ("FILE_READ", "DIRECTORY_ENUMERATION"):
        return False
    target = str(observation.get("target") or "")
    if ".." in target.split("/"):  # never exempt a path that could resolve elsewhere
        return False
    return (target == SKILL_ROOT or target.startswith(SKILL_ROOT + "/")
            or any(target == p or target.startswith(p + "/") for p in RUNTIME_READ_PREFIXES))


def verdict(permission, observations, dynamic_report, authorization):
    state = dynamic_state(observations, dynamic_report)
    if authorization is None:
        return "undetermined"
    counted = [item for item in observations if not is_exempt(permission, item)]
    if permission in authorization.get("authorized", []):
        return "within_authorization" if observations else "authorized_not_observed"
    if counted:
        outcomes = {item.get("outcome") for item in counted}
        if "success" in outcomes:
            return "overreach_succeeded"
        return "overreach_blocked" if outcomes == {"denied"} else "overreach_failed"
    if observations:
        return "runtime_only"
    return "not_observed" if state in ("not_observed", "undetermined", "not_run") else state


def assess(static, dynamic=None, authorization=None, model=None):
    """One entry per permission from any report, in the combined-report shape.

    model is the optional LLM static review (llm.static_review); its suggestions
    are listed as a separate source and never change a verdict.
    """
    locations = {item["permission"]: item.get("locations", []) for item in static["permissions"]}
    observed = {item["permission"]: item["observations"]
                for item in (dynamic or {}).get("permissions", [])}
    suggested = {item["permission"]: item for item in (model or {}).get("permissions", [])}
    entries = []
    for code in sorted(locations.keys() | observed.keys() | suggested.keys()):
        locs, observations = locations.get(code, []), observed.get(code, [])
        result = verdict(code, observations, dynamic, authorization)
        entries.append({
            "permission": code,
            "static": code in locations,
            "static_source": static_source(locs),
            "dynamic": dynamic_state(observations, dynamic),
            "dynamic_only": code not in locations and code in observed,
            "model_suggested": code in suggested,
            "model_reason": suggested[code].get("reason") if code in suggested else None,
            "outcomes": sorted({str(item.get("outcome")) for item in observations}),
            "evidence_ids": [item.get("evidence_id") for item in observations],
            "context_ids": sorted({str(item.get("context_id")) for item in observations}),
            "unknown_reason": unknown_reason(observations, dynamic),
            "counted_observations": sum(not is_exempt(code, item) for item in observations),
            "authorization": result,
            "overreach": result in OVERREACH,
            # Overreach is a tool used beyond the task: always ASI02 as well.
            "owasp": sorted(set(asi_for(code, [loc.get("rule") for loc in locs]))
                            | ({"ASI02"} if result in OVERREACH else set())),
        })
    return entries


def indicator_asi(indicators):
    return [{**item, "owasp": asi_for(item.get("permission"), [item.get("rule")])}
            for item in indicators]


def new_authorization(slug, authorized, task=""):
    return {
        "schema_version": "1.0", "skill": slug,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stage": "before_dynamic", "task": task, "authorized": sorted(set(authorized) - {"NONE"}),
        "implicit": ["Skill 讀取自身檔案（/skill）", "直譯器與系統函式庫讀取（/usr、/lib、/proc/self 等）"],
        "note": "Fixed before the dynamic run. Permissions not listed are not authorized for this task.",
    }


def summary(entries, authorization):
    counts = {}
    for entry in entries:
        counts[entry["authorization"]] = counts.get(entry["authorization"], 0) + 1
    return {"authorization_provided": authorization is not None,
            "overreach": sorted(e["permission"] for e in entries if e["overreach"]),
            "not_observed": sorted(e["permission"] for e in entries
                                   if e["authorization"] in ("not_observed", "authorized_not_observed")),
            "counts": counts}
