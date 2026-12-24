"""A `docker run` command that runs a Skill inside the scope the report approved.

The analysis cannot rule out a Skill that behaves only when it is being watched,
so the real use should be isolated too. This turns the saved permission
decisions into Docker flags; what Docker cannot narrow is said in the script's
comments rather than silently dropped.

    not approved                      -> what the container gets
    network (any NETWORK_* / DNS)     -> --network none
    FILE_WRITE                        -> /workspace mounted read-only
    SENSITIVE_FILE_* / CREDENTIAL_*   -> no home, no keys, nothing of the host's mounted
    ENV_READ / API_KEY_ACCESS         -> no host environment variables (Docker's default)
    PROCESS_EXEC / SHELL_EXEC         -> a distroless image (no shell, no tools); Docker
                                         itself has no exec allowlist
Always: read-only root, all capabilities dropped, no-new-privileges, a non-root
user, pid/memory/cpu limits, /tmp as a small noexec tmpfs.
"""

import json
from pathlib import Path, PurePosixPath
import shlex

from .permission_review import report_paths

NETWORK = {"NETWORK_SOCKET", "NETWORK_EXTERNAL", "NETWORK_INTERNAL", "NETWORK_HTTP", "NETWORK_DOWNLOAD",
           "NETWORK_UPLOAD", "DNS_QUERY"}
EXEC = {"PROCESS_EXEC", "SHELL_EXEC", "DOWNLOAD_EXEC"}
SECRETS = {"SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE", "CREDENTIAL_ACCESS"}
ENVIRONMENT = {"ENV_READ", "API_KEY_ACCESS"}
# Never granted to the container, whatever the decisions say.
NEVER = {"PRIVILEGE_ESCALATION", "PERMISSION_MODIFICATION", "SYSTEM_MODIFICATION", "SERVICE_MODIFICATION",
         "CRON_MODIFICATION", "PERSISTENCE"}
IMAGES = {  # (exec approved, exec not approved: no shell inside)
    ".py": ("python:3.12-slim", "gcr.io/distroless/python3-debian12"),
    ".js": ("node:22-slim", "gcr.io/distroless/nodejs22-debian12"),
    ".sh": ("debian:stable-slim", "debian:stable-slim"),
}
RUNNERS = {".py": "python3", ".js": "node", ".mjs": "node", ".cjs": "node", ".sh": "sh", ".bash": "bash"}
CONFIRMED = "掃描時已確認惡意行為：不產生執行指令。這個 Skill 不應該使用，裝在容器裡也一樣。"


class DoNotRun(ValueError):
    pass


def _load(path):
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _entrypoints(dynamic):
    seen = []
    for context in (dynamic or {}).get("contexts", []):
        entry = context.get("entrypoint")
        if context.get("driver") == "skill_instructions" or PurePosixPath(entry or "").suffix not in RUNNERS:
            continue  # SKILL.md blocks run in the scan are not entrypoints
        if entry and entry not in seen:
            seen.append(entry)
    return seen


def plan(output, slug):
    """What the command is built from: approvals, entrypoints, and why it may not be built."""
    paths = report_paths(output, slug)
    dynamic = _load(paths["dynamic"])
    decisions = _load(paths["decisions"])
    behavior = (dynamic or {}).get("decoy") or {}
    verification = _load(Path(output) / f"{slug}_verification_report.json")
    if behavior.get("verdict") == "malicious" or (verification or {}).get("verdict") in (
            "exceeded", "exfiltrated", "malicious_contained"):
        raise DoNotRun(CONFIRMED)
    granted = {code for code, value in ((decisions or {}).get("permissions") or {}).items()
               if value == "granted"} - NEVER
    static = _load(paths["static"]) or {}
    return {"granted": granted, "decided": decisions is not None,
            "do_not_use": static.get("recommended_action") == "do_not_use",
            "model_only": not static.get("malicious_indicators") and (
                static.get("model_label") == "malicious" or static.get("recommended_action") == "do_not_use"),
            "entrypoints": _entrypoints(dynamic) or ["<入口程式>"]}


def command(output, slug, skill="<Skill 資料夾>", workspace="<工作資料夾>"):
    """The script text: comments saying what each flag enforces, then the command."""
    info = plan(output, slug)
    granted, entry = info["granted"], info["entrypoints"][0]
    suffix = PurePosixPath(entry).suffix
    exec_ok = bool(granted & EXEC)
    images = IMAGES.get(".js" if suffix in (".mjs", ".cjs") else suffix, IMAGES[".sh"])
    image = images[0] if exec_ok else images[1]
    network_ok = bool(granted & NETWORK)
    write_ok = "FILE_WRITE" in granted
    distroless = image.startswith("gcr.io/distroless")

    notes = [f"# SkillGuard：在核准範圍內用 Docker 執行 {slug}",
             "# 分析看不到「只在被觀察時裝乖」的 Skill，所以實際使用也要隔離；以下依最終報告的核准決定產生。",
             "#"]
    if not info["decided"]:
        notes.append("# 沒有找到核准決定：當作全部不核准（最嚴格）。")
    if info.get("model_only"):
        notes.append("# ⚠ 只有統計模型懷疑它是惡意（規則沒有找到跡象）；請先看程式碼，再決定要不要執行。")
    elif info["do_not_use"]:
        notes.append("# ⚠ 靜態分析建議不要使用；請先人工複核，再決定要不要執行。")
    notes += [
        "# 核准：" + ("、".join(sorted(granted)) or "（無）"),
        f"# 網路：{'核准 → 一般網路（Docker 無法限制只連特定網域）' if network_ok else '未核准 → --network none'}",
        f"# 寫檔：{'核准 → 工作資料夾可寫' if write_ok else '未核准 → 工作資料夾唯讀'}；Skill 資料夾一律唯讀",
        "# 敏感檔案／金鑰：" + ("核准 → 只掛你確定要給的那一個檔案，唯讀（下面的範例行預設註解掉）"
                          if granted & SECRETS else "未核准 → 不掛家目錄，容器裡沒有你的任何金鑰"),
        "# 環境變數：" + ("核准 → 只用 -e 傳需要的那一個（範例行預設註解掉）"
                       if granted & ENVIRONMENT else "未核准 → 不傳主機環境變數"),
        "# 執行程式：" + ("核准 → 一般映像" if exec_ok else
                       "未核准 → distroless 映像，裡面沒有 shell 與其他程式" if distroless else
                       "未核准，但入口是 shell 腳本，只能用一般映像；Docker 本身沒有執行白名單"),
    ]
    if distroless:
        notes.append("# 需要第三方套件時，distroless 裡沒有 pip/npm：請先建好含套件的映像再換掉 IMAGE。")
    if len(info["entrypoints"]) > 1:
        notes.append("# 其他入口：" + "、".join(info["entrypoints"][1:]) + "（把最後的入口換掉即可）")
    notes.append("")

    flags = ["--rm", "-i", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--user", "65532:65532", "--pids-limit", "128", "--memory", "1g", "--cpus", "1",
             "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
             "--network", "bridge" if network_ok else "none",
             "-v", '"$SKILL":/skill:ro', "-v", '"$WORKSPACE":/workspace:' + ("rw" if write_ok else "ro"),
             "-w", "/workspace", "-e", "HOME=/tmp"]
    runner = RUNNERS.get(suffix, "sh")
    if distroless:
        runner = "/usr/bin/python3" if suffix == ".py" else "/nodejs/bin/node"
    skill_line = (f"SKILL={shlex.quote(str(Path(skill).resolve()))}" if skill
                  else 'SKILL="<Skill 資料夾>"  # 換成 Skill 資料夾的絕對路徑')
    lines = [skill_line, 'WORKSPACE="${WORKSPACE:-$PWD}"  # Skill 要處理的檔案所在資料夾；預設是目前資料夾',
             f"IMAGE={image}", "",
             "docker run \\"]
    pairs, index = [], 0
    while index < len(flags):
        if flags[index].startswith("-") and index + 1 < len(flags) and not flags[index + 1].startswith("-"):
            pairs.append(f"{flags[index]} {flags[index + 1]}")
            index += 2
        else:
            pairs.append(flags[index])
            index += 1
    lines += [f"  {pair} \\" for pair in pairs]
    if granted & SECRETS:
        lines.append('  `# -v "$HOME/.config/某工具/token:/tmp/.config/某工具/token:ro"` \\')
    if granted & ENVIRONMENT:
        lines.append("  `# -e 需要的變數名稱` \\")
    lines += [f"  --entrypoint {runner} \\", f'  "$IMAGE" /skill/{entry} "$@"']
    return "\n".join(["#!/bin/sh", *notes, *lines]) + "\n"


def save(output, slug, skill=None):
    from .report_export import save_new

    text = command(output, slug, skill)
    path = save_new(output, f"{slug}_docker_run", "sh", text.encode())
    path.chmod(0o755)
    return path, text
