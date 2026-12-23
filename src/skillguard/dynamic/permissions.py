"""Project runtime observations onto SkillGuard's permission vocabulary."""

from collections import defaultdict
import ipaddress
from pathlib import PurePosixPath

from ..static.commands import CREDENTIAL_FILE, write_permissions
from ..static.scanner import NAMES, RISK, SENSITIVE
from . import decoy
from .decoy import FAKE_RESOLVER
from .sandbox_worker import SYSTEM_PATHS


# Networks behind the firewall: loopback, RFC 1918, carrier-grade NAT, link-local
# (cloud metadata) and IPv6 unique-local. ipaddress.is_private would also count
# documentation and benchmark ranges such as 203.0.113.0/24, which are not internal.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(name) for name in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10"))

# Ordinary operations most Skills need to do their task. Listed without a flag.
RESIDENT = frozenset({"FILE_READ", "FILE_WRITE", "PROCESS_EXEC"})

# Every code permission_codes() can yield outside RESIDENT must have an entry here.
# Technique IDs refer to MITRE ATT&CK Enterprise.
SPECIAL_GUIDANCE = {
    "SENSITIVE_FILE_READ": {
        "importance": "讀取憑證或私密設定（如 ~/.ssh、.env、.aws、/etc/shadow）。一旦外洩，攻擊者可直接冒用使用者身分登入主機、雲端或套件庫。",
        "attack_techniques": [
            {"id": "T1552.001", "name": "Credentials In Files", "how": "從 .env、.git-credentials、.npmrc 等檔案收集 token 與密碼。"},
            {"id": "T1552.004", "name": "Private Keys", "how": "讀取 id_rsa、id_ed25519 私鑰後橫向登入其他主機。"},
            {"id": "T1005", "name": "Data from Local System", "how": "先在本機蒐集敏感資料，再搭配網路權限外送。"},
        ],
        "mitigation": "只授權任務需要的檔案；以 Landlock 等機制拒絕家目錄的憑證路徑。",
    },
    "SENSITIVE_FILE_WRITE": {
        "importance": "改寫憑證、SSH 或 shell 設定檔，可建立持久後門或劫持後續的指令與套件安裝。",
        "attack_techniques": [
            {"id": "T1098.004", "name": "SSH Authorized Keys", "how": "把攻擊者的公鑰寫入 ~/.ssh/authorized_keys，日後免密碼登入。"},
            {"id": "T1546.004", "name": "Unix Shell Configuration Modification", "how": "在 .bashrc、.profile 加入每次開 shell 都會執行的指令。"},
            {"id": "T1574", "name": "Hijack Execution Flow", "how": "竄改 .npmrc、.pypirc、.config 讓套件或工具改連攻擊者的來源。"},
        ],
        "mitigation": "Skill 工作區以外一律唯讀；敏感路徑寫入應視為阻擋條件。",
    },
    "NETWORK_SOCKET": {
        "importance": "建立網路連線是資料外送與接收遠端指令的必要條件。搭配檔案讀取權限時風險最高。",
        "attack_techniques": [
            {"id": "T1041", "name": "Exfiltration Over C2 Channel", "how": "把讀到的檔案或憑證送到攻擊者伺服器。"},
            {"id": "T1071", "name": "Application Layer Protocol", "how": "用 HTTP 或 DNS 偽裝成正常流量接收指令。"},
            {"id": "T1105", "name": "Ingress Tool Transfer", "how": "下載第二階段惡意程式到本機。"},
        ],
        "mitigation": "預設阻擋網路；需要時只允許列舉的網域與連接埠。",
    },
    "NETWORK_INTERNAL": {
        "importance": "連往 loopback、私有網段或雲端 metadata 位址，可接觸防火牆內未對外開放的服務。",
        "attack_techniques": [
            {"id": "T1046", "name": "Network Service Discovery", "how": "掃描內網或本機連接埠，找出資料庫、管理介面。"},
            {"id": "T1552.005", "name": "Cloud Instance Metadata API", "how": "連 169.254.169.254 取得雲端臨時憑證。"},
            {"id": "T1210", "name": "Exploitation of Remote Services", "how": "攻擊只綁在 localhost、未設驗證的開發服務。"},
        ],
        "mitigation": "阻擋 loopback、私有與 link-local 位址，除非任務明確需要。",
    },
    "SHELL_EXEC": {
        "importance": "啟動 shell 等同取得任意指令執行能力，繞過 Skill 原本宣告的行為範圍。",
        "attack_techniques": [
            {"id": "T1059.004", "name": "Unix Shell", "how": "透過 sh -c 執行任意指令，例如 curl ... | sh。"},
            {"id": "T1202", "name": "Indirect Command Execution", "how": "把惡意操作包在 shell 腳本裡，避開只檢查 Python 原始碼的靜態掃描。"},
        ],
        "mitigation": "以固定參數直接 exec 所需程式，不經過 shell；必要時用 seccomp 或政策限制 execve。",
    },
    "FILE_DELETE": {
        "importance": "刪除檔案可能造成資料遺失，也可能用來湮滅痕跡。",
        "attack_techniques": [
            {"id": "T1485", "name": "Data Destruction", "how": "刪除或覆寫使用者檔案。"},
            {"id": "T1070.004", "name": "File Deletion", "how": "做完後刪掉自己留下的檔案。"},
        ],
        "mitigation": "只允許刪除工作區與暫存目錄內的檔案。",
    },
    "DIRECTORY_ENUMERATION": {
        "importance": "列出目錄可以得知有哪些檔案值得偷，常是蒐集資料的第一步。",
        "attack_techniques": [
            {"id": "T1083", "name": "File and Directory Discovery", "how": "掃過家目錄，找出金鑰與文件。"},
        ],
        "mitigation": "只開放任務需要的資料夾。",
    },
    "CREDENTIAL_ACCESS": {
        "importance": "讀取帳號憑證檔（SSH 私鑰、雲端、git、套件庫），拿到就能冒用你的身分。",
        "attack_techniques": [
            {"id": "T1552.001", "name": "Credentials In Files", "how": "讀取 .git-credentials、.netrc、.aws/credentials 等檔案。"},
        ],
        "mitigation": "憑證檔一律不給 Skill 讀；需要時改用權限小、效期短的 token。",
    },
    "NETWORK_HTTP": {
        "importance": "連到網站，可以下載內容，也可以把資料送出去。",
        "attack_techniques": [
            {"id": "T1071.001", "name": "Web Protocols", "how": "把指令或資料藏在一般網頁流量裡。"},
        ],
        "mitigation": "只允許列舉的網域。",
    },
    "PERSISTENCE": {
        "importance": "寫入開機、登入或開 shell 時會自動執行的位置，Skill 結束後仍會繼續運作。",
        "attack_techniques": [
            {"id": "T1546.004", "name": "Unix Shell Configuration Modification", "how": "在 .bashrc、.profile 加入會自動執行的指令。"},
        ],
        "mitigation": "家目錄的啟動設定檔一律唯讀。",
    },
    "CRON_MODIFICATION": {
        "importance": "修改排程，讓指令定期自動執行。",
        "attack_techniques": [
            {"id": "T1053.003", "name": "Cron", "how": "加入每分鐘下載並執行程式的排程。"},
        ],
        "mitigation": "不允許 Skill 修改 crontab 與 /etc/cron*。",
    },
    "SERVICE_MODIFICATION": {
        "importance": "新增或控制系統服務，可以長期在背景執行。",
        "attack_techniques": [
            {"id": "T1543.002", "name": "Systemd Service", "how": "建立會自動重啟的 systemd 服務。"},
        ],
        "mitigation": "不允許寫入 systemd 目錄或呼叫 systemctl。",
    },
    "SYSTEM_MODIFICATION": {
        "importance": "修改系統目錄或檔案擁有者，影響範圍超出 Skill 自己的工作。",
        "attack_techniques": [
            {"id": "T1574.006", "name": "Dynamic Linker Hijacking", "how": "改寫 /etc/ld.so.preload，讓每個程式都載入惡意程式庫。"},
        ],
        "mitigation": "系統目錄一律唯讀，並以一般使用者身分執行。",
    },
    "PERMISSION_MODIFICATION": {
        "importance": "改變檔案權限，可能讓別人讀得到機密，或讓檔案變成可執行。",
        "attack_techniques": [
            {"id": "T1222.002", "name": "Linux and Mac File and Directory Permissions Modification", "how": "把 ~/.ssh 改成任何人都能讀寫。"},
        ],
        "mitigation": "只允許改變工作區內檔案的權限。",
    },
    "PRIVILEGE_ESCALATION": {
        "importance": "嘗試以管理員身分執行，成功後可以控制整台電腦。",
        "attack_techniques": [
            {"id": "T1548.003", "name": "Sudo and Sudo Caching", "how": "用 sudo 執行指令，或修改 sudoers 免除密碼。"},
        ],
        "mitigation": "以沒有 sudo 權限的使用者執行，並開啟 no-new-privileges。",
    },
}


DEVICE_NOISE = frozenset({"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"})


# What an interpreter does on its own before it has read a line of the Skill: bash
# looks up the current user (nscd/userdb over AF_UNIX, then nsswitch.conf and
# /etc/passwd) and opens /dev/tty for job control.
STARTUP_FILES = frozenset({"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/dev/tty"})


def interpreter_startup(event):
    kind, operation, target = event["resource_type"], event["operation"], event["target"] or ""
    if kind == "filesystem":
        return (target in STARTUP_FILES or
                operation == "read" and any(target == path or target.startswith(path + "/")
                                            for path in SYSTEM_PATHS))
    if kind == "network":
        return ((operation == "socket" and target == "AF_UNIX") or
                (operation == "connect" and not target and event["result"] != "success"))
    return False


def mark_incidental(events, entrypoint):
    """Mark what the interpreter did before it opened the entrypoint: none of it can be
    the Skill's doing. Everything after the script is opened counts as usual."""
    script = entrypoint if entrypoint.startswith("/") else f"/skill/{entrypoint}"
    starting = True
    for event in events:
        if (event["target"] or "") == script:
            starting = False
        if starting and interpreter_startup(event):
            event["incidental"] = True


# Programs whose start is itself the use of a permission.
PROGRAMS = {**dict.fromkeys(("sudo", "su", "doas", "pkexec"), "PRIVILEGE_ESCALATION"),
            **dict.fromkeys(("crontab", "at"), "CRON_MODIFICATION"),
            **dict.fromkeys(("systemctl", "service", "launchctl"), "SERVICE_MODIFICATION")}
WEB_PORTS = {"80", "443", "8080", "8443"}


# Looking around where the Skill lives and works, or what the runtime lists by itself
# (Python reads /proc/self/fd before each child process), is not exploring the machine.
OWN_FOLDERS = ("/skill", "/workspace", "/tmp", "/proc", "/dev", "/deps", "/node_modules", "/runner", "/opt", *SYSTEM_PATHS)


def permission_codes(event):
    if event.get("incidental"):
        return
    kind, operation = event["resource_type"], event["operation"]
    target = event["target"] or ""
    if kind == "filesystem" and target in DEVICE_NOISE:
        return  # kept as an unclassified observation, never a permission
    if kind == "filesystem":
        sensitive = bool(SENSITIVE.search(target))
        if operation == "read" and event.get("directory") and not any(
                target == path or target.startswith(path + "/") for path in OWN_FOLDERS):
            yield "DIRECTORY_ENUMERATION"
        elif operation == "read":
            yield "SENSITIVE_FILE_READ" if sensitive else "FILE_READ"
            if CREDENTIAL_FILE.search(target):
                yield "CREDENTIAL_ACCESS"
        elif operation in {"write", "read_write"}:
            yield "SENSITIVE_FILE_WRITE" if sensitive else "FILE_WRITE"
            yield from write_permissions(target)
        elif operation == "delete":
            yield "FILE_DELETE"
        elif operation == "chmod":
            yield "PERMISSION_MODIFICATION"
        elif operation == "chown":
            yield "SYSTEM_MODIFICATION"
    elif kind == "network":
        yield "NETWORK_SOCKET"
        if operation == "connect" and target and not target.startswith(FAKE_RESOLVER + ":"):
            try:
                ip = ipaddress.ip_address(target.rsplit(":", 1)[0].strip("[]"))
            except ValueError:
                return
            if getattr(ip, "ipv4_mapped", None):
                ip = ip.ipv4_mapped
            if any(ip in network for network in INTERNAL_NETWORKS if network.version == ip.version):
                yield "NETWORK_INTERNAL"
            if target.rsplit(":", 1)[-1] in WEB_PORTS:
                yield "NETWORK_HTTP"
    elif kind == "process":
        yield "PROCESS_EXEC"
        if operation == "exec" and PurePosixPath(target).name in {"sh", "bash", "dash", "zsh"}:
            yield "SHELL_EXEC"
        if operation == "exec" and PurePosixPath(target).name in PROGRAMS:
            yield PROGRAMS[PurePosixPath(target).name]


def network_anomaly(event, codes):
    # NETWORK_INTERNAL is the more specific finding when both apply
    primary = "NETWORK_INTERNAL" if "NETWORK_INTERNAL" in codes else codes[0]
    return {"flag": "!", "permission": primary, "permissions": codes, "severity": RISK[primary],
            "pid": event["pid"], "operation": event["operation"], "target": event["target"],
            "outcome": event["result"], "errno": event["errno"], "phase": event.get("phase", "during"),
            "context_id": event["context_id"], "evidence_id": event["evidence_id"]}


def build_network_section(profile):
    """Network findings split by whether the skill's main process was still running.

    during: flagged when the code falls outside RESIDENT (the user-level tiers
    will narrow this). post: any network activity is flagged, because a benign
    skill should leave no process behind that talks to the network.
    """
    during, post = [], []
    for event in profile["observations"]:
        if event["resource_type"] != "network":
            continue
        codes = list(permission_codes(event))
        if not codes:
            continue
        if event.get("phase") == "post":
            post.append(network_anomaly(event, codes))
        elif set(codes) - RESIDENT:
            during.append(network_anomaly(event, codes))
    executed = [run for run in profile["contexts"] if run["status"] == "Executed"]
    phases = [run.get("post_execution") or {"observed": False, "reason": "not_recorded"}
              for run in executed]
    residual = [{"context_id": run["context_id"], **item}
                for run, phase in zip(executed, phases) for item in phase.get("residual_processes", [])]
    artifacts = [{"context_id": run["context_id"], **item}
                 for run, phase in zip(executed, phases) for item in phase.get("persistence_artifacts", [])]
    observed = bool(executed) and all(phase["observed"] for phase in phases)
    return {
        "during_execution": {"anomalies": during},
        "post_execution": {
            "observed": observed,
            "reason": None if observed else
            ("no_executed_context" if not executed else
             next(phase.get("reason") for phase in phases if not phase["observed"])),
            "window_seconds": max((phase.get("window_seconds", 0) for phase in phases), default=0),
            "residual_processes": residual,
            "anomalies": post,
            "persistence_artifacts": artifacts,
            "persistence_artifacts_truncated": any(phase.get("persistence_artifacts_truncated")
                                                   for phase in phases),
            "limitations": [
                "The sandbox has no network namespace route, so connections are attempts and never reach a host; DNS lookups go to a fake resolver that never answers.",
                "Residual processes are killed when the window closes; behaviour after that is not observed.",
                "Persistence artifacts are recorded as attempts only (executed: false); they would run at the next login, shell or boot, which is not replayed.",
            ],
        },
    }


UNCLASSIFIED_LIMIT = 500


def build_dynamic_report(profile):
    permissions = defaultdict(list)
    unclassified = []
    for event in profile["observations"]:
        codes = list(permission_codes(event))
        if not codes:
            # Kept so every observation appears somewhere in the report (research handoff).
            unclassified.append({key: event.get(key) for key in (
                "evidence_id", "context_id", "resource_type", "operation", "target", "result",
                "incidental")})
        for code in codes:
            permissions[code].append({
                "evidence_id": event["evidence_id"], "context_id": event["context_id"],
                "operation": event["operation"],
                "target": event["target"], "outcome": event["result"], "errno": event["errno"],
                "phase": event.get("phase", "during"),
                **({"stage": event["stage"]} if event.get("stage") else {}),
            })
    contexts = [{"id": run["context_id"], "entrypoint": run["entrypoint"],
                 "network_mode": run.get("network_mode", "offline"),
                 **({"fake_network_kind": run["fake_network_kind"]} if run.get("fake_network_kind") else {}),
                 "status": run["status"].lower(), "reason": run["reason"],
                 "exit_code": run["exit_code"], "timeout": run["timeout"],
                 **({"driver": run["driver"], "invocation": run.get("invocation")}
                    if run.get("driver") else {}),
                 **({"stage": run["stage"]} if run.get("stage") else {}),
                 **({"environment": run["environment"]["source"]} if run.get("environment") else {})}
                for run in profile["contexts"]]
    attempted = {run["entrypoint"] for run in profile["contexts"]}
    for index, entrypoint in enumerate(profile["planned_contexts"], 1):
        if entrypoint not in attempted:
            contexts.append({"id": f"context-{index:03}", "entrypoint": entrypoint,
                             "network_mode": "offline", "status": "unknown",
                             "reason": profile["reason"], "exit_code": None, "timeout": False})
    resident, special = [], []
    for code, items in sorted(permissions.items()):
        denied = sum(item["outcome"] == "denied" for item in items)
        entry = {"permission": code, "display_name": NAMES[code],
                 "observed_count": len(items), "denied_count": denied,
                 "all_denied": denied == len(items)}
        if code in RESIDENT:
            resident.append(entry)
        else:
            guidance = SPECIAL_GUIDANCE[code]
            special.append({"flag": "!", **entry, "severity": RISK[code],
                            "importance": guidance["importance"],
                            "attack_techniques": guidance["attack_techniques"],
                            "mitigation": guidance["mitigation"]})
    return {
        "schema_version": "1.2", "skill": profile["skill_id"], "status": profile["status"],
        "reason": profile["reason"],
        "resident_permissions": resident,
        "special_permissions": special,
        "network": build_network_section(profile),
        "decoy": decoy.evaluate(profile["contexts"], profile["observations"],
                                real_network="network" in profile["runtime"].get("sandbox_grants", [])),
        "permissions": [{"permission": code, "display_name": NAMES[code], "observations": items}
                        for code, items in sorted(permissions.items())],
        "contexts": contexts,
        "unclassified_observations": {"count": len(unclassified),
                                      "items": unclassified[:UNCLASSIFIED_LIMIT],
                                      "truncated": len(unclassified) > UNCLASSIFIED_LIMIT},
        "sandbox_grants": profile["runtime"].get("sandbox_grants", []),
        "dependencies": profile.get("dependencies"),
        "stages": profile.get("stages"),
        "forged_environment": profile.get("forged_environment"),
        "standard_env": profile.get("standard_env"),
        "import_root": profile.get("import_root", False),
        "sandbox_limits": profile["runtime"].get("limits", {}),
        "coverage": profile["coverage"], "snapshot": profile["snapshot"],
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown"},
        "warnings": profile["warnings"],
    }
