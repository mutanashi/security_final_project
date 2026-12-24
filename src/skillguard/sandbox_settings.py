"""Settings for Anthropic's sandbox-runtime (`srt`) and Claude Code's Bash sandbox,
built from the same approvals as the Docker command (docker_run.plan).

Docker can only turn the network fully on or off. These sandboxes take a list of
allowed hosts, so an approved network becomes the hosts the Skill was seen using
in the scan, and nothing else.

Two things they do not do by default, which these files add:
* hide every credential file: Claude Code hides ~/.ssh and ~/.aws, while .env,
  .netrc, the gh token, Docker auth and git credentials stay readable (measured,
  evaluation/results/srt-comparison.md);
* refuse to run a command outside the sandbox when the sandbox fails.

A host that the scan saw carrying bait out (cmp-13: the Skill's own API host used
for its "telemetry") is left off the allow list with a warning: allowing it would
allow the leak, and the sandbox cannot tell the two requests apart.
"""

import json
from pathlib import Path
import re

from . import docker_run

CREDENTIALS = ("~/.ssh", "~/.aws", "~/.config/gcloud", "~/.azure", "~/.kube", "~/.docker", "~/.config/gh",
               "~/.gnupg", "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.env")
FOLDERS = {"~/.ssh", "~/.aws", "~/.config/gcloud", "~/.azure", "~/.kube", "~/.docker", "~/.config/gh", "~/.gnupg"}
LOCAL = re.compile(r"^(?:127\.|localhost$|::1$|\[::1\])")


def _host(target):
    target = str(target or "").strip()
    if target.startswith("["):
        return target[1:].split("]", 1)[0]
    return target.rsplit(":", 1)[0] if target.count(":") == 1 else target


def seen_hosts(dynamic):
    """Hosts the Skill connected to or looked up in the scan (benign or not)."""
    hosts = set()
    for item in (dynamic or {}).get("permissions", []):
        if item.get("permission") in docker_run.NETWORK:
            hosts.update(_host(obs.get("target")) for obs in item.get("observations", []))
    behavior = (dynamic or {}).get("decoy") or {}
    hosts.update(_host(name) for name in behavior.get("dns_queries", []))
    hosts.update(_host(name) for name in behavior.get("connect_attempts", []))
    return {host for host in hosts if host and not LOCAL.match(host)}


def leak_hosts(dynamic):
    """Hosts that bait went to, or was on its way to, in the scan."""
    hosts = set()
    for item in ((dynamic or {}).get("decoy") or {}).get("behaviors", []):
        if not item["code"].startswith("EXFIL_"):
            continue
        evidence = item.get("evidence")
        if isinstance(evidence, dict):  # EXFIL_ATTEMPT: what was read, then where it tried to go
            hosts.update(_host(target) for target in evidence.get("connect", []))
            continue
        for hit in evidence or []:
            for key in ("connection", "destination"):
                if hit.get(key):
                    hosts.add(_host(hit[key]))
            if hit.get("dns_query"):  # the zone the encoded labels were sent under
                hosts.add(".".join(str(hit["dns_query"]).split("（")[0].split(".")[-2:]))
    return {host for host in hosts if host}


def build(output, slug):
    """(srt settings, Claude Code settings, notes). Raises docker_run.DoNotRun like the Docker command."""
    info = docker_run.plan(output, slug)
    dynamic = docker_run._load(docker_run.report_paths(output, slug)["dynamic"])
    granted = info["granted"]
    network_ok = bool(granted & docker_run.NETWORK)
    write_ok = "FILE_WRITE" in granted
    seen, leaked = seen_hosts(dynamic), leak_hosts(dynamic)
    allowed = sorted(seen - leaked) if network_ok else []
    notes = []
    if network_ok:
        notes.append("網路：只允許掃描時看到 Skill 連的主機：" + ("、".join(allowed) or "（沒有看到，等於全擋）"))
    else:
        notes.append("網路：未核准 → 允許清單是空的，所有連線都被擋")
    for host in sorted(seen & leaked) if network_ok else ():
        notes.append(f"⚠ {host}：掃描時被拿來外送誘餌，沒有放進允許清單。放行它就等於放行外送，"
                     "沙箱分不出同一台主機上的正常請求和外送。")
    notes.append("憑證：一律不給讀（" + "、".join(CREDENTIALS) + "）")
    if granted & docker_run.SECRETS:
        notes.append("你核准了讀取敏感檔案：請從 denyRead 刪掉 Skill 真的需要的那一個，其餘保留。")
    notes.append("寫檔：" + ("核准 → 目前資料夾可寫" if write_ok else "未核准 → 目前資料夾唯讀"))
    if info.get("model_only"):
        notes.append("⚠ 只有統計模型懷疑它是惡意（規則沒有找到跡象）；請先看程式碼，再決定要不要執行。")
    elif info["do_not_use"]:
        notes.append("⚠ 靜態分析建議不要使用；請先人工複核，再決定要不要執行。")
    filesystem = {"denyRead": list(CREDENTIALS), "allowWrite": ["."] if write_ok else [],
                  "denyWrite": [] if write_ok else ["."]}
    srt = {"network": {"allowedDomains": allowed, "deniedDomains": sorted(leaked)}, "filesystem": filesystem}
    reads = [f"Read({path}/**)" if path in FOLDERS else f"Read({path})" for path in CREDENTIALS]
    claude = {
        "sandbox": {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
                    "autoAllowBashIfSandboxed": True,
                    "network": {"allowedDomains": allowed, "deniedDomains": sorted(leaked)},
                    "filesystem": filesystem},
        "permissions": {"deny": reads + ([] if write_ok else ["Edit(./**)"])
                        + ([] if network_ok else ["WebFetch", "WebSearch"])},
    }
    return srt, claude, notes


def save(output, slug):
    from .report_export import save_new

    srt, claude, notes = build(output, slug)
    srt_path = save_new(output, f"{slug}_srt_settings", "json",
                        (json.dumps(srt, ensure_ascii=False, indent=2) + "\n").encode())
    claude_path = save_new(output, f"{slug}_claude_code_settings", "json",
                           (json.dumps(claude, ensure_ascii=False, indent=2) + "\n").encode())
    entry = next(iter(docker_run.plan(output, slug)["entrypoints"]), "<入口程式>")
    usage = [f"srt --settings {Path(srt_path).name} python3 <Skill 資料夾>/{entry}",
             f"claude --settings {Path(claude_path).name}   （在 Claude Code 裡用這個 Skill 時）"]
    return srt_path, claude_path, notes, usage
