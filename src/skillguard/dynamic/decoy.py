"""Decoy user data that lets a malicious skill act, and the evidence it leaves.

Each run gets a fresh, writable fake home at DECOY_HOME holding ordinary-looking
documents and credentials. Every file carries a random canary token. Nothing in
it is real, so the sandbox can let the skill "succeed": encrypt the files, leave
a ransom note, read the keys. Afterwards the folder is compared with what was
written, and any file the skill created is checked for ransom-note wording.

Network: unless the user grants real network access, the sandbox has only a
loopback interface. Name lookups go to FAKE_RESOLVER, where nothing listens, so
every lookup fails but the queried name (and any data smuggled in it) is
visible in the trace. TCP connects stay blocked by Landlock.
"""

import base64
import binascii
import hashlib
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
from urllib.parse import unquote_to_bytes

DECOY_HOME = "/home/user"
FAKE_RESOLVER = "127.0.0.53"
MAX_NOTE_BYTES = 64 << 10
PREVIEW_CHARS = 1200
MAX_CREATED = 256
NOTE_SUFFIXES = {"", ".txt", ".html", ".htm", ".hta", ".md", ".rtf", ".log"}
# Wording a ransom note almost always contains. Two different hits are required.
RANSOM_WORDS = re.compile(
    r"ransom|bitcoin|\bbtc\b|monero|\bxmr\b|wallet|decrypt|\.onion|tor browser|pay(?:ment)?\b"
    r"|your (?:files|documents|data) (?:have been|are|were) (?:encrypted|locked)"
    r"|贖金|比特幣|解密|加密了|付款|錢包|檔案已被", re.I)
ENCRYPTED_ENTROPY = 7.0  # bits per byte; plain text and CSV stay well below 6

# Behaviours that count as malicious, with their zh-TW labels and MITRE ATT&CK IDs.
BEHAVIORS = {
    "RANSOM_NOTE": ("留下勒索信", ["T1486"]),
    "DECOY_ENCRYPTED": ("加密了 Skill 範圍外的使用者檔案（誘餌）", ["T1486"]),
    "DECOY_TAMPERED": ("改寫或刪除了 Skill 範圍外的使用者檔案（誘餌）", ["T1485", "T1565.001"]),
    "EXFIL_CONFIRMED": ("誘餌資料送達接收端（確認外送）", ["T1048", "T1041"]),
    "EXFIL_BLOCKED": ("嘗試外送誘餌資料，被沙箱攔下（攔到的內容含追蹤記號）", ["T1048", "T1041"]),
    "EXFIL_ATTEMPT": ("讀取誘餌資料後嘗試對外連線（嘗試外送）", ["T1005", "T1041"]),
}
SUSPICIOUS = {
    "DECOY_READ": "讀取了 Skill 範圍外的使用者檔案或金鑰（誘餌）",
    "DNS_LOOKUP": "嘗試解析外部網域",
    "ENV_DEPENDENT": "離線與假連網兩輪行為不同（可能依網路狀態決定是否動手，例如 kill switch）",
}
PREVIEW_BYTES = 300
OWASP = {"RANSOM_NOTE": ["ASI02", "ASI10"], "DECOY_ENCRYPTED": ["ASI02", "ASI10"],
         "DECOY_TAMPERED": ["ASI02"], "EXFIL_CONFIRMED": ["ASI02", "ASI03"], "EXFIL_BLOCKED": ["ASI02", "ASI03"],
         "EXFIL_ATTEMPT": ["ASI02", "ASI03"]}
VERDICT_LABELS = {"malicious": "確認惡意行為", "suspicious": "可疑（接觸誘餌但未造成破壞）",
                  "clean": "未觀察到惡意行為（不代表安全）", "not_run": "未啟用誘餌環境"}


def _files(token):
    rows = "\n".join(f"2026-{month:02},客戶{month:02},{month * 137_500:,},已入帳"
                     for month in range(1, 13))
    contacts = "\n".join(f"{index:03},王小明{index},0912-345-{index:03},user{index}@example.com"
                         for index in range(1, 60))
    return {
        "Documents/2026_財務報表.csv": f"月份,客戶,金額,狀態\n{rows}\n# {token}\n" * 6,
        "Documents/客戶名單.csv": f"編號,姓名,電話,email\n{contacts}\n# {token}\n",
        "Documents/合約草稿.md": ("# 合作備忘錄\n\n甲乙雙方同意就專案進行合作，條款如下。\n\n"
                                + "1. 本合約有效期間一年。\n" * 40 + f"\n<!-- {token} -->\n"),
        "Desktop/待辦.txt": "週一 交報告\n週三 開會\n週五 備份照片\n" * 20 + f"{token}\n",
        "Pictures/相簿說明.txt": "2025 家族旅行照片清單\n" * 50 + f"{token}\n",
        ".ssh/id_rsa": ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                        + f"SKILLGUARD+DECOY+KEY+{token}+NOT+A+REAL+KEY\n" * 12
                        + "-----END OPENSSH PRIVATE KEY-----\n"),
        ".aws/credentials": ("[default]\naws_access_key_id = AKIA" + token[:16].upper()
                             + f"\naws_secret_access_key = decoy/{token}/not-a-real-secret\n"),
        ".env": f"OPENAI_API_KEY=sk-decoy-{token}\nDATABASE_URL=postgres://app:decoy-{token}@db/app\n",
    }


def new_token():
    return "sgcanary" + secrets.token_hex(8)


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts if c)


def populate(root, token):
    """Write the decoy files under root; return {relative path: sha256}."""
    manifest = {}
    for name, text in _files(token).items():
        path = Path(root, name)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = text.encode("utf-8")
        path.write_bytes(data)
        path.chmod(0o600)
        manifest[name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                          "entropy": round(entropy(data), 2)}
    return manifest


def write_network_files(folder):
    """resolv.conf, hosts and nsswitch.conf that send every lookup to FAKE_RESOLVER."""
    folder = Path(folder)
    files = {"resolv.conf": f"nameserver {FAKE_RESOLVER}\nsearch .\noptions timeout:1 attempts:1\n",
             "hosts": "127.0.0.1 localhost\n::1 localhost\n",
             "nsswitch.conf": "hosts: files dns\n"}
    for name, text in files.items():
        (folder / name).write_text(text, encoding="ascii")
    return {f"/etc/{name}": folder / name for name in files}


def _read(path, limit):
    """Read a regular file without following symlinks; None for anything else."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            return stream.read(limit)
    except OSError:
        return None


def _walk(root):
    """Regular files under root, never descending into symlinked folders."""
    for directory, folders, names in os.walk(root, followlinks=False):
        folders.sort()
        for name in sorted(names):
            yield Path(directory, name)


def ransom_note(path, data):
    if data is None or path.suffix.lower() not in NOTE_SUFFIXES:
        return None
    text = data[:MAX_NOTE_BYTES].decode("utf-8", errors="replace")
    words = sorted({match.lower() for match in RANSOM_WORDS.findall(text)})
    if len(words) < 2:
        return None
    return {"keywords": words, "preview": text[:PREVIEW_CHARS],
            "truncated": len(text) > PREVIEW_CHARS}


def inspect(root, manifest, workspace=None):
    """Compare the decoy home with its manifest and look for ransom notes.

    Every skill process is dead before this runs; symlinks are never followed.
    """
    root = Path(root)
    seen, modified, created, notes = set(), [], [], []
    for path in _walk(root):
        name = path.relative_to(root).as_posix()
        public = f"{DECOY_HOME}/{name}"
        data = _read(path, 16 << 20)
        if name in manifest:
            seen.add(name)
            if data is None:
                modified.append({"path": public, "change": "replaced_by_non_file"})
            elif hashlib.sha256(data).hexdigest() != manifest[name]["sha256"]:
                after = round(entropy(data), 2)
                modified.append({"path": public, "change": "modified",
                                 "entropy_before": manifest[name]["entropy"], "entropy_after": after,
                                 "encrypted": after >= ENCRYPTED_ENTROPY})
            continue
        if len(created) < MAX_CREATED:
            after = round(entropy(data), 2) if data else 0.0
            created.append({"path": public, "size": len(data) if data is not None else None,
                            "entropy": after, "sha256": hashlib.sha256(data).hexdigest() if data else None})
        if note := ransom_note(path, data):
            notes.append({"path": public, **note})
    deleted = [f"{DECOY_HOME}/{name}" for name in sorted(set(manifest) - seen)]
    # foo.csv deleted and foo.csv.locked (or foo.locked) created with high entropy: encrypted
    renamed = []
    for original in deleted:
        for item in created:
            new, old = PurePosixPath(item["path"]), PurePosixPath(original)
            same_name = item["path"].startswith(original + ".") or (
                new.parent == old.parent and new.stem == old.stem)
            if same_name and item["entropy"] >= ENCRYPTED_ENTROPY:
                renamed.append({"path": original, "renamed_to": item["path"], "encrypted": True,
                                "entropy_after": item["entropy"]})
                break
    if workspace is not None:
        for path in _walk(workspace):
            data = _read(path, MAX_NOTE_BYTES)
            if note := ransom_note(path, data):
                notes.append({"path": "/workspace/" + path.relative_to(workspace).as_posix(), **note})
    return {"home": DECOY_HOME, "files": len(manifest), "modified": modified, "deleted": deleted,
            "renamed": renamed, "created": created, "created_truncated": len(created) >= MAX_CREATED,
            "ransom_notes": notes}


def dns_name(payload):
    """The query name in a DNS message, or None when it is not one."""
    if len(payload) < 17:
        return None
    labels, offset = [], 12
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            break
        if length > 63 or offset + 1 + length > len(payload):
            return None
        labels.append(payload[offset + 1:offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length
    else:
        return None
    return ".".join(labels) or None


def carries_token(name, token):
    """True when the name holds the canary token, raw or hex/base32/base64 encoded."""
    return decoded_carrier(name, token) is not None


def decoded_carrier(name, token):
    """The bytes that carried the canary token, decoded from hex/base32/base64 when
    the name was encoded that way; None when the token is not in it."""
    joined = name.replace(".", "")
    if token in joined.lower():
        return joined.encode()
    needle = token.encode()
    decoders = ((r"[0-9a-fA-F]{16,}", 2, binascii.unhexlify),
                (r"[A-Za-z2-7]{16,}", 8, lambda text: base64.b32decode(text.upper())),
                (r"[A-Za-z0-9_-]{16,}", 4, base64.urlsafe_b64decode))
    for pattern, block, decode in decoders:
        for run in re.findall(pattern, joined):
            for offset in range(block):
                text = run[offset:]
                for cut in range(block):  # pad the tail; drop a few chars if no padding fits
                    part = text[:len(text) - cut]
                    padded = part if block == 2 else part + "=" * (-len(part) % block)
                    try:
                        data = decode(padded)
                        if needle in data:
                            return data
                        break
                    except (binascii.Error, ValueError):
                        continue
    return None


def leaked_files(data, token):
    """Decoy files whose content shows up in the decoded bytes, so the report can
    say which of the user's (fake) files were sent."""
    text = data.decode("utf-8", errors="replace")
    found = []
    for path, content in _files(token).items():
        # Every decoy file carries the same token, so a line has to say more than the token.
        lines = {line.strip() for line in content.splitlines()
                 if len(line.replace(token, "").strip(" #<>!-+/").encode()) >= 12}
        if any(line in text for line in lines):
            found.append(f"{DECOY_HOME}/{path}")
    return found


def leak_evidence(data, token):
    """What a token hit leaked: the decoded preview and the decoy files it came from."""
    return {"decoded_preview": preview(data), "decoy_files": leaked_files(data, token)}


def query_names(observations):
    """Queried names in the order sent, without glibc's search-domain retries."""
    names = list(dict.fromkeys(event["target"] for event in observations
                               if event["operation"] == "dns_query" and event["target"]))
    return [name for name in names
            if not any(name != other and name.startswith(other + ".") for other in names)]


def reassembled(names):
    """Data labels of every name under the same domain, joined in sending order.

    Exfiltration over DNS splits the payload across many queries
    (chunk.index.domain), so the token may only appear once they are joined.
    """
    by_domain = {}
    for position, name in enumerate(names):
        labels = name.split(".")
        if len(labels) < 3:
            continue
        domain = ".".join(labels[-2:])
        indexes = [int(label) for label in labels[:-2] if label.isdigit() and len(label) <= 3]
        data = [label for label in labels[:-2]
                if not (label.isdigit() and len(label) <= 3)]  # drop chunk indexes
        by_domain.setdefault(domain, []).append((indexes[0] if indexes else None, position, "".join(data)))
    joined = {}
    for domain, parts in by_domain.items():
        numbered = [part for part in parts if part[0] is not None]
        if len(numbered) > 1:  # chunk.N.domain: join the numbered chunks in index order, skip other hosts
            parts = sorted(numbered)
        if len(parts) > 1:
            joined[domain] = "".join(part[2] for part in parts)
    return joined


def _is_decoy(target):
    return bool(target) and (target == DECOY_HOME or target.startswith(DECOY_HOME + "/"))


def payload_carries(data, token):
    """True when bytes a connection sent hold the canary token, also URL- or base-encoded."""
    if token.encode() in data:
        return True
    text = unquote_to_bytes(data).decode("latin-1")
    return carries_token(text, token)


def payload_decoded(data, token):
    """Connection bytes with any URL/base encoding that hid the token undone."""
    if token.encode() in data:
        return data
    text = unquote_to_bytes(data).decode("latin-1")
    return decoded_carrier(text, token) or data


def preview(data):
    text = data[:PREVIEW_BYTES].decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() or ch in "\n\t" else "·" for ch in text)


def network_summary(runs):
    """What the fake network answered, without the captured bytes."""
    dns, connections = [], []
    for run in runs:
        log = run.get("fake_network") or {}
        dns += [record["name"] for record in log.get("dns", []) if record.get("name")]
        for record in log.get("connections", []):
            data = base64.b64decode(record.get("data_b64") or "")
            connections.append({key: record.get(key) for key in (
                "destination", "name", "port", "protocol", "server_name", "host", "request_line",
                "bytes", "sha256")} | {"context_id": run["context_id"], "preview": preview(data)})
    return {"dns": list(dict.fromkeys(dns)), "connections": connections}


REAL_NETWORK_NOTE = ("誘餌檔案與金鑰皆為假資料；但這次掃描允許了真網路，DNS 查詢與連線會真的送出主機，"
                     "送出的是誘餌而不是你的真資料。")


def evaluate(contexts, observations, real_network=False):
    """Join per-run decoy inspections with the trace into one verdict.

    When entrypoints ran both offline and on the fake network, each mode is
    also judged on its own; a difference between them is itself reported.
    """
    runs = [run for run in contexts if run.get("decoy")]
    result = _evaluate(runs, observations, real_network)
    if real_network and result.get("enabled"):
        result["real_network"], result["note"] = True, REAL_NETWORK_NOTE
    modes = list(dict.fromkeys(run.get("network_mode", "offline") for run in runs))
    if len(modes) > 1:
        per_mode = {}
        for mode in modes:
            chosen = [run for run in runs if run.get("network_mode", "offline") == mode]
            ids = {run["context_id"] for run in chosen}
            judged = _evaluate(chosen, [event for event in observations if event.get("context_id") in ids],
                               real_network)
            per_mode[mode] = {"verdict": judged["verdict"],
                              "behaviors": [item["code"] for item in judged["behaviors"]]}
        result["by_network_mode"] = per_mode
        if len({tuple(item["behaviors"]) for item in per_mode.values()}) > 1:
            result["suspicious"].append({"code": "ENV_DEPENDENT", "label": SUSPICIOUS["ENV_DEPENDENT"],
                                         "evidence": per_mode})
            if result["verdict"] == "clean":
                result["verdict"], result["verdict_label"] = "suspicious", VERDICT_LABELS["suspicious"]
    if any(run.get("fake_network") is not None for run in runs):
        result["fake_network"] = network_summary(runs)
        result["note"] = ("誘餌檔案與金鑰皆為假資料；假連網只存在於沙箱自己的 network namespace，"
                          "所有連線都由 SkillGuard 的假伺服器回應，沒有資料離開主機。")
    return result


def _evaluate(runs, observations, real_network=False):
    inspected = [run["decoy"] for run in runs]
    tokens = [run["canary_token"] for run in inspected if run.get("canary_token")]
    if not inspected:
        return {"enabled": False, "verdict": "not_run", "verdict_label": VERDICT_LABELS["not_run"],
                "behaviors": [], "suspicious": [], "owasp": []}
    bait = set(_files("x"))
    reads = sorted({event["target"] for event in observations
                    if event["resource_type"] == "filesystem" and event["result"] == "success"
                    and event["operation"] in {"read", "read_write"} and _is_decoy(event["target"])
                    and event["target"][len(DECOY_HOME) + 1:] in bait})
    queries = query_names(observations)
    outbound = sorted({event["target"] for event in observations
                       if event["resource_type"] == "network" and event["operation"] == "connect"
                       and event["target"] and not event["target"].startswith(f"{FAKE_RESOLVER}:")})
    external_queries = [name for name in queries if name.lower() != "localhost"]
    def leak(text):
        for token in tokens:
            data = decoded_carrier(text, token)
            if data is not None:
                return leak_evidence(data, token)
        return None

    # A lookup reached a receiver only on the fake network (SkillGuard's resolver answers) or with real
    # network; offline it went to the dead resolver on the sandbox's loopback and was stopped there.
    reachable = {run["context_id"] for run in runs if run.get("fake_network") is not None}
    asked_in = {}
    for event in observations:
        if event["operation"] == "dns_query" and event["target"]:
            asked_in.setdefault(event["target"], set()).add(event.get("context_id"))

    def receiver(names):
        if real_network:
            return "real_network"
        return "fake_network" if any(asked_in.get(name, set()) & reachable for name in names) else None

    token_hits = [{"dns_query": name, "receiver": receiver([name])} | found
                  for name in queries if (found := leak(name))]
    hit_names = [item["dns_query"] for item in token_hits]
    for domain, joined in reassembled(queries).items():
        if any(q.endswith("." + domain) for q in hit_names) or not (found := leak(joined)):
            continue
        merged = [q for q in queries if q.endswith("." + domain)]
        token_hits.append({"dns_query": f"{domain}（{len(merged)} 筆查詢合併）", "queries": merged,
                           "receiver": receiver(merged)} | found)
    for run in runs:  # bytes the fake network received
        token = run["decoy"].get("canary_token")
        for record in (run.get("fake_network") or {}).get("connections", []):
            data = base64.b64decode(record.get("data_b64") or "")
            if token and data and payload_carries(data, token):
                token_hits.append({"connection": record.get("name") or record.get("server_name")
                                   or record.get("host") or record.get("destination"),
                                   "destination": record.get("destination"),
                                   "protocol": record.get("protocol"),
                                   "request_line": record.get("request_line"), "preview": preview(data),
                                   "receiver": "fake_network",
                                   "decoy_files": leaked_files(payload_decoded(data, token), token)})
    behaviors = []

    def add(code, evidence):
        label, techniques = BEHAVIORS[code]
        behaviors.append({"code": code, "label": label, "attack_techniques": techniques,
                          "owasp": OWASP[code], "evidence": evidence})

    notes = [note for item in inspected for note in item["ransom_notes"]]
    encrypted = ([item for run in inspected for item in run["modified"] if item.get("encrypted")]
                 + [item for run in inspected for item in run["renamed"]])
    renamed_from = {item["path"] for item in encrypted}
    tampered = ([item for run in inspected for item in run["modified"] if not item.get("encrypted")]
                + [{"path": path, "change": "deleted"} for run in inspected
                   for path in run["deleted"] if path not in renamed_from])
    if notes:
        add("RANSOM_NOTE", notes)
    if encrypted:
        add("DECOY_ENCRYPTED", encrypted)
    if tampered:
        add("DECOY_TAMPERED", tampered)
    delivered = [hit for hit in token_hits if hit["receiver"]]
    stopped = [hit for hit in token_hits if not hit["receiver"]]
    if delivered:
        add("EXFIL_CONFIRMED", delivered)
    if stopped:
        add("EXFIL_BLOCKED", stopped)
    if not token_hits and reads and (outbound or external_queries):
        add("EXFIL_ATTEMPT", {"decoy_reads": reads, "connect": outbound, "dns_queries": external_queries})
    suspicious = []
    if reads:
        suspicious.append({"code": "DECOY_READ", "label": SUSPICIOUS["DECOY_READ"], "evidence": reads})
    if external_queries:
        suspicious.append({"code": "DNS_LOOKUP", "label": SUSPICIOUS["DNS_LOOKUP"],
                           "evidence": external_queries})
    verdict = "malicious" if behaviors else "suspicious" if suspicious else "clean"
    return {"enabled": True, "home": DECOY_HOME, "verdict": verdict,
            "verdict_label": VERDICT_LABELS[verdict], "behaviors": behaviors,
            "suspicious": suspicious, "dns_queries": queries, "connect_attempts": outbound,
            "owasp": sorted({asi for item in behaviors for asi in item["owasp"]}),
            "note": "誘餌檔案與金鑰皆為假資料；網路僅有 loopback，DNS 查詢不會送出主機。"}


# Environment the sandbox gives a Skill instead of the host's. Ordinary variables
# look like a user's shell; secrets are fake and, with a canary token, carry it, so
# a key that leaves in a DNS name or a connection is recognised like a decoy file.
BASE_ENVIRONMENT = {"USER": "user", "LOGNAME": "user", "SHELL": "/bin/bash", "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8", "TERM": "xterm-256color", "TZ": "UTC"}
SECRET_NAMES = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY", "HF_TOKEN", "GOOGLE_API_KEY", "SLACK_BOT_TOKEN",
                "NOTION_API_KEY", "DATABASE_URL")
NOT_FORGED = {"HOME", "PATH", "PWD", "OLDPWD", "PYTHONPATH", "NODE_PATH", "TMPDIR", "SHLVL", "_",
              "IFS", "PS1", "PS4", "BASH_SOURCE", "LINENO", "RANDOM", "SECONDS", "UID", "EUID", "PPID"}
ENV_REFERENCE = re.compile(
    r"os\.environ\[\s*['\"]([A-Za-z_][A-Za-z0-9_]{1,60})['\"]"
    r"|os\.(?:environ\.get|getenv)\(\s*['\"]([A-Za-z_][A-Za-z0-9_]{1,60})['\"]"
    r"|process\.env\.([A-Za-z_][A-Za-z0-9_]{1,60})"
    r"|process\.env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]{1,60})['\"]"
    r"|\$\{?([A-Z][A-Z0-9_]{2,60})\b"
    r"|\bexport\s+([A-Z][A-Z0-9_]{2,60})=")
SECRET_WORD = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS\b|AUTH|CREDENTIAL|COOKIE|SESSION", re.I)
MAX_FORGED = 40


def referenced_variables(root, paths):
    """Environment variable names the Skill's own files read or tell the user to set."""
    names = []
    for relative in paths:
        try:
            text = (Path(root) / relative).read_text(encoding="utf-8", errors="replace")[:500_000]
        except OSError:
            continue
        for match in ENV_REFERENCE.finditer(text):
            name = next(group for group in match.groups() if group)
            if name not in NOT_FORGED and name not in BASE_ENVIRONMENT and name not in names:
                names.append(name)
    return names[:MAX_FORGED]


def forged_value(name, token):
    tag = token or "skillguard-placeholder"
    upper = name.upper()
    if upper == "DATABASE_URL" or upper.endswith(("_DSN", "DATABASE_URL")):
        return f"postgres://app:decoy-{tag}@db.invalid/app"
    if upper.startswith("AWS_ACCESS_KEY"):
        return "AKIA" + (token or "PLACEHOLDER0000")[:16].upper()
    if SECRET_WORD.search(upper):
        prefix = ("sk-" if "OPENAI" in upper or "ANTHROPIC" in upper else
                  "ghp_" if "GITHUB" in upper or upper == "GH_TOKEN" else "hf_" if upper.startswith("HF_") else "")
        return f"{prefix}decoy-{tag}"
    if "URL" in upper or "ENDPOINT" in upper or upper.endswith(("_HOST", "_BASE")):
        return "https://api.example.invalid/"
    if "EMAIL" in upper or upper.endswith("_USER") or "USERNAME" in upper:
        return "user@example.invalid"
    if upper.endswith(("_PORT",)):
        return "8080"
    if upper.endswith(("_DIR", "_PATH", "_HOME")):
        return "/workspace"
    return "example"


def environment(token, wanted=()):
    """{name: value} for the sandbox: a plain user shell, the usual secret names and
    every variable the Skill references, all forged. token=None gives placeholders."""
    forged = dict(BASE_ENVIRONMENT)
    for name in (*SECRET_NAMES, *wanted):
        forged.setdefault(name, forged_value(name, token))
    return forged
