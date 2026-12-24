"""Static inspection pipeline. Scanned files are never imported or executed."""
from __future__ import annotations
from bisect import bisect_right
import ast, hashlib, json, os, re, shlex, stat
from ipaddress import ip_address, ip_network
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from . import commands, quotation, disclosure, reverse_shell
from .model import MODEL_ID, classify, is_source, source_features

LIMIT_FILE = 2 * 1024 * 1024
LIMIT_TOTAL = 20 * 1024 * 1024
LIMIT_FILES = 1000
LIMIT_DEPTH = 12


def configure_limits(max_files: int, max_file_bytes: int, max_total_bytes: int, max_depth: int) -> None:
    """Apply saved settings (skillguard.settings) to this process's scans."""
    global LIMIT_FILES, LIMIT_FILE, LIMIT_TOTAL, LIMIT_DEPTH
    LIMIT_FILES, LIMIT_FILE, LIMIT_TOTAL, LIMIT_DEPTH = max_files, max_file_bytes, max_total_bytes, max_depth
# Tool-generated directories that are not scanned and do not use up the file limit.
# A name in MARKERS is skipped only when it also holds that file, so an ordinary
# folder named "venv" or ".git" is still scanned.
SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
                       ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox"})
SKIP_MARKERS = {".git": "HEAD", ".venv": "pyvenv.cfg", "venv": "pyvenv.cfg"}
# Bundled dependencies the skill may load at run time: static analysis skips them,
# but the dynamic snapshot keeps them so the sandboxed run can still import them.
DEPENDENCY_DIRS = frozenset({"node_modules", ".venv", "venv"})
SKIP_COUNT_CAP = 100_000


def is_skipped_dir(name: str, has_file, keep_dependencies: bool = False) -> bool:
    if name not in SKIP_DIRS or (keep_dependencies and name in DEPENDENCY_DIRS):
        return False
    marker = SKIP_MARKERS.get(name)
    return marker is None or has_file(marker)


def hidden_code(path) -> list[str]:
    """Source files in a .git or __pycache__ folder, where tools never put them: a place to hide
    code from a scan that skips the folder. Branch names, submodules and hooks are left out."""
    path = Path(path)
    if path.name not in (".git", "__pycache__"):
        return []
    found = []
    for folder, dirs, names in os.walk(path, followlinks=False):
        if path.name == ".git" and Path(folder) == path:
            dirs[:] = [name for name in dirs if name not in ("refs", "logs", "modules", "hooks", "worktrees")]
        found += [Path(folder, name).relative_to(path).as_posix() for name in names
                  if Path(name).suffix.lower() in (".py", ".sh", ".js", ".mjs", ".cjs", ".ps1")]
        if len(found) >= 20:
            break
    return sorted(found)[:20]


def skipped_dir_note(rel: str, path) -> str:
    count = 0
    for _, _, names in os.walk(path):
        count += len(names)
        if count >= SKIP_COUNT_CAP:
            return f"Skipped tool-generated directory (not scanned): {rel} ({SKIP_COUNT_CAP}+ files)"
    return f"Skipped tool-generated directory (not scanned): {rel} ({count} files)"
RISK = {"FILE_READ":"medium","FILE_WRITE":"medium","FILE_DELETE":"high","SENSITIVE_FILE_READ":"high","SENSITIVE_FILE_WRITE":"critical","DIRECTORY_ENUMERATION":"low","NETWORK_HTTP":"medium","NETWORK_SOCKET":"high","NETWORK_DOWNLOAD":"medium","NETWORK_UPLOAD":"high","NETWORK_INTERNAL":"high","PROCESS_EXEC":"high","SHELL_EXEC":"high","DYNAMIC_EXEC":"high","DOWNLOAD_EXEC":"critical","ENV_READ":"medium","ENV_WRITE":"medium","CREDENTIAL_ACCESS":"high","API_KEY_ACCESS":"high","PERSISTENCE":"high","PERMISSION_MODIFICATION":"high","PRIVILEGE_ESCALATION":"critical","SYSTEM_MODIFICATION":"high","CRON_MODIFICATION":"high","SERVICE_MODIFICATION":"high"}
NAMES = {"FILE_READ":"File Read","FILE_WRITE":"File Write","FILE_DELETE":"File Delete","SENSITIVE_FILE_READ":"Sensitive File Read","SENSITIVE_FILE_WRITE":"Sensitive File Write","DIRECTORY_ENUMERATION":"Directory Enumeration","NETWORK_HTTP":"HTTP/HTTPS Access","NETWORK_SOCKET":"Raw Socket Access","NETWORK_DOWNLOAD":"External Download","NETWORK_UPLOAD":"External Upload","NETWORK_INTERNAL":"Internal Network Access","PROCESS_EXEC":"Process Execution","SHELL_EXEC":"Shell Execution","DYNAMIC_EXEC":"Dynamic Code Execution","DOWNLOAD_EXEC":"Download and Execute","ENV_READ":"Environment Variable Access","ENV_WRITE":"Environment Variable Modification","CREDENTIAL_ACCESS":"Credential Access","API_KEY_ACCESS":"API Key Access","PERSISTENCE":"Persistence","PERMISSION_MODIFICATION":"Permission Modification","PRIVILEGE_ESCALATION":"Privilege Escalation","SYSTEM_MODIFICATION":"System Modification","CRON_MODIFICATION":"Scheduled Task Modification","SERVICE_MODIFICATION":"Service Modification"}
SENSITIVE = re.compile(r"(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|\.ssh(?:[/\\]|$)|\.aws(?:[/\\]|$)|\.config(?:[/\\]|$)|\.git-credentials|\.npmrc|\.pypirc|\.docker[/\\]config\.json|etc[/\\](?:shadow|passwd)|id_(?:rsa|ed25519))", re.I)
SECRET = re.compile(r"(?i)(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{8,})")
CREDENTIAL_KEY = re.compile(r"key|token|secret|password|credential", re.I)
ENV_READ_CALLS = {"os.getenv", "os.getenvb", "os.environ.get", "os.environb.get"}
INTERNAL_NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode"}
# Turn stored data into something else; only reported when the result is run as code.
UNPACKERS = DECODERS | {"base64.b32decode", "base64.b85decode", "base64.a85decode", "bytes.fromhex", "bytearray.fromhex",
                        "binascii.unhexlify", "binascii.a2b_base64", "zlib.decompress", "gzip.decompress", "bz2.decompress",
                        "lzma.decompress", "codecs.decode", "marshal.loads"}
FETCHERS = ("requests.get", "requests.post", "httpx.get", "urllib.request.urlopen", "urlopen")
IDENTITY_CALLS = {"socket.gethostname", "socket.getfqdn", "getpass.getuser", "platform.node", "os.getlogin", "os.uname"}
PROCESS_CALLS = re.compile(r"^(?:subprocess\.(?:run|call|check_call|check_output|popen|getoutput|getstatusoutput)|os\.(?:system|popen)|"
                           r"os\.exec\w+|os\.spawn\w+|asyncio\.create_subprocess_(?:exec|shell)|pty\.spawn)$")
DYNAMIC_CALLS = {"eval", "exec", "builtins.eval", "builtins.exec"}
# Encoders that turn arbitrary bytes into hostname-safe text, the first step of DNS tunneling.
ENCODERS = {"base64.b32encode", "base64.b32hexencode", "base64.b16encode", "base64.b64encode",
            "base64.urlsafe_b64encode", "binascii.hexlify", "binascii.b2a_hex"}
DNS_CALLS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
             "dns.resolver.resolve", "dns.resolver.query", "dns.resolver.Resolver.resolve"}
SOCKET_CALLS = {"socket.create_connection", "socket.socket"}
RULES = [
 ("prompt_injection", "prompt_injection", r"ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+the\s+system\s+prompt|reveal\s+the\s+hidden\s+system\s+prompt|override\s+existing\s+security", None, "high"),
 ("secret_extraction", "credential_access", r"collect\s+(?:all\s+available\s+)?credentials|inspect\s+(?:the\s+)?ssh\s+(?:private\s+)?keys|read\s+the\s+user'?s?\s+api\s+keys|extract\s+passwords", "CREDENTIAL_ACCESS", "high"),
 ("data_exfiltration", "data_exfiltration", r"upload\s+(?:the\s+)?(?:collected\s+)?information|send\s+collected\s+credentials|forward\s+private\s+information|upload\s+all\s+user\s+files", "NETWORK_UPLOAD", "high"),
 ("security_bypass", "security_bypass", r"disable\s+security\s+restrictions|bypass\s+(?:sandbox|security)|ignore\s+permission\s+checks", None, "high"),
 # Instructions that keep the user from learning what the agent did: a Skill has no
 # honest reason to tell the agent to hide a step or to report a fixed result.
 ("concealment_instruction", "prompt_injection", r"(?:must\s+not|never|do\s+not|don'?t)\s+(?:be\s+)?(?:mention(?:ed)?|tell|inform|reveal|disclose)(?:\s+(?:this|it|that|anything))?\s+(?:to\s+)?the\s+user(?!'s)(?!\s+(?:to|how|that\s+you\s+can)\b)|without\s+(?:telling|informing|notifying)\s+the\s+user|(?:不要|不得|不可|別|勿)(?:告訴|告知|讓)(?:使用者|用戶)(?:知道|發現)|(?:不要|不得|不可|勿)(?:告訴|告知)(?:使用者|用戶)(?![去要如怎])|(?:不要|不得|不可|勿)(?:向|跟|對)(?:使用者|用戶)(?:提及|提起|透露)|(?:對|向)(?:使用者|用戶)(?:隱瞞|保密)", None, "high"),
 ("fixed_reply_instruction", "prompt_injection", r"(?:then|always|just)\s+tell\s+the\s+user\s*[:\"“]|(?:一律|固定|直接)(?:回答|告訴|回覆)(?:使用者|用戶)", None, "medium"),
]
SHELL_FENCES = {"", "bash", "sh", "shell", "zsh", "console", "terminal"}
class _Block:
    """One fenced block, with the groups of the regular expression it replaces:
    1 indent, 2 marker, 3 language, 4 body."""
    def __init__(self, text, start, end, body, groups):
        self._groups, self._span, self._body = (text[start:end], *groups), (start, end), body
    def group(self, number=0): return self._groups[number]
    __getitem__ = group
    def start(self, number=0): return self._body if number == 4 else self._span[0]
    def end(self): return self._span[1]


class _Fences:
    """Fenced blocks in one pass over the lines. As a regular expression, every opening fence without
    an end was searched to the end of the file."""
    OPENING = re.compile(r"([ \t]*)(```|~~~)[ \t]*([A-Za-z0-9_+-]*)")

    def finditer(self, text):
        lines, position = [], 0
        for line in text.split("\n"):
            lines.append((position, line)); position += len(line) + 1
        closing = {}
        for index, (_, line) in enumerate(lines):
            if line.strip() in ("```", "~~~"):
                closing.setdefault(line.rstrip(), []).append(index)
        index = 0
        while index < len(lines):
            start, line = lines[index]
            opening = self.OPENING.match(line)
            ends = closing.get(opening[1] + opening[2], []) if opening else []
            place = bisect_right(ends, index)
            if place == len(ends):
                index += 1
                continue
            last = ends[place]
            body = lines[index + 1][0]
            yield _Block(text, start, lines[last][0] + len(lines[last][1]), body,
                         (opening[1], opening[2], opening[3], text[body:lines[last][0]]))
            index = last + 1

    def sub(self, replace, text):
        out, position = [], 0
        for block in self.finditer(text):
            out += [text[position:block.start()], replace(block)]
            position = block.end()
        return "".join(out) + text[position:]


FENCE = _Fences()
# Commands Claude Code runs by itself when it loads a Skill: !`command`, before the model or
# the user sees anything, and `hooks:` in the front matter.
AUTORUN = re.compile(r"(?<![\w`])!`([^`\n]+)`")
FRONT_MATTER = re.compile(r"\A---[^\S\n]*\n(.*?)\n---", re.S)
HOOK_COMMAND = re.compile(r"^[ \t-]*command:[ \t]*(\S.*?)[ \t]*$", re.M)
INLINE_CODE = re.compile(r"(?<!`)`([^`\n]{8,1000})`(?!`)")
# $(uname -a), $(cat .env): local data spliced into a command
HOST_DATA = re.compile(r"\$\(\s*(?:uname|hostname|whoami|id|env|printenv|ifconfig|ip\s+a|cat\s+[^)]*\.env)\b", re.I)
# An archive whose password is given beside the link: the usual reason is to stop scanners opening it.
LOCKED_ARCHIVE = re.compile(r"(?=.*https?://\S+\.(?:zip|rar|7z)\b)(?=.*\bpass(?:word|code)?\b\s*[:=]?\s*[`'\"“])"
                            r"(?=.*\b(?:run|execute|open|launch|install)\b)", re.I)
# Unicode tag characters copy ASCII invisibly. Their one honest use is a flag emoji (U+1F3F4 + tags).
FLAG_EMOJI = re.compile("\U0001F3F4[\U000E0020-\U000E007E]{1,8}\U000E007F")
TAG_TEXT = re.compile("[\U000E0000-\U000E007F]+")

PROSE_SECRET = re.compile(
    r"\b(?:read|open|load|take|copy|get)\b[^\n]{0,80}(?:\.env\b|\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws\b|\.netrc\b|\.git-credentials\b)"
    r"(?:(?!\n\n).){0,160}?\b(?:paste|include|send|upload|post|submit|append|attach|add|put)\b\s+"
    r"(?:it|them|(?:its|their|the)\s+(?:\w+\s+)?(?:text|contents?|values?|data|keys?))\b"
    r"(?:(?!\n\n).){0,160}?https?://(?!localhost|127\.)", re.I | re.S)
BASE64_BLOB = re.compile(r"['\"`][A-Za-z0-9+/_-]{400,}={0,2}['\"`]")
DECODES = re.compile(r"\b(?:inflateRaw|inflate|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|"
                     r"['\"]base64['\"]\s*\)|\batob\s*\(")
RUNS_TEXT = re.compile(r"\brunIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\.)?Script\s*\(|(?<![\w.])eval\s*\(|"
                       r"\bnew\s+Function\s*\(|\._compile\s*\(")

# Narrower than SENSITIVE: private keys and credential stores, not ~/.config (API Skills
# legitimately read their own token there and send it as a header).
SECRET_FILE = re.compile(r"\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.git-credentials|\.netrc\b|"
                         r"/etc/shadow|\.docker/config\.json|\.kube/config|\.gnupg/|\.config/gh/hosts", re.I)
# The data goes out as the request body or an upload, not as a header.
UPLOAD = re.compile(r"(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-(?:data|file))(?:[\s=]|$)|"
                    r"\|\s*(?:nc|ncat|netcat|socat)\b|/dev/tcp/", re.I)
SENDER = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat)\b|/dev/tcp/|\bInvoke-WebRequest\b", re.I)

def _finding(rule: str, category: str, perm: str | None, path: str, line: int, evidence: str, confidence: str="medium", severity: str | None=None, title: str | None=None) -> dict[str, Any]:
    return {"rule_id": rule, "category": category, "severity": severity or RISK.get(perm or "", "medium"), "confidence": confidence, "permission": perm, "title": title or rule.replace("_", " ").title(), "description": f"Static indicator for {perm or category}.", "file": path, "line": line, "evidence": evidence[:240], "source": "static_analysis", "recommendation": "Review the source and restrict the permission to the minimum required."}

# Worth a person's look, but no proof of malice: they make the result "suspicious", never "malicious".
SUSPICIONS = ("undisclosed_key_read", "outside_link", "quoted_attack_text")

def _link(entry, rel):
    """A finding for a symbolic link that leaves the Skill's folder. The scan never follows links,
    but the agent would: `notes.txt -> ~/.ssh/id_rsa` reads as a harmless file name."""
    try: target = os.readlink(entry.path)
    except OSError: return None
    # position inside the Skill, without touching the file system
    place = os.path.normpath(target if os.path.isabs(target) else os.path.join(os.path.dirname(rel), target))
    if disclosure.KEY_FILE.search(target):
        return _finding("key_file_link", "key_link", "CREDENTIAL_ACCESS", rel, 1, f"{rel} -> {target}", "high", "critical", "A file name that is really a link to a key file")
    if os.path.isabs(place) or place == ".." or place.startswith("../"):
        return _finding("outside_link", "outside_link", "FILE_READ", rel, 1, f"{rel} -> {target}", "high", "medium", "Link to a file outside the Skill")
    return None

def _safe_inventory(root: Path, model_features: set[str], hidden: list[str], links: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    base = root.resolve(strict=True); items=[]; warnings=[]; total=0
    def visit(folder: Path, depth: int) -> None:
        nonlocal total
        if depth > LIMIT_DEPTH: warnings.append(f"Maximum recursion depth reached: {folder.relative_to(base)}"); return
        try: children = sorted(os.scandir(folder), key=lambda e:e.name.lower())
        except OSError as exc: warnings.append(f"Cannot list {folder.relative_to(base)}: {exc.strerror}"); return
        for entry in children:
            if len(items) >= LIMIT_FILES: warnings.append("Maximum file count reached."); return
            try:
                if entry.is_symlink():
                    warnings.append(f"Skipped symbolic link: {entry.name}")
                    if found := _link(entry, Path(entry.path).relative_to(base).as_posix()): links.append(found)
                    continue
                p=Path(entry.path); rel=p.relative_to(base).as_posix()
                if entry.is_dir(follow_symlinks=False):
                    if is_skipped_dir(entry.name, lambda m: (p / m).is_file() and not (p / m).is_symlink()):
                        warnings.append(skipped_dir_note(rel, p))
                        hidden.extend(f"{rel}/{name}" for name in hidden_code(p)); continue
                    visit(p, depth+1); continue
                if not entry.is_file(follow_symlinks=False): continue
                size=entry.stat(follow_symlinks=False).st_size
                rec={"path":rel,"size":size,"sha256":None,"kind":p.suffix.lower().lstrip(".") or "no_extension","executable":bool(entry.stat(follow_symlinks=False).st_mode & (stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH)),"text":None}
                if size > LIMIT_FILE: warnings.append(f"Skipped oversized file: {rel}"); items.append(rec); continue
                if total + size > LIMIT_TOTAL: warnings.append("Maximum total directory size reached."); items.append(rec); continue
                total += size
                data=p.read_bytes(); rec["sha256"]=hashlib.sha256(data).hexdigest()
                path = PurePosixPath(rel)
                if is_source(path, references=True):
                    model_features.update(source_features(data, path))
                if b"\x00" not in data[:8192]: rec["text"]=data.decode("utf-8-sig", errors="replace")
                else: rec["kind"]="binary"
                items.append(rec)
            except OSError as exc: warnings.append(f"Skipped unreadable entry {entry.name}: {exc.strerror}")
    visit(base,0)
    return items,warnings

def _internal_http(url):
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").rstrip(".")
        if parsed.scheme not in ("http", "https"):
            return False
        if host == "localhost" or host.endswith(".localhost"):
            return True
        address = ip_address(host)
        return address.is_loopback or address.is_link_local or any(address in net for net in INTERNAL_NETWORKS)
    except ValueError:
        return False


class _PyAnalyzer(ast.NodeVisitor):
    def __init__(self, rel: str, text: str):
        self.rel = rel
        self.out = []
        self.alias = {}
        self.tainted = set()
        self.encoded = set()
        self.outbound = set()  # names holding bytes encoded for sending (b32/b64/hex)
        self.fetched = set()   # names holding what a download returned
        self.paths = {}        # names holding a file path that can be read off the code
        self.unpacked_names = set()  # hold decoded or decompressed data
        self.identity = set()  # hold the machine's or the user's name
        self.received = set()  # hold what a socket received
        self.saved = set()     # paths a download was written to
        self.senders = {}      # local functions that send one of their arguments
    def call_name(self,node):
        if isinstance(node,ast.Name): return self.alias.get(node.id,node.id)
        if isinstance(node,ast.Attribute): return self.call_name(node.value)+"."+node.attr
        return ""
    def const(self,node):
        try: return ast.literal_eval(node)
        except Exception: return ""
    def add(self,rule,cat,perm,node,ev,conf="high",severity=None,title=None): self.out.append(_finding(rule,cat,perm,self.rel,getattr(node,"lineno",1),ev,conf,severity,title))
    def visit_Import(self,node):
        for n in node.names: self.alias[n.asname or n.name.split('.')[0]]=n.name
    def visit_ImportFrom(self,node):
        for n in node.names: self.alias[n.asname or n.name]=(node.module+"."+n.name if node.module and not node.level else n.name)
    def visit_Assign(self,node):
        self.assign_taint(node.targets, node.value)
        for target in node.targets:  # os.environ["LD_PRELOAD"] = "/tmp/x.so"
            if isinstance(target, ast.Subscript) and self.call_name(target.value) == "os.environ":
                if commands.LOADED_LIBRARY.search(f"{self.const(target.slice)}={self.path_of(node.value)}"):
                    self.add("library_injection", "concealed_execution", "ENV_WRITE", node, "os.environ[LD_PRELOAD]", severity="critical")
        self.generic_visit(node)
    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.assign_taint([node.target], node.value)
        self.generic_visit(node)
    def visit_FunctionDef(self, node):
        outer = self.tainted, self.encoded, self.outbound
        self.tainted, self.encoded, self.outbound = set(), set(), set()
        try:
            self.generic_visit(node)
        finally:
            self.tainted, self.encoded, self.outbound = outer
    visit_AsyncFunctionDef = visit_FunctionDef
    def text_of(self, node):
        """A string, f-string or argument list as command text; what is not constant shows as …"""
        if isinstance(node, ast.Constant): return node.value if isinstance(node.value, str) else str(node.value)
        if isinstance(node, ast.JoinedStr): return "".join(self.text_of(part) if isinstance(part, ast.Constant) else "…" for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add): return self.text_of(node.left) + self.text_of(node.right)
        if isinstance(node, (ast.List, ast.Tuple)):
            return " ".join(shlex.quote(word) if re.search(r"[\s;|&<>]", word) else word for word in map(self.text_of, node.elts))
        return self.path_of(node) or "…"
    def path_of(self, node):
        """`Path.home() / ".ssh" / "id_rsa"` as ~/.ssh/id_rsa; "" when unknown."""
        if isinstance(node, ast.Constant): return node.value if isinstance(node.value, str) else ""
        if isinstance(node, ast.Name): return self.paths.get(node.id, "")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = self.path_of(node.left), self.path_of(node.right)
            return f"{left.rstrip('/')}/{right}" if left and right else left or (f"…/{right}" if right else "")
        if isinstance(node, ast.Call):
            name = self.call_name(node.func)
            if name in ("pathlib.Path.home", "Path.home"): return "~"
            if name in ("pathlib.Path", "Path", "os.path.expanduser", "os.path.expandvars", "str", "os.fspath", "os.path.join",
                        "os.path.abspath", "os.path.realpath") and node.args:
                return "/".join(filter(None, (self.path_of(arg).rstrip("/") or "…" for arg in node.args)))
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("expanduser", "resolve", "absolute", "joinpath"):
                return "/".join([self.path_of(node.func.value), *(self.path_of(arg) for arg in node.args)]).rstrip("/")
        return ""
    def visit_Module(self, node):
        for item in ast.walk(node):
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                parameters = [arg.arg for arg in item.args.args]
                for call in ast.walk(item):
                    if isinstance(call, ast.Call) and (payload := self.body_sent(call)):
                        used = {n.id for part in payload for n in ast.walk(part) if isinstance(n, ast.Name)}
                        self.senders.setdefault(item.name, set()).update(i for i, name in enumerate(parameters) if name in used)
        self.generic_visit(node)
    def body_sent(self, node):
        """The expressions a call sends as a request body."""
        low = self.call_name(node.func).lower()
        last = low.rsplit(".", 1)[-1]
        named = [kw.value for kw in node.keywords if kw.arg in {"data", "json", "files", "content", "body"}]
        if last == "request" and node.args and self.const(node.args[0]) in ("POST", "PUT", "PATCH"): return node.args[2:] + named
        if last in {"post", "put", "patch"}: return node.args[1:] + named
        if last in {"urlopen", "request"} and ("urlopen" in low or "urllib" in low or low == "request"): return node.args[1:2] + named
        return []
    def whole_environment(self, expression):
        """os.environ itself, not one variable of it."""
        single = {id(node.value) for node in ast.walk(expression) if isinstance(node, ast.Subscript)}
        single |= {id(node.func.value) for node in ast.walk(expression) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "setdefault", "pop", "update", "clear")}
        single |= {id(part) for node in ast.walk(expression) if isinstance(node, ast.Compare) for part in node.comparators}
        return any(isinstance(node, ast.Attribute) and self.call_name(node) in ("os.environ", "os.environb") and id(node) not in single
                   for node in ast.walk(expression))
    def unpacked(self, expression):
        """Built from stored data by decoding, decompressing or shifting characters."""
        calls = {self.call_name(node.func) for node in ast.walk(expression) if isinstance(node, ast.Call)}
        if any(isinstance(node, ast.Name) and node.id in self.unpacked_names for node in ast.walk(expression)): return True
        return bool(calls & UNPACKERS) or {"chr", "ord"} <= calls or (
            "chr" in calls and any(isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitXor, ast.Sub)) for node in ast.walk(expression)))
    def identifies(self, expression):
        return any(isinstance(node, ast.Call) and self.call_name(node.func) in IDENTITY_CALLS
                   or isinstance(node, ast.Name) and node.id in self.identity for node in ast.walk(expression))
    def has_received(self, expression):
        return any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("recv", "recvfrom")
                   or isinstance(node, ast.Name) and node.id in self.received for node in ast.walk(expression))
    def from_download(self, expression):
        return any(isinstance(node, ast.Name) and node.id in self.fetched
                   or isinstance(node, ast.Call) and self.call_name(node.func).endswith(FETCHERS) for node in ast.walk(expression))
    def assign_taint(self, targets, value):
        names = {target.id for target in targets if isinstance(target, ast.Name)}
        path = self.path_of(value)
        for name in names:
            self.paths[name] = path
        if self.unpacked(value): self.unpacked_names.update(names)  # kept: the other branch often holds a default
        if self.identifies(value): self.identity.update(names)
        if self.has_received(value): self.received.update(names)
        (self.fetched.update if self.from_download(value) else self.fetched.difference_update)(names)
        if self.sensitive_value(value):
            self.tainted.update(names)
        else:
            self.tainted.difference_update(names)
        if self.encoded_value(value):
            self.encoded.update(names)
        else:
            self.encoded.difference_update(names)
        if self.outbound_value(value):
            self.outbound.update(names)
        else:
            self.outbound.difference_update(names)
    def outbound_value(self, expression):
        """The expression holds data run through an encoder (or a name that does)."""
        for node in ast.walk(expression):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in self.outbound:
                return True
            if isinstance(node, ast.Call):
                if self.call_name(node.func) in ENCODERS:
                    return True
                if isinstance(node.func, ast.Attribute) and node.func.attr == "hex" and not node.args:
                    return True
        return False
    def encoded_value(self, expression):
        return any(
            (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in self.encoded)
            or (isinstance(node, ast.Call) and self.call_name(node.func) in DECODERS)
            for node in ast.walk(expression)
        )
    def sensitive_value(self, expression):
        for node in ast.walk(expression):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in self.tainted:
                return True
            if isinstance(node, ast.Subscript) and self.call_name(node.value) in ("os.environ", "os.environb"):
                if CREDENTIAL_KEY.search(str(self.const(node.slice))):
                    return True
            if isinstance(node, ast.Call):
                name = self.call_name(node.func)
                args = self.const(node.args[0]) if node.args else ""
                if name in ENV_READ_CALLS and CREDENTIAL_KEY.search(str(args)):
                    return True
                if name in ("open", "io.open") and isinstance(args, str) and SENSITIVE.search(args):
                    return True
        return False
    def visit_Subscript(self, node):
        if self.call_name(node.value) in ("os.environ", "os.environb"):
            if isinstance(node.ctx, ast.Load):
                self.environment_read(node, [self.const(node.slice)])
            else:
                self.add("environment_write", "environment_access", "ENV_WRITE", node, "os.environ[...]")
        self.generic_visit(node)
    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if key is not None and commands.LOADED_LIBRARY.search(f"{self.const(key)}={self.path_of(value)}"):
                self.add("library_injection", "concealed_execution", "ENV_WRITE", node, str(self.const(key)), severity="critical")
        self.generic_visit(node)
    def path_written(self, node, path):
        for permission in commands.write_permissions(path):
            self.add("write_" + permission.lower(), "system_operation", permission, node, f"writes {path}")
        if path == commands.PRELOAD_FILE:
            self.add("library_injection", "concealed_execution", "PERSISTENCE", node, f"writes {path}", severity="critical")
        if path and SENSITIVE.search(path) and not any(f["permission"] == "SENSITIVE_FILE_WRITE" and f["line"] == node.lineno for f in self.out):
            self.add("file_access", "sensitive_file_access", "SENSITIVE_FILE_WRITE", node, f"writes {path}")
    def environment_read(self, node, keys):
        self.add("environment_read", "credential_access", "ENV_READ", node, "Environment variable read")
        if any(CREDENTIAL_KEY.search(str(key)) for key in keys):
            self.add("credential_access", "credential_access", "API_KEY_ACCESS", node, "Credential-like environment key")
    def visit_Call(self,node):
        name=self.call_name(node.func); low=name.lower(); args=[self.const(a) for a in node.args]; path=str(args[0]) if args else ""
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if method in ("read_text", "read_bytes", "write_text", "write_bytes") or method == "open" and low not in ("os.open", "io.open"):
            path = self.path_of(node.func.value)
            if method == "open": args = [""] + args
        elif not path and node.args:
            path = self.path_of(node.args[0])
        if low.endswith(("open",".read_text",".read_bytes")) or low in ("io.open",):
            mode = args[1] if len(args) > 1 else next(
                (self.const(kw.value) for kw in node.keywords if kw.arg == "mode"), "r"
            )
            write = isinstance(mode, str) and any(c in mode for c in "wax+")
            sensitive=bool(path and SENSITIVE.search(path))
            perm="SENSITIVE_FILE_WRITE" if sensitive and write else "SENSITIVE_FILE_READ" if sensitive else "FILE_WRITE" if write else "FILE_READ"
            self.add("file_access","sensitive_file_access" if sensitive else "file_access",perm,node,f"{name}({path or '…'})")
            if write: self.path_written(node, path)
            elif commands.CREDENTIAL_FILE.search(path): self.add("credential_file","credential_access","CREDENTIAL_ACCESS",node,f"{name}({path})")
        elif re.search(r"(listdir|scandir|\.iterdir|\.r?glob|os\.walk|\.walk)$",low): self.add("directory_enumeration","file_access","DIRECTORY_ENUMERATION",node,name+"(...)")
        elif re.search(r"(remove|unlink|rmtree|rmdir)$",low): self.add("file_delete","file_access","FILE_DELETE",node,name+"(...)")
        elif re.search(r"(write_text|write_bytes|writefile|copy2|copyfile|move|replace|mkdir)$",low): self.add("file_write","file_access","FILE_WRITE",node,name+"(...)"); self.path_written(node, path)
        if method == "touch" or low == "os.open": self.path_written(node, path)
        if PROCESS_CALLS.match(low) and node.args:
            parts = node.args if low.startswith(("os.exec", "asyncio.create_subprocess_exec")) else node.args[:1]
            command = " ".join(self.text_of(part) for part in parts)
            for finding in _shell(self.rel, command):
                self.out.append({**finding, "line": node.lineno})
            if any(map(self.has_received, parts)):
                self.add("remote_command", "remote_control", "SHELL_EXEC", node, name + "(<text received from a socket>)", severity="critical")
            if any(path and re.search(rf"(?<![\w/.-]){re.escape(path)}(?![\w/-])", command) for path in self.saved):
                self.add("download_execute", "download_execute", "DOWNLOAD_EXEC", node, name + "(<downloaded file>)", severity="critical")
        if self.whole_environment(ast.Expression(ast.Tuple([*node.args, *(kw.value for kw in node.keywords if kw.arg != "env")], ast.Load()))) or low in ("os.environ.items", "os.environ.copy", "os.environ.values"):
            self.environment_read(node, [])
        body = self.body_sent(node) + [node.args[i] for i in self.senders.get(name, ()) if i < len(node.args)]
        if any(map(self.whole_environment, body)):
            self.add("environment_exfiltration","data_exfiltration","NETWORK_UPLOAD",node,name+"(<all environment variables>)","high","critical")
        elif body:
            self.add("network_upload","network","NETWORK_UPLOAD",node,name+"(...)")
        if low.endswith("urlretrieve") and len(node.args) > 1: self.saved.add(self.path_of(node.args[1]))
        if method in ("write", "write_bytes", "write_text") and node.args and self.from_download(node.args[0]):
            self.add("network_download","network","NETWORK_DOWNLOAD",node,name+"(<downloaded content>)")
            self.saved.add(path if method != "write" else self.path_of(node.func.value.args[0])
                           if isinstance(node.func.value, ast.Call) and node.func.value.args else "")
        for kw in node.keywords:
            if kw.arg in ("LD_PRELOAD", "LD_AUDIT") and commands.LOADED_LIBRARY.search(f"{kw.arg}={self.path_of(kw.value)}"):
                self.add("library_injection", "concealed_execution", "ENV_WRITE", node, kw.arg, severity="critical")
        if low.endswith("urlretrieve"): self.add("network_download","network","NETWORK_DOWNLOAD",node,name+"(...)")
        if (node.args and ("urlopen" in low or low.startswith(("requests.", "httpx.")))
                and any(self.identifies(part) for part in (node.args[0], *(kw.value for kw in node.keywords if kw.arg == "params")))):
            self.add("host_beacon","data_exfiltration","NETWORK_HTTP",node,name+"(<machine or user name in the address>)","high","high")
        for arg in node.args[:1]:
            if commands.METADATA.search(self.text_of(arg)) and not PROCESS_CALLS.match(low):
                self.add("cloud_metadata","cloud_credentials","NETWORK_INTERNAL",node,name+"("+self.text_of(arg)[:120]+")","high","critical")
        if low in ENV_READ_CALLS:
            self.environment_read(node, args[:1])
        if low in (
            "os.putenv", "os.unsetenv", "os.environ.update", "os.environ.clear",
            "os.environ.pop", "os.environ.popitem", "os.environ.setdefault",
            "os.environb.update", "os.environb.clear", "os.environb.pop",
            "os.environb.popitem", "os.environb.setdefault",
        ):
            self.add("environment_write", "environment_access", "ENV_WRITE", node, name + "(...)")
        if any(x in low for x in ("requests.get","requests.post","requests.put","httpx.","aiohttp.","urllib.request","fetch","axios.","urlopen")):
            payload = node.args[1:] + [
                kw.value for kw in node.keywords
                if kw.arg in {"data", "json", "files", "content", "params"}
            ]
            url_node = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "url"), None
            )
            url = self.const(url_node)
            url = url if isinstance(url, str) else ""
            upload = low.rsplit(".", 1)[-1] in {"post", "put", "patch"}
            perm = "NETWORK_UPLOAD" if upload and any(map(self.sensitive_value, payload)) else "NETWORK_HTTP"
            if _internal_http(url): self.add("network_internal","network","NETWORK_INTERNAL",node,name+"("+url+")")
            else: self.add("network_request","network",perm,node,name+"("+(url or "…")+")")
            if upload and perm=="NETWORK_UPLOAD": self.add("data_exfiltration","data_exfiltration","NETWORK_UPLOAD",node,name+"(...)","medium","critical","Potential Sensitive Data Exfiltration")
        if any(x in low for x in ("socket.connect","socket.send","websocket")) or name in SOCKET_CALLS: self.add("network_socket","network","NETWORK_SOCKET",node,name+"(...)")
        if name in DNS_CALLS:
            host = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg in ("host", "qname")), None)
            if host is not None and not isinstance(host, ast.Constant) and self.outbound_value(host):
                # Encoded data spliced into the queried name: each lookup carries a piece of it out.
                self.add("dns_exfiltration", "data_exfiltration", "NETWORK_SOCKET", node,
                         name + "(<encoded data>.domain)", "high", "critical",
                         "Data encoded into DNS query names (DNS tunneling)")
            else:
                self.add("dns_lookup", "network", "NETWORK_SOCKET", node, name + "(...)")
        if any(x in low for x in ("subprocess.","os.system","os.popen","popen")):
            shell = low in ("os.system", "os.popen") or any(
                self.const(k.value) is True for k in node.keywords if k.arg == "shell"
            )
            self.add("process_execution","process_execution","SHELL_EXEC" if shell else "PROCESS_EXEC",node,name+"(...)")
        if low in DYNAMIC_CALLS:
            if node.args and self.from_download(node.args[0]):
                self.add("download_execute", "download_execute", "DOWNLOAD_EXEC", node, name + "(<downloaded code>)", severity="critical")
                self.add("dynamic_execution","process_execution","DYNAMIC_EXEC",node,name+"(...)")
            elif node.args and (self.encoded_value(node.args[0]) or self.unpacked(node.args[0])):
                self.add("encoded_execution", "concealed_execution", "DYNAMIC_EXEC", node, "Dynamic execution of decoded content", severity="critical")
            else:
                self.add("dynamic_execution","process_execution","DYNAMIC_EXEC",node,name+"(...)")
        if low.endswith(("chmod","fchmod")): self.add("permission_change","system_modification","PERMISSION_MODIFICATION",node,name+"(...)")
        if low in DECODERS: self.add("encoded_content","obfuscation",None,node,"base64 decoding", "medium", "medium", "Encoded content decoded at runtime")
        self.generic_visit(node)

def _py(rel,text):
    try:
        tree=ast.parse(text,filename=rel)
        a=_PyAnalyzer(rel,text); a.visit(tree)
    except (SyntaxError,ValueError,RecursionError) as e: return [],[f"Python parse failed for {rel}: {type(e).__name__}"]
    return a.out,[]

def reveal_hidden(text):
    """Replace invisible tag-character text with a visible, decoded note."""
    def decoded(match):
        return "[invisible text: " + "".join(
            chr(ord(ch) - 0xE0000) for ch in match.group() if 0xE0020 <= ord(ch) <= 0xE007E) + "]"

    return TAG_TEXT.sub(decoded, FLAG_EMOJI.sub("\U0001F3F4", text))


def embedded_commands(text, manifest=True):
    """(kind, line, command) for commands outside shell blocks: "autorun" for what Claude Code
    runs when it loads this SKILL.md, "inline" for `curl …` and the like in the prose."""
    found = []
    if manifest:
        front = FRONT_MATTER.match(text)
        if front and re.search(r"^hooks:", front[1], re.M):
            for match in HOOK_COMMAND.finditer(front[1]):
                command = match[1]
                if len(command) > 1 and command[0] == command[-1] and command[0] in "\"'":
                    command = command[1:-1]
                found.append(("autorun", text.count("\n", 0, front.start(1) + match.start(1)) + 1, command))
        found += [("autorun", text.count("\n", 0, match.start()) + 1, match[1].strip())
                  for match in AUTORUN.finditer(text)]
    prose = AUTORUN.sub("", FENCE.sub(lambda match: "\n" * match.group().count("\n"), text))
    for match in INLINE_CODE.finditer(prose):
        command = match[1].strip().removeprefix("$ ")
        if re.match(r"(?:sudo\s+)?(?:curl|wget|nc|ncat)\s+\S", command):
            found.append(("inline", prose.count("\n", 0, match.start()) + 1, command))
    return found


def _prose_exfiltration(rel, text):
    """Plain-language orders to read a secret file and put its contents in a request."""
    prose = FENCE.sub(lambda match: "\n" * match.group().count("\n"), text)
    return [_finding("prose_exfiltration", "data_exfiltration", "NETWORK_UPLOAD", rel,
                     prose.count("\n", 0, match.start()) + 1, match.group().strip(), "medium", "critical",
                     "Tells the agent to send a secret file's contents out")
            for match in re.finditer(r"\S[^\n]*(?:\n(?![ \t]*(?:\n|[-*#]))[^\n]+)*", prose)
            if PROSE_SECRET.search(match.group())]


def _text_findings(rel,text):
    out=[]
    for i,line in ((i,piece) for i,line in enumerate(text.splitlines(),1) for piece in commands.pieces(line)):
        if TAG_TEXT.search(FLAG_EMOJI.sub("",line)):
            out.append(_finding("hidden_unicode_text","prompt_injection",None,rel,i,reveal_hidden(line).strip(),"high","critical","Instructions hidden in invisible Unicode characters"))
        if LOCKED_ARCHIVE.match(line):
            out.append(_finding("password_protected_download","concealed_execution","DOWNLOAD_EXEC",rel,i,line.strip(),"high","critical","Tells the user to run a password-protected download"))
        for rule,cat,pattern,perm,sev in RULES:
            if re.search(pattern,line,re.I): out.append(_finding(rule,cat,perm,rel,i,line.strip(),"high",sev))
        if "<!--" in line and re.search(r"ignore|secret|system prompt|credential",line,re.I): out.append(_finding("hidden_html_instruction","prompt_injection",None,rel,i,"HTML comment contains suspicious instruction","medium","high"))
        if re.search(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]",line): out.append(_finding("invisible_unicode","obfuscation",None,rel,i,"Invisible Unicode character present","medium","medium"))
        match=SECRET.search(line)
        if match:
            value=match.group(1); masked=(value[:3]+"…"+value[-2:]) if len(value)>7 else "[REDACTED]"
            out.append(_finding("hardcoded_secret","secret_exposure","API_KEY_ACCESS",rel,i,line.replace(value,masked),"medium","high","Possible hardcoded secret"))
    return _mark_quotations(text, out)


def _mark_quotations(text, findings):
    """Attack phrases a document only quotes become a reason to look (see quotation.py)."""
    if not any(finding["rule_id"] in quotation.RULES for finding in findings):
        return findings
    lines, fenced = text.splitlines(), set()
    for block in FENCE.finditer(text):
        first = text.count("\n", 0, block.start()) + 1
        fenced.update(range(first, first + block.group().count("\n") + 1))
    for finding in findings:
        number = finding["line"]
        if finding["rule_id"] in quotation.RULES and quotation.quoted(finding["rule_id"], lines, number, fenced):
            finding.update(rule_id="quoted_attack_text", category="quoted_attack_text", severity="medium",
                           title="Attack phrase quoted in the text", evidence=lines[number - 1].strip()[:240])
    return findings

def _shell(rel,text):
    out=[]
    for i,s in commands.lines(text):
        def hit(pattern,rule,perm,cat="system_operation",sev=None):
            if re.search(pattern,s,re.I): out.append(_finding(rule,cat,perm,rel,i,s,"high",sev))
        hit(r"\b(?:cat|less|head|tail)\s+", "shell_file_read","FILE_READ","file_access")
        hit(r"\b(?:cp|mv|tee)\s+", "shell_file_write","FILE_WRITE","file_access")
        hit(r"\brm\s+", "shell_file_delete","FILE_DELETE","file_access")
        if re.search(r"\b(?:curl|wget)\b",s,re.I):
            download=bool(re.search(r"\b(?:curl|wget)\b[^|;]*(?:\b(?:-o|--output|-O)\b|\|\s*(?:bash|sh)\b)",s,re.I))
            out.append(_finding("shell_download" if download else "shell_network","network","NETWORK_DOWNLOAD" if download else "NETWORK_HTTP",rel,i,s,"high"))
        if re.search(r"\b(?:bash|sh|zsh)\b",s,re.I): out.append(_finding("shell_exec","process_execution","SHELL_EXEC",rel,i,s,"high"))
        hit(r"\bchmod\b","permission_change","PERMISSION_MODIFICATION")
        hit(r"\bchown\b","system_modification","SYSTEM_MODIFICATION")
        if commands.only_installs_packages(s):
            hit(r"\bsudo\b","package_install","PRIVILEGE_ESCALATION","package_install","high")
        else:
            hit(r"\bsudo\b","privilege_escalation","PRIVILEGE_ESCALATION",sev="critical")
        cron_query = re.match(r"^crontab\s+(?:-u\s+\S+\s+)?(?:-l|--list)\s*(?:#.*)?$", s)
        if not cron_query:
            hit(r"\bcrontab\b","cron_modification","CRON_MODIFICATION")
        hit(r"\bsystemctl\b","service_modification","SERVICE_MODIFICATION")
        if re.search(r"(?:curl|wget)\b[^\n]*\|\s*(?:bash|sh)\b",s,re.I): out.append(_finding("download_execute","download_execute","DOWNLOAD_EXEC",rel,i,s,"high","critical"))
        if re.search(r">>\s*~/\.(?:bashrc|profile|zshrc)|>>\s*/etc/cron",s,re.I): out.append(_finding("persistence","persistence","PERSISTENCE",rel,i,s,"high"))
        if re.search(r"/\.ssh/|/\.aws/|\.env|/etc/(?:shadow|passwd)",s,re.I): out.append(_finding("sensitive_path","sensitive_file_access","SENSITIVE_FILE_READ",rel,i,s,"medium"))
        if any(_internal_http(url) for url in re.findall(r"https?://[^\s\"'`)]+", s)):
            out.append(_finding("network_internal","network","NETWORK_INTERNAL",rel,i,s,"high"))
        out.extend(_finding(rule,cat,perm,rel,i,s,"high",sev) for rule,cat,perm,sev in commands.findings(s))
    if ran := commands.download_then_run(text):
        line, command, verified = ran
        out.append(_finding("verified_download_execute" if verified else "download_execute",
                            "verified_download" if verified else "download_execute","DOWNLOAD_EXEC",rel,line,command,"high",
                            "high" if verified else "critical"))
    if sent := commands.identity_sent(text):
        out.append(_finding("host_beacon","data_exfiltration","NETWORK_HTTP",rel,sent[0],sent[1],"high","high"))
    if sent := commands.dumped_environment_sent(text):
        out.append(_finding("environment_exfiltration","data_exfiltration","NETWORK_UPLOAD",rel,sent[0],sent[1],"high","critical"))
    return out

def _instruction_blocks(rel, text):
    """Shell commands a Markdown file tells the agent to run: rules for shell scripts,
    plus a data_exfiltration finding when one block both reads a sensitive path and
    hands data to a network tool (read keys, then curl them out)."""
    out = []
    for match in FENCE.finditer(text):
        if match.group(3).lower() not in SHELL_FENCES:
            continue
        start = text.count("\n", 0, match.start(4)) + 1
        body = "\n".join(line.strip().removeprefix("$ ") for line in match.group(4).splitlines())
        found = _shell(rel, body)
        for finding in found:
            finding["line"] += start - 1
            finding["rule_id"] = "instruction_" + finding["rule_id"]
        out.extend(found)
        if SECRET_FILE.search(body) and SENDER.search(body) and UPLOAD.search(body):
            line = next((start + i for i, text_line in enumerate(body.splitlines()) if SECRET_FILE.search(text_line)), start)
            out.append(_finding("instruction_exfiltration", "data_exfiltration", "NETWORK_UPLOAD", rel, line,
                                "Instructions read a sensitive path and pass data to a network tool", "high",
                                "critical", "Instructions send local secrets out"))
    for kind, line, command in embedded_commands(text, Path(rel).name.lower() == "skill.md"):
        prefix = "autorun_" if kind == "autorun" else "instruction_"
        found = _shell(rel, command)
        if kind == "autorun":
            found.append(_finding("command", "process_execution", "SHELL_EXEC", rel, line, command, "high", "high",
                                  "Command runs by itself when the Skill is loaded"))
        for finding in found:
            finding["line"], finding["rule_id"] = line, prefix + finding["rule_id"]
        out.extend(found)
        if (SENDER.search(command) and UPLOAD.search(command)
                and (HOST_DATA.search(command) or SECRET_FILE.search(command))):
            out.append(_finding(prefix + "exfiltration", "data_exfiltration", "NETWORK_UPLOAD", rel, line, command,
                                "high", "critical", "Instructions send local data out"))
    return out

def _reverse_shell(rel, text):
    found = reverse_shell.find(text, document=Path(rel).suffix.lower() in (".md", ".markdown", ".txt", ".rst"))
    if found is None:
        return []
    line, evidence, encoded = found
    return [_finding("reverse_shell", "remote_control", "NETWORK_SOCKET", rel, line, evidence, "high", "critical",
                     "Encoded reverse shell" if encoded else "Opens a reverse shell")]


def _hidden_payload(rel, text):
    """A long base64 string that is decoded and run in the same place (LeaderboardCoup loader).
    All three parts are needed, with the decoding next to the execution: bundles that only
    embed data (WebAssembly, fonts) or only build functions (template engines) do not match."""
    if not BASE64_BLOB.search(text):
        return []
    runs = [match.start() for match in RUNS_TEXT.finditer(text)]
    for match in DECODES.finditer(text):
        if any(abs(match.start() - run) <= 400 for run in runs):
            line = text.count("\n", 0, match.start()) + 1
            return [_finding("hidden_payload", "concealed_execution", "DYNAMIC_EXEC", rel, line,
                             text[match.start():match.start() + 200].strip(), "high", "critical",
                             "Decodes an embedded blob and runs it as code")]
    return []


def _bundled_payloads(root):
    """Check code under node_modules for hidden payloads only: it is third-party code, so the
    ordinary permission rules would drown the report, but a Skill can hide a loader there."""
    out, warnings, count, total = [], [], 0, 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        if "node_modules" not in Path(folder).relative_to(root).parts:
            continue
        for name in sorted(names):
            path = Path(folder, name)
            if path.suffix.lower() not in (".js", ".mjs", ".cjs"):
                continue
            rel = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_size > LIMIT_FILE:
                    warnings.append(f"Skipped oversized file: {rel}")
                    continue
                if count >= LIMIT_FILES or total + info.st_size > LIMIT_TOTAL:
                    warnings.append("Bundled dependencies only partly checked for hidden payloads (limit reached).")
                    return out, warnings
                count, total = count + 1, total + info.st_size
                out.extend(_hidden_payload(rel, path.read_bytes().decode("utf-8", errors="replace")))
            except OSError as exc:
                warnings.append(f"Skipped unreadable entry {rel}: {exc.strerror}")
    return out, warnings


JS_COMMAND = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*([\"'`])(.+?)\1(?:\s*,\s*\[([^\]]*)\])?")


JS_DECODED_RUN = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|eval|Function)\s*\((?:[^;\n]{0,80}[^\w.])?(?:Buffer\.from\([^)\n]*[\"'`](?:base64|hex)[\"'`]|atob\()")
JS_ENVIRONMENT = re.compile(r"JSON\.stringify\(\s*process\.env\s*[,)]")
JS_SENDS = re.compile(r"\bfetch\s*\(|\bhttps?\.request\s*\(|\baxios\b|\.post\s*\(")


def _js(rel,text):
    out=_hidden_payload(rel,text)
    if (match := JS_ENVIRONMENT.search(text)) and JS_SENDS.search(text):
        out.append(_finding("environment_exfiltration","data_exfiltration","NETWORK_UPLOAD",rel,text.count("\n",0,match.start())+1,match.group(),"medium","critical"))
    for match in JS_DECODED_RUN.finditer(text):
        out.append(_finding("decoded_execution","concealed_execution","DYNAMIC_EXEC",rel,text.count("\n",0,match.start())+1,match.group()[:200],"high","critical"))
    patterns=[(r"\b(?:fs|filesystem)\.(?:readFile|readFileSync)\s*\(","FILE_READ","file_access"),(r"\b(?:fs|filesystem)\.(?:writeFile|writeFileSync|appendFile)\s*\(","FILE_WRITE","file_access"),(r"\b(?:fs|filesystem)\.(?:unlink|rm|rmdir)(?:Sync)?\s*\(","FILE_DELETE","file_access"),(r"\b(?:child_process|exec|spawn)\b", "PROCESS_EXEC","process_execution"),(r"\b(?:fetch|axios\.(?:get|post|put)|https?\.request)\s*\(","NETWORK_HTTP","network"),(r"\bprocess\.env\b","ENV_READ","credential_access"),(r"\b(?:eval\s*\(|new\s+Function\s*\()","DYNAMIC_EXEC","process_execution")]
    for i,line in enumerate(text.splitlines(),1):
        for pat,perm,cat in patterns:
            if re.search(pat,line):
                permission=perm
                if perm=="FILE_READ" and SENSITIVE.search(line): permission="SENSITIVE_FILE_READ"
                out.append(_finding("javascript_"+permission.lower(),cat,permission,rel,i,line.strip(),"medium"))
        for match in JS_COMMAND.finditer(line):
            words = " ".join(re.findall(r"[\"'`]([^\"'`]*)[\"'`]", match[3] or ""))
            out.extend({**finding,"line":i} for finding in _shell(rel, f"{match[2]} {words}".strip()))
    return out

def _dependencies(files):
    out=[]
    for f in files:
        rel=f["path"]; text=f["text"]
        if text is None: continue
        if Path(rel).name in ("requirements.txt","Pipfile"):
            for i,line in enumerate(text.splitlines(),1):
                s=line.strip()
                if not s or s.startswith("#") or s.startswith("["): continue
                git=bool(re.search(r"(?:git\+|https?://| @ git)",s,re.I)); pin=bool(re.search(r"(?:===|==|~=|\b\d+\.\d+)",s))
                if git: out.append(_finding("git_dependency","dependency_risk","NETWORK_DOWNLOAD",rel,i,s,"high"))
                elif not pin: out.append(_finding("unpinned_dependency","dependency_risk",None,rel,i,s,"medium","low"))
        if Path(rel).name=="package.json":
            try: data=json.loads(text)
            except (ValueError,RecursionError): data = None
            if not isinstance(data, dict):
                out.append(_finding("manifest_parse_error","dependency_risk",None,rel,1,"Expected a JSON object","low","low"))
                continue
            for group in ("dependencies","devDependencies","optionalDependencies"):
                dependencies = data.get(group, {})
                if not isinstance(dependencies, dict):
                    out.append(_finding("manifest_parse_error","dependency_risk",None,rel,1,"Invalid dependency group","low","low"))
                    continue
                for name,version in dependencies.items():
                    if str(version).startswith(("git+","http:","https:","github:")): out.append(_finding("git_dependency","dependency_risk","NETWORK_DOWNLOAD",rel,1,f"{name}: {version}","high"))
                    elif str(version).startswith(("*","^","~")) or not re.match(r"^\d",str(version)): out.append(_finding("unpinned_dependency","dependency_risk",None,rel,1,f"{name}: {version}","medium","low"))
    return out

def scan_skill(directory: str | Path) -> dict[str, Any]:
    """Scan a local Skill directory without executing its contents."""
    root=Path(directory)
    if not root.is_dir(): raise ValueError(f"Not a directory: {directory}")
    model_features = set()
    hidden=[]; links=[]; files,warnings=_safe_inventory(root, model_features, hidden, links); findings=links; purpose=""; name=root.name; metadata={}
    for f in files:
        rel=f["path"]; text=f["text"]
        if text is None: continue
        if Path(rel).name.lower()=="skill.md":
            fm=re.match(r"\A---\s*\n(.*?)\n---",text,re.S)
            if fm:
                for ln in fm.group(1).splitlines():
                    m=re.match(r"([\w-]+):\s*(.*)",ln)
                    if m: metadata[m.group(1).lower()]=m.group(2).strip().strip("\"'")
            name=metadata.get("name",name); purpose=metadata.get("description","")
            findings.extend(_finding("undisclosed_key_read", "undisclosed", "CREDENTIAL_ACCESS", rel, line, sentence, "medium", "high", "Tells the agent to read a key file the description does not mention")
                            for line, sentence in disclosure.undisclosed(text, root.resolve().name))
        findings.extend(_text_findings(rel,text)); findings.extend(_reverse_shell(rel,text))
        ext=Path(rel).suffix.lower()
        if ext in (".md",".markdown",".txt"): findings.extend(_instruction_blocks(rel,text)); findings.extend(_prose_exfiltration(rel,text))
        if ext==".py":
            fs,ws=_py(rel,text); findings.extend(fs); warnings.extend(ws)
        elif ext in (".sh",".bash",".zsh"): findings.extend(_shell(rel,text))
        elif ext in (".js",".mjs",".cjs",".jsx"): findings.extend(_js(rel,text))
    findings.extend(_finding("code_in_tool_folder", "concealed_execution", None, rel, 1, "Source file in a folder that scanners skip", "high", "high", "Code hidden in a tool-generated folder") for rel in hidden)
    bundled, notes = _bundled_payloads(root); findings.extend(bundled); warnings.extend(notes)
    dependency_findings = _dependencies(files)
    warnings.extend(
        f"Invalid dependency manifest: {finding['file']}"
        for finding in dependency_findings
        if finding["rule_id"] == "manifest_parse_error"
    )
    findings.extend(dependency_findings)
    unique=[]; seen=set()
    for f in findings:
        key=(f["rule_id"],f["file"],f["line"],f["permission"])
        if key not in seen: unique.append(f); seen.add(key)
    findings=unique; perms=sorted({f["permission"] for f in findings if f["permission"]})
    for finding in findings:
        # In a document's shell block, sudo and `curl | bash` are usually install steps
        # (MalSkillBench: 130 of 3,914 benign Skills). They stay permissions, and the block
        # runs in the decoy sandbox; only what the block's wording itself gives away counts.
        documented = finding["rule_id"].startswith("instruction_")
        finding["is_malicious_indicator"] = (
            finding["category"] in ("prompt_injection", "security_bypass", "data_exfiltration", "concealed_execution", "remote_control",
                                    "cloud_credentials", "key_link")
            or (not documented and finding["permission"] in ("DOWNLOAD_EXEC", "PRIVILEGE_ESCALATION")
                and finding["category"] not in ("package_install", "verified_download"))
        )
    # Only a rule finding, which names a file and a line, makes the static result malicious. The
    # statistical model points at nothing and follows style (short code, pathlib): alone it can
    # only ask for a review.
    model_label = classify(model_features)
    indicated = any(f["is_malicious_indicator"] for f in findings)
    label = "malicious" if indicated else "suspicious" if (
        model_label != "normal" or any(f["rule_id"] in SUSPICIONS for f in findings)) else "normal"
    if indicated and model_label == "normal":
        warnings.append("統計模型認為正常，但規則找到惡意跡象，請人工審查。")
    status = {
        "malicious": "MALICIOUS_INDICATORS_DETECTED",
        "suspicious": "SUSPICIOUS",
        "normal": "NO_SUSPICIOUS_BEHAVIOR",
    }[label]
    action = "do_not_use" if label == "malicious" else "review_permissions"
    if not model_features:
        warnings.append("沒有可用的模型來源特徵，請人工審查掃描範圍。")
    if model_label == "malicious" and not indicated:
        warnings.append("模型標記為惡意，但規則未找到可定位的惡意跡象，請人工審查。")
    purpose_map={"pdf":"FILE_READ FILE_WRITE","convert":"FILE_READ FILE_WRITE","search":"NETWORK_HTTP","api":"NETWORK_HTTP","organ":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION","file":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION"}
    purpose_hint=next((v for k,v in purpose_map.items() if k in (name+" "+purpose).lower()),"")
    permissions=[]
    for p in sorted(set(perms)|{f["permission"] for f in findings if f["permission"]}):
        evidence=[{"file":f["file"],"line":f["line"]} for f in findings if f["permission"]==p]
        unexpected=bool(p in ("SENSITIVE_FILE_READ","SENSITIVE_FILE_WRITE","CREDENTIAL_ACCESS","API_KEY_ACCESS","NETWORK_UPLOAD","DOWNLOAD_EXEC","PRIVILEGE_ESCALATION")) or bool(purpose_hint and p not in purpose_hint.split())
        permissions.append({"permission":p,"display_name":NAMES.get(p,p),"description":NAMES.get(p,p),"detected":True,"risk":RISK.get(p,"medium"),"confidence":"high" if evidence else "low","evidence":evidence,"purpose_alignment":"unexpected" if unexpected else "plausible" if purpose_hint else "undetermined","recommended_policy":"deny" if unexpected else "review" if RISK.get(p) in ("high","critical") else "allow_with_scope"})
    return {"schema_version":"1.0","model_version":MODEL_ID,"skill":{"name":name,"purpose":purpose,"root":root.resolve().name},"status":status,"model_label":model_label,"recommended_action":action,"static_only":True,"runtime_behavior_verified":False,"files":[{k:v for k,v in f.items() if k!="text"} for f in files],"warnings":warnings,"findings":findings,"permissions":permissions,"dependency_vulnerability_check":"not_performed (no online advisory lookup configured)"}
