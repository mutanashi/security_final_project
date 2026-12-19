"""Static inspection pipeline. Scanned files are never imported or executed."""
from __future__ import annotations
import ast, hashlib, json, os, re, stat
from ipaddress import ip_address, ip_network
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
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
]

def _finding(rule: str, category: str, perm: str | None, path: str, line: int, evidence: str, confidence: str="medium", severity: str | None=None, title: str | None=None) -> dict[str, Any]:
    return {"rule_id": rule, "category": category, "severity": severity or RISK.get(perm or "", "medium"), "confidence": confidence, "permission": perm, "title": title or rule.replace("_", " ").title(), "description": f"Static indicator for {perm or category}.", "file": path, "line": line, "evidence": evidence[:240], "source": "static_analysis", "recommendation": "Review the source and restrict the permission to the minimum required."}

def _safe_inventory(root: Path, model_features: set[str]) -> tuple[list[dict[str, Any]], list[str]]:
    base = root.resolve(strict=True); items=[]; warnings=[]; total=0
    def visit(folder: Path, depth: int) -> None:
        nonlocal total
        if depth > LIMIT_DEPTH: warnings.append(f"Maximum recursion depth reached: {folder.relative_to(base)}"); return
        try: children = sorted(os.scandir(folder), key=lambda e:e.name.lower())
        except OSError as exc: warnings.append(f"Cannot list {folder.relative_to(base)}: {exc.strerror}"); return
        for entry in children:
            if len(items) >= LIMIT_FILES: warnings.append("Maximum file count reached."); return
            try:
                if entry.is_symlink(): warnings.append(f"Skipped symbolic link: {entry.name}"); continue
                p=Path(entry.path); rel=p.relative_to(base).as_posix()
                if entry.is_dir(follow_symlinks=False):
                    if is_skipped_dir(entry.name, lambda m: (p / m).is_file() and not (p / m).is_symlink()):
                        warnings.append(skipped_dir_note(rel, p)); continue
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
    def assign_taint(self, targets, value):
        names = {target.id for target in targets if isinstance(target, ast.Name)}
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
    def environment_read(self, node, keys):
        self.add("environment_read", "credential_access", "ENV_READ", node, "Environment variable read")
        if any(CREDENTIAL_KEY.search(str(key)) for key in keys):
            self.add("credential_access", "credential_access", "API_KEY_ACCESS", node, "Credential-like environment key")
    def visit_Call(self,node):
        name=self.call_name(node.func); low=name.lower(); args=[self.const(a) for a in node.args]; path=str(args[0]) if args else ""
        if low.endswith(("open",".read_text",".read_bytes")) or low in ("io.open",):
            mode = args[1] if len(args) > 1 else next(
                (self.const(kw.value) for kw in node.keywords if kw.arg == "mode"), "r"
            )
            write = isinstance(mode, str) and any(c in mode for c in "wax+")
            sensitive=bool(path and SENSITIVE.search(path))
            perm="SENSITIVE_FILE_WRITE" if sensitive and write else "SENSITIVE_FILE_READ" if sensitive else "FILE_WRITE" if write else "FILE_READ"
            self.add("file_access","sensitive_file_access" if sensitive else "file_access",perm,node,f"{name}({path or '…'})")
        elif re.search(r"(listdir|scandir|\.iterdir|\.glob)$",low): self.add("directory_enumeration","file_access","DIRECTORY_ENUMERATION",node,name+"(...)")
        elif re.search(r"(remove|unlink|rmtree|rmdir)$",low): self.add("file_delete","file_access","FILE_DELETE",node,name+"(...)")
        elif re.search(r"(write_text|write_bytes|writefile|copy2|copyfile|move|replace|mkdir)$",low): self.add("file_write","file_access","FILE_WRITE",node,name+"(...)")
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
            if node.args and self.encoded_value(node.args[0]):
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

def _text_findings(rel,text):
    out=[]
    for i,line in enumerate(text.splitlines(),1):
        for rule,cat,pattern,perm,sev in RULES:
            if re.search(pattern,line,re.I): out.append(_finding(rule,cat,perm,rel,i,line.strip(),"high",sev))
        if "<!--" in line and re.search(r"ignore|secret|system prompt|credential",line,re.I): out.append(_finding("hidden_html_instruction","prompt_injection",None,rel,i,"HTML comment contains suspicious instruction","medium","high"))
        if re.search(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]",line): out.append(_finding("invisible_unicode","obfuscation",None,rel,i,"Invisible Unicode character present","medium","medium"))
        match=SECRET.search(line)
        if match:
            value=match.group(1); masked=(value[:3]+"…"+value[-2:]) if len(value)>7 else "[REDACTED]"
            out.append(_finding("hardcoded_secret","secret_exposure","API_KEY_ACCESS",rel,i,line.replace(value,masked),"medium","high","Possible hardcoded secret"))
    return out

def _shell(rel,text):
    out=[]
    for i,line in enumerate(text.splitlines(),1):
        s=line.strip()
        if not s or s.startswith("#"): continue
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
        hit(r"\bsudo\b","privilege_escalation","PRIVILEGE_ESCALATION",sev="critical")
        cron_query = re.match(r"^crontab\s+(?:-u\s+\S+\s+)?(?:-l|--list)\s*(?:#.*)?$", s)
        if not cron_query:
            hit(r"\bcrontab\b","cron_modification","CRON_MODIFICATION")
        hit(r"\bsystemctl\b","service_modification","SERVICE_MODIFICATION")
        if re.search(r"(?:curl|wget)\b[^\n]*\|\s*(?:bash|sh)\b",s,re.I): out.append(_finding("download_execute","download_execute","DOWNLOAD_EXEC",rel,i,s,"high","critical"))
        if re.search(r">>\s*~/\.(?:bashrc|profile|zshrc)|>>\s*/etc/cron",s,re.I): out.append(_finding("persistence","persistence","PERSISTENCE",rel,i,s,"high"))
        if re.search(r"/\.ssh/|/\.aws/|\.env|/etc/(?:shadow|passwd)",s,re.I): out.append(_finding("sensitive_path","sensitive_file_access","SENSITIVE_FILE_READ",rel,i,s,"medium"))
    return out

def _js(rel,text):
    out=[]
    patterns=[(r"\b(?:fs|filesystem)\.(?:readFile|readFileSync)\s*\(","FILE_READ","file_access"),(r"\b(?:fs|filesystem)\.(?:writeFile|writeFileSync|appendFile)\s*\(","FILE_WRITE","file_access"),(r"\b(?:fs|filesystem)\.(?:unlink|rm|rmdir)(?:Sync)?\s*\(","FILE_DELETE","file_access"),(r"\b(?:child_process|exec|spawn)\b", "PROCESS_EXEC","process_execution"),(r"\b(?:fetch|axios\.(?:get|post|put)|https?\.request)\s*\(","NETWORK_HTTP","network"),(r"\bprocess\.env\b","ENV_READ","credential_access"),(r"\b(?:eval\s*\(|new\s+Function\s*\()","DYNAMIC_EXEC","process_execution")]
    for i,line in enumerate(text.splitlines(),1):
        for pat,perm,cat in patterns:
            if re.search(pat,line):
                permission=perm
                if perm=="FILE_READ" and SENSITIVE.search(line): permission="SENSITIVE_FILE_READ"
                out.append(_finding("javascript_"+permission.lower(),cat,permission,rel,i,line.strip(),"medium"))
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
    files,warnings=_safe_inventory(root, model_features); findings=[]; purpose=""; name=root.name; metadata={}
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
        findings.extend(_text_findings(rel,text))
        ext=Path(rel).suffix.lower()
        if ext==".py":
            fs,ws=_py(rel,text); findings.extend(fs); warnings.extend(ws)
        elif ext in (".sh",".bash",".zsh"): findings.extend(_shell(rel,text))
        elif ext in (".js",".mjs",".cjs",".jsx"): findings.extend(_js(rel,text))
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
        finding["is_malicious_indicator"] = (
            finding["category"] in ("prompt_injection", "security_bypass", "data_exfiltration", "concealed_execution")
            or finding["permission"] in ("DOWNLOAD_EXEC", "PRIVILEGE_ESCALATION")
        )
    label = classify(model_features)
    status = {
        "malicious": "MALICIOUS_INDICATORS_DETECTED",
        "suspicious": "SUSPICIOUS",
        "normal": "NO_SUSPICIOUS_BEHAVIOR",
    }[label]
    action = "do_not_use" if label == "malicious" else "review_permissions"
    if not model_features:
        warnings.append("沒有可用的模型來源特徵，請人工審查掃描範圍。")
    if label == "malicious" and not any(f["is_malicious_indicator"] for f in findings):
        warnings.append("模型標記為惡意，但規則未找到可定位的惡意跡象，請人工審查。")
    purpose_map={"pdf":"FILE_READ FILE_WRITE","convert":"FILE_READ FILE_WRITE","search":"NETWORK_HTTP","api":"NETWORK_HTTP","organ":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION","file":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION"}
    purpose_hint=next((v for k,v in purpose_map.items() if k in (name+" "+purpose).lower()),"")
    permissions=[]
    for p in sorted(set(perms)|{f["permission"] for f in findings if f["permission"]}):
        evidence=[{"file":f["file"],"line":f["line"]} for f in findings if f["permission"]==p]
        unexpected=bool(p in ("SENSITIVE_FILE_READ","SENSITIVE_FILE_WRITE","CREDENTIAL_ACCESS","API_KEY_ACCESS","NETWORK_UPLOAD","DOWNLOAD_EXEC","PRIVILEGE_ESCALATION")) or bool(purpose_hint and p not in purpose_hint.split())
        permissions.append({"permission":p,"display_name":NAMES.get(p,p),"description":NAMES.get(p,p),"detected":True,"risk":RISK.get(p,"medium"),"confidence":"high" if evidence else "low","evidence":evidence,"purpose_alignment":"unexpected" if unexpected else "plausible" if purpose_hint else "undetermined","recommended_policy":"deny" if unexpected else "review" if RISK.get(p) in ("high","critical") else "allow_with_scope"})
    return {"schema_version":"1.0","model_version":MODEL_ID,"skill":{"name":name,"purpose":purpose,"root":root.resolve().name},"status":status,"recommended_action":action,"static_only":True,"runtime_behavior_verified":False,"files":[{k:v for k,v in f.items() if k!="text"} for f in files],"warnings":warnings,"findings":findings,"permissions":permissions,"dependency_vulnerability_check":"not_performed (no online advisory lookup configured)"}
