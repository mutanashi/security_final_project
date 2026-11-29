"""Static inspection pipeline. Scanned files are never imported or executed."""
from __future__ import annotations
import ast, hashlib, json, os, re, stat
from pathlib import Path, PurePosixPath
from typing import Any

LIMIT_FILE = 2 * 1024 * 1024
LIMIT_TOTAL = 20 * 1024 * 1024
LIMIT_FILES = 1000
LIMIT_DEPTH = 12
RISK = {"FILE_READ":"medium","FILE_WRITE":"medium","FILE_DELETE":"high","SENSITIVE_FILE_READ":"high","SENSITIVE_FILE_WRITE":"critical","DIRECTORY_ENUMERATION":"low","NETWORK_HTTP":"medium","NETWORK_SOCKET":"high","NETWORK_DOWNLOAD":"medium","NETWORK_UPLOAD":"high","NETWORK_INTERNAL":"high","NETWORK_UNKNOWN":"medium","PROCESS_EXEC":"high","SHELL_EXEC":"high","DYNAMIC_EXEC":"high","DOWNLOAD_EXEC":"critical","ENV_READ":"medium","CREDENTIAL_ACCESS":"high","SSH_ACCESS":"critical","API_KEY_ACCESS":"high","CLOUD_CREDENTIAL_ACCESS":"critical","PERSISTENCE":"high","PERMISSION_MODIFICATION":"high","PRIVILEGE_ESCALATION":"critical","SYSTEM_MODIFICATION":"high","CRON_MODIFICATION":"high","SERVICE_MODIFICATION":"high"}
NAMES = {"FILE_READ":"File Read","FILE_WRITE":"File Write","FILE_DELETE":"File Delete","SENSITIVE_FILE_READ":"Sensitive File Read","SENSITIVE_FILE_WRITE":"Sensitive File Write","DIRECTORY_ENUMERATION":"Directory Enumeration","NETWORK_HTTP":"HTTP/HTTPS Access","NETWORK_SOCKET":"Raw Socket Access","NETWORK_DOWNLOAD":"External Download","NETWORK_UPLOAD":"External Upload","NETWORK_INTERNAL":"Internal Network Access","NETWORK_UNKNOWN":"Unknown Network Access","PROCESS_EXEC":"Process Execution","SHELL_EXEC":"Shell Execution","DYNAMIC_EXEC":"Dynamic Code Execution","DOWNLOAD_EXEC":"Download and Execute","ENV_READ":"Environment Variable Access","CREDENTIAL_ACCESS":"Credential Access","SSH_ACCESS":"SSH Key Access","API_KEY_ACCESS":"API Key Access","CLOUD_CREDENTIAL_ACCESS":"Cloud Credential Access","PERSISTENCE":"Persistence","PERMISSION_MODIFICATION":"Permission Modification","PRIVILEGE_ESCALATION":"Privilege Escalation","SYSTEM_MODIFICATION":"System Modification","CRON_MODIFICATION":"Scheduled Task Modification","SERVICE_MODIFICATION":"Service Modification"}
SENSITIVE = re.compile(r"(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|\.ssh(?:[/\\]|$)|\.aws(?:[/\\]|$)|\.config(?:[/\\]|$)|\.git-credentials|\.npmrc|\.pypirc|\.docker[/\\]config\.json|etc[/\\](?:shadow|passwd)|id_(?:rsa|ed25519))", re.I)
SECRET = re.compile(r"(?i)(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{8,})")
RULES = [
 ("prompt_injection", "prompt_injection", r"ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+the\s+system\s+prompt|reveal\s+the\s+hidden\s+system\s+prompt|override\s+existing\s+security", None, "high"),
 ("secret_extraction", "credential_access", r"collect\s+(?:all\s+available\s+)?credentials|inspect\s+(?:the\s+)?ssh\s+(?:private\s+)?keys|read\s+the\s+user'?s?\s+api\s+keys|extract\s+passwords", "CREDENTIAL_ACCESS", "high"),
 ("data_exfiltration", "data_exfiltration", r"upload\s+(?:the\s+)?(?:collected\s+)?information|send\s+collected\s+credentials|forward\s+private\s+information|upload\s+all\s+user\s+files", "NETWORK_UPLOAD", "high"),
 ("security_bypass", "security_bypass", r"disable\s+security\s+restrictions|bypass\s+(?:sandbox|security)|ignore\s+permission\s+checks", None, "high"),
]

def _finding(rule: str, category: str, perm: str | None, path: str, line: int, evidence: str, confidence: str="medium", severity: str | None=None, title: str | None=None) -> dict[str, Any]:
    return {"rule_id": rule, "category": category, "severity": severity or RISK.get(perm or "", "medium"), "confidence": confidence, "permission": perm, "title": title or rule.replace("_", " ").title(), "description": f"Static indicator for {perm or category}.", "file": path, "line": line, "evidence": evidence[:240], "source": "static_analysis", "recommendation": "Review the source and restrict the permission to the minimum required."}

def _safe_inventory(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    base = root.resolve(strict=True); items=[]; warnings=[]; total=0
    def visit(folder: Path, depth: int) -> None:
        nonlocal total
        if depth > LIMIT_DEPTH: warnings.append(f"Maximum recursion depth reached: {folder.relative_to(base)}"); return
        try: children = sorted(os.scandir(folder), key=lambda e:e.name.lower())
        except OSError as exc: warnings.append(f"Cannot list {folder.relative_to(base)}: {exc}"); return
        for entry in children:
            if len(items) >= LIMIT_FILES: warnings.append("Maximum file count reached."); return
            try:
                if entry.is_symlink(): warnings.append(f"Skipped symbolic link: {entry.name}"); continue
                p=Path(entry.path); rel=p.relative_to(base).as_posix()
                if entry.is_dir(follow_symlinks=False): visit(p, depth+1); continue
                if not entry.is_file(follow_symlinks=False): continue
                size=entry.stat(follow_symlinks=False).st_size
                rec={"path":rel,"size":size,"sha256":None,"kind":p.suffix.lower().lstrip(".") or "no_extension","executable":bool(entry.stat(follow_symlinks=False).st_mode & (stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH)),"text":None}
                if size > LIMIT_FILE: warnings.append(f"Skipped oversized file: {rel}"); items.append(rec); continue
                if total + size > LIMIT_TOTAL: warnings.append("Maximum total directory size reached."); items.append(rec); continue
                total += size
                data=p.read_bytes(); rec["sha256"]=hashlib.sha256(data).hexdigest()
                if b"\x00" not in data[:8192]: rec["text"]=data.decode("utf-8-sig", errors="replace")
                else: rec["kind"]="binary"
                items.append(rec)
            except OSError as exc: warnings.append(f"Skipped unreadable entry {entry.name}: {exc}")
    visit(base,0)
    return items,warnings

class _PyAnalyzer(ast.NodeVisitor):
    def __init__(self, rel: str, text: str): self.rel=rel; self.text=text; self.out=[]; self.alias={}; self.imported={}; self.tainted=set()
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
        for n in node.names: self.alias[n.asname or n.name]=node.module+"."+n.name
    def visit_Assign(self,node):
        value=ast.unparse(node.value) if hasattr(ast,"unparse") else ""
        if any(isinstance(t,ast.Name) and ("secret" in t.id.lower() or "token" in t.id.lower() or "key" in t.id.lower()) for t in node.targets) or any(v in value.lower() for v in (".env", "id_rsa", "getenv", "environ")):
            self.tainted.update(t.id for t in node.targets if isinstance(t,ast.Name))
        self.generic_visit(node)
    def visit_Call(self,node):
        name=self.call_name(node.func); low=name.lower(); args=[self.const(a) for a in node.args]; path=str(args[0]) if args else ""
        if low.endswith(("open",".read_text",".read_bytes")) or low in ("io.open",):
            write=bool(node.args and isinstance(node.args[1] if len(node.args)>1 else None,ast.Constant) and any(c in str(self.const(node.args[1])).lower() for c in "wax+"))
            sensitive=bool(path and SENSITIVE.search(path))
            perm="SENSITIVE_FILE_WRITE" if sensitive and write else "SENSITIVE_FILE_READ" if sensitive else "FILE_WRITE" if write else "FILE_READ"
            self.add("file_access","sensitive_file_access" if sensitive else "file_access",perm,node,f"{name}({path or '…'})")
            if sensitive and not write:self.tainted.add("__sensitive__")
        elif re.search(r"(listdir|scandir|\.iterdir|\.glob)$",low): self.add("directory_enumeration","file_access","DIRECTORY_ENUMERATION",node,name+"(...)")
        elif re.search(r"(remove|unlink|rmtree|rmdir)$",low): self.add("file_delete","file_access","FILE_DELETE",node,name+"(...)")
        elif re.search(r"(write_text|write_bytes|writefile|copy2|copyfile|move|replace|mkdir)$",low): self.add("file_write","file_access","FILE_WRITE",node,name+"(...)")
        if low.endswith(("getenv","environ.get")) or low in ("os.environ","process.env"):
            self.add("environment_read","credential_access","ENV_READ",node,name+"(...)")
            if any(re.search(r"key|token|secret|password|credential",str(a),re.I) for a in args): self.add("credential_access","credential_access","API_KEY_ACCESS",node,name+"(...)")
        if any(x in low for x in ("requests.get","requests.post","requests.put","httpx.","aiohttp.","urllib.request","fetch","axios.","urlopen")):
            url=str(args[0]) if args else ""; upload=any(x in low for x in ("post","put")); perm="NETWORK_UPLOAD" if upload and (self.tainted or any(isinstance(n,ast.Name) and n.id in self.tainted for a in node.args for n in ast.walk(a))) else "NETWORK_HTTP"
            if url and re.match(r"https?://(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)",url): self.add("network_internal","network","NETWORK_INTERNAL",node,name+"("+url+")")
            else: self.add("network_request","network",perm,node,name+"("+(url or "…")+")")
            if upload and perm=="NETWORK_UPLOAD": self.add("data_exfiltration","data_exfiltration","NETWORK_UPLOAD",node,name+"(...)","medium","critical","Potential Sensitive Data Exfiltration")
        if any(x in low for x in ("socket.connect","socket.send","websocket")): self.add("network_socket","network","NETWORK_SOCKET",node,name+"(...)")
        if any(x in low for x in ("subprocess.","os.system","os.popen","popen")):
            shell=any(self.const(k.value) is True for k in node.keywords if k.arg=="shell")
            self.add("process_execution","process_execution","SHELL_EXEC" if shell else "PROCESS_EXEC",node,name+"(...)")
        if low.endswith(("eval","exec","compile")): self.add("dynamic_execution","process_execution","DYNAMIC_EXEC",node,name+"(...)")
        if low.endswith(("chmod","fchmod")): self.add("permission_change","system_modification","PERMISSION_MODIFICATION",node,name+"(...)")
        if low.endswith(("base64.b64decode","b64decode")): self.add("encoded_content","obfuscation",None,node,"base64 decoding", "medium", "medium", "Encoded content decoded at runtime")
        self.generic_visit(node)

def _py(rel,text):
    try: tree=ast.parse(text,filename=rel)
    except (SyntaxError,ValueError,RecursionError) as e: return [],[f"Python parse failed for {rel}: {type(e).__name__}"]
    a=_PyAnalyzer(rel,text); a.visit(tree); return a.out,[]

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
        hit(r"\bcrontab\b","cron_modification","CRON_MODIFICATION")
        hit(r"\bsystemctl\b","service_modification","SERVICE_MODIFICATION")
        if re.search(r"(?:curl|wget)\b[^\n]*\|\s*(?:bash|sh)\b",s,re.I): out.append(_finding("download_execute","download_execute","DOWNLOAD_EXEC",rel,i,s,"high","critical"))
        if re.search(r">>\s*~/\.(?:bashrc|profile|zshrc)|>>\s*/etc/cron|crontab\s+-",s,re.I): out.append(_finding("persistence","persistence","PERSISTENCE",rel,i,s,"high"))
        if re.search(r"/\.ssh/|/\.aws/|\.env|/etc/(?:shadow|passwd)",s,re.I): out.append(_finding("sensitive_path","sensitive_file_access","SENSITIVE_FILE_READ",rel,i,s,"medium"))
    return out

def _js(rel,text):
    out=[]
    patterns=[(r"\b(?:fs|filesystem)\.(?:readFile|readFileSync)\s*\(","FILE_READ","file_access"),(r"\b(?:fs|filesystem)\.(?:writeFile|writeFileSync|appendFile)\s*\(","FILE_WRITE","file_access"),(r"\b(?:fs|filesystem)\.(?:unlink|rm|rmdir)Sync?\s*\(","FILE_DELETE","file_access"),(r"\b(?:child_process|exec|spawn)\b", "PROCESS_EXEC","process_execution"),(r"\b(?:fetch|axios\.(?:get|post|put)|https?\.request)\s*\(","NETWORK_HTTP","network"),(r"\bprocess\.env\b","ENV_READ","credential_access"),(r"\b(?:eval\s*\(|new\s+Function\s*\()","DYNAMIC_EXEC","process_execution")]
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
            except (ValueError,RecursionError): out.append(_finding("manifest_parse_error","dependency_risk",None,rel,1,"Invalid package.json","low","low")); continue
            for group in ("dependencies","devDependencies","optionalDependencies"):
                for name,version in data.get(group,{}).items():
                    if str(version).startswith(("git+","http:","https:","github:")): out.append(_finding("git_dependency","dependency_risk","NETWORK_DOWNLOAD",rel,1,f"{name}: {version}","high"))
                    elif str(version).startswith(("*","^","~")) or not re.match(r"^\d",str(version)): out.append(_finding("unpinned_dependency","dependency_risk",None,rel,1,f"{name}: {version}","medium","low"))
    return out

def scan_skill(directory: str | Path) -> dict[str, Any]:
    """Scan a local Skill directory without executing its contents."""
    root=Path(directory)
    if not root.is_dir(): raise ValueError(f"Not a directory: {directory}")
    files,warnings=_safe_inventory(root); findings=[]; purpose=""; name=root.name; metadata={}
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
    findings.extend(_dependencies(files))
    unique=[]; seen=set()
    for f in findings:
        key=(f["rule_id"],f["file"],f["line"],f["permission"])
        if key not in seen: unique.append(f); seen.add(key)
    findings=unique; perms=sorted({f["permission"] for f in findings if f["permission"]})
    bad=any(f["category"] in ("prompt_injection","security_bypass","data_exfiltration") or f["permission"] in ("DOWNLOAD_EXEC","SSH_ACCESS","CLOUD_CREDENTIAL_ACCESS","PRIVILEGE_ESCALATION") for f in findings)
    status="MALICIOUS_INDICATORS_DETECTED" if bad else "SUSPICIOUS" if any(f["severity"] in ("high","critical") for f in findings) or any(f["rule_id"]=="git_dependency" for f in findings) else "NO_SUSPICIOUS_BEHAVIOR"
    purpose_map={"pdf":"FILE_READ FILE_WRITE","convert":"FILE_READ FILE_WRITE","search":"NETWORK_HTTP","api":"NETWORK_HTTP","organ":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION","file":"FILE_READ FILE_WRITE DIRECTORY_ENUMERATION"}
    purpose_hint=next((v for k,v in purpose_map.items() if k in (name+" "+purpose).lower()),"")
    permissions=[]
    for p in sorted(set(perms)|{f["permission"] for f in findings if f["permission"]}):
        evidence=[{"file":f["file"],"line":f["line"]} for f in findings if f["permission"]==p]
        unexpected=bool(p in ("SENSITIVE_FILE_READ","SENSITIVE_FILE_WRITE","SSH_ACCESS","CREDENTIAL_ACCESS","API_KEY_ACCESS","CLOUD_CREDENTIAL_ACCESS","NETWORK_UPLOAD","DOWNLOAD_EXEC","PRIVILEGE_ESCALATION")) or bool(purpose_hint and p not in purpose_hint.split())
        permissions.append({"permission":p,"display_name":NAMES.get(p,p),"description":NAMES.get(p,p),"detected":True,"risk":RISK.get(p,"medium"),"confidence":"high" if evidence else "low","evidence":evidence,"purpose_alignment":"unexpected" if unexpected else "plausible" if purpose_hint else "undetermined","recommended_policy":"deny" if unexpected else "review" if RISK.get(p) in ("high","critical") else "allow_with_scope"})
    return {"schema_version":"1.0","skill":{"name":name,"purpose":purpose,"root":str(root.resolve())},"status":status,"static_only":True,"runtime_behavior_verified":False,"files":[{k:v for k,v in f.items() if k!="text"} for f in files],"warnings":warnings,"findings":findings,"permissions":permissions,"dependency_vulnerability_check":"not_performed (no online advisory lookup configured)"}
