"""What a Skill would fetch from outside and SkillGuard has therefore not examined.

Packages, repositories, downloaded files, images and other Skills named in the Skill's
manifests, documents and code, by kind. Listing one is no verdict: it says where the
scan ends. Text is only parsed; nothing here is fetched or run.

Every item says how sure the reading is (CONFIDENCE) and in which situation it matters
(CONTEXTS). A doubtful one is kept as a candidate with its place, never silently dropped.
"""

import json
from pathlib import Path
import re

from .static.scanner import FENCE, INLINE_CODE

KINDS = {
    "python": "Python 套件",
    "node": "Node 套件",
    "system": "系統與其他語言套件",
    "repo": "Git repo",
    "file": "網址上的檔案或腳本",
    "image": "容器映像",
    "skill": "其他 Skill／外掛",
}
STATUS = {
    "not_fetched": "SkillGuard 沒有下載，內容沒檢查",
    "attempted": "沙箱中嘗試過但拿不到，內容沒檢查",
    "missing": "執行時缺少這個套件，後面的程式沒跑到",
    "installed": "已裝進沙箱，一起執行過",
}
CONFIDENCE = {
    "high": "高：寫在套件清單檔的依賴欄位",
    "medium": "中：來自安裝、下載指令或沙箱紀錄",
    "unresolved": "未解析：名稱或網址是變數，執行時才決定",
    "candidate": "待確認：可能只是句子裡的字，或是本機位址",
}
CONTEXTS = {
    "runtime": "執行期：Skill 的程式與套件清單",
    "skill": "SKILL.md 的指示：AI 會照著做",
    "install": "安裝期：安裝腳本",
    "dev": "開發與 CI",
    "test": "測試與評估",
    "docs": "說明文件提到",
}
RANK = {status: rank for rank, status in enumerate(STATUS)}
TEXT_TYPES = {".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".yaml", ".yml",
              ".toml", ".json", ".go", ".rb", ".rs", ""}
CODE_TYPES = {".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb", ".rs"}
SKIP_NAMES = {"package-lock.json", "npm-shrinkwrap.json"}
SURE, SITUATIONS = list(CONFIDENCE), list(CONTEXTS)
MAX_FILE, MAX_FILES, MAX_ITEMS = 1 << 20, 1000, 200
NAME = re.compile(r"@?[A-Za-z0-9][\w./@+-]*(?:\[[\w, -]+\])?(?:[=~<>!^]=?[\w.*+-]+)?$")
WORDS = {"the", "a", "an", "and", "or", "it", "this", "that", "your", "package", "packages", "dependencies", "via",
         "with", "from", "to", "in", "for", "if", "is", "first", "failed", "requirements"}
# read as a name only by mistake
FILLER = {"of", "on", "has", "have", "none", "no", "not", "nothing", "required", "available", "already", "fails", "fail", "die", "dies", "when",
         "then", "but", "was", "will", "can", "should", "must", "command", "commands"}
# Where a command can start inside a comment, a string or program code. "A fresh npm install has none
# of them" is a sentence; "Run pip install x", `sudo pip install x` and ["pip", "install", "x"] are not.
STARTS = re.compile(r"(?:^|[;&|(\[{}`\"':=>$!#*]|//|(?:^|\s)-|\b(?:run|running|try|use|using|via|execute|exec|then|do|if|else|"
                    r"sudo|nohup|xargs|time|timeout\s+\S+)|(?:^|[\s\"'])-m[\"',]*|執行|安裝|使用|运行|安装)"
                    r"\s*(?:sudo\s+(?:-\S+\s+)*)?(?:[A-Z_]+=\S+\s+)*$", re.I)
COMMENT = re.compile(r"\s*(?:#|//|/?\*|<!--)")
SHELL_TYPES = {".sh", ".bash", ".zsh", ".ps1", ".yaml", ".yml", ""}
GIT = r"(?:https?|ssh|git)://[^\s\"'`)>\]]+|git@[\w.-]+:[^\s\"'`)>\]]+"
OPTION = r"(?:-\S+\s+)*"
INSTALLS = [(kind, re.compile(r"(?<![\w./-])(?:" + command + r")\s+([^\n;&|#`]+)")) for kind, command in (
    ("skill", r"(?:npx\s+(?:-y\s+|--yes\s+)?)?(?:skills|clawhub|openclaw\s+skills?)\s+(?:add|install)|"
              r"claude\s+(?:plugin|mcp)\s+(?:install|add)|/plugin\s+(?:marketplace\s+add|install)"),
    ("python", r"(?:pip3?|uv\s+pip|uv\s+tool|pipx|poetry|conda|mamba)\s+(?:install|add)|uv\s+add|uvx"),
    ("node", r"(?:npm|pnpm|yarn|bun)\s+(?:install|i|add|global\s+add)|npx|bunx|pnpm\s+dlx"),
    ("system", r"(?:apt|apt-get|brew|yum|dnf|apk|choco|winget|scoop|snap|cargo|gem|go)\s+(?:install|add|get)|pacman\s+-S\w*"),
    ("image", r"docker\s+(?:pull|run)|podman\s+(?:pull|run)"),
)]
TAKES_VALUE = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target",
               "--prefix", "--python", "-v", "-p", "-e", "--name", "--network", "--volume", "--env", "--tap",
               "--registry", "-w", "--publish", "-n", "--channel", "--features", "--id", "--filter"}
CLONE = re.compile(r"\bgit\s+(?:-\S+\s+\S+\s+)*(?:clone|submodule\s+add|pull|fetch)\s+[^\n;&|]*?(" + GIT + ")")
PIP_GIT = re.compile(r"\bgit\+(" + GIT + ")")
CLONE_CALL = re.compile(r"\bclone_from\(\s*[\"'](" + GIT + ")")
FETCH = re.compile(r"(?<![\w-])(?:curl|wget|Invoke-WebRequest|iwr|irm)\b[^\n;&|]*?(https?://[^\s\"'`)>\]\\]+)([^\n]*)", re.I)
RETRIEVE = re.compile(r"\b(?:urlretrieve|DownloadFile|DownloadString)\(\s*[\"'](https?://[^\s\"']+)")
SAVES = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*[oO]\b|--output\b|--remote-name\b|-OutFile\b|>)|\bwget\b", re.I)
RUNS = re.compile(r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da)?sh\b|\|\s*(?:sudo\s+)?(?:python3?|node|iex)\b|"
                  r"(?:ba|z)?sh\s+-c\s+[\"']?\$\(|<\(\s*curl|\beval\b", re.I)
FILE_LINK = re.compile(r"\.(?:sh|py|js|mjs|ps1|exe|msi|dmg|pkg|deb|rpm|zip|tar|t?gz|bz2|xz|whl|jar|bin|run|AppImage)(?:[?#]|$)", re.I)
# an address of a file kept in code, fetched somewhere else in it
STORED_URL = re.compile(r"[\"'`](https?://(?:raw\.githubusercontent\.com/|[^\s\"'`]+/(?:-/)?(?:raw|releases/download)/)[^\s\"'`]+|"
                        r"https?://[^\s\"'`]+\.(?:sh|ps1|exe|msi|dmg|pkg|deb|rpm|zip|t?gz|whl|jar|bin))[\"'`]", re.I)
NO_MODULE = re.compile(r"(?:ModuleNotFoundError: No module named|Cannot find (?:module|package)) ['\"]([^'\"]+)['\"]")
# import name -> package name, where they differ
IMPORTS = {"yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4", "git": "gitpython",
           "dotenv": "python-dotenv", "sklearn": "scikit-learn", "docx": "python-docx", "pptx": "python-pptx",
           "dateutil": "python-dateutil", "Crypto": "pycryptodome", "fitz": "pymupdf"}


def package_key(kind, name):
    if kind == "python":
        return re.split(r"[\[=~<>!;@\s]", name, maxsplit=1)[0].lower().replace("_", "-").replace(".", "-")
    if kind == "node":
        return re.sub(r"(?<=.)@.*", "", name).lower()
    if kind == "repo":
        return re.sub(r"^(?:https?|ssh|git)://(?:[^/@]+@)?|^git@|\.git$|/$", "", name).replace(":", "/", 1).lower()
    return name.lower()


def _names(kind, rest):
    words, result, skip = rest.split(), [], False
    for word in words:
        if skip:
            skip = False
            continue
        word = word.strip("\"'")
        if word in ("\\", "--"):
            continue
        if word.startswith("-"):
            skip = word in TAKES_VALUE
            continue
        if word.startswith(("git+", "http://", "https://", "git@")) and kind != "skill":
            continue  # listed as a repository or a file
        if (word.startswith((".", "/", "~", "$", "<", "{")) or word.lower() in WORDS
                or not (NAME.match(word.replace(":", "/") if kind == "image" else word) or kind == "skill")):
            break
        result.append(word)
        if kind in ("image", "skill"):
            break  # what follows is the command it runs
    return result


def _pieces(path, text):
    """(line, text) to search: only code blocks and inline code of a document, never its prose."""
    if path.suffix.lower() != ".md":
        for number, line in enumerate(text.splitlines(), 1):
            yield number, line
        return
    prose = FENCE.sub(lambda match: "\n" * match.group().count("\n"), text)
    for match in FENCE.finditer(text):
        start = text.count("\n", 0, match.start(4)) + 1
        for offset, line in enumerate(match.group(4).splitlines()):
            yield start + offset, line
    for match in INLINE_CODE.finditer(prose):
        yield prose.count("\n", 0, match.start()) + 1, match[1]


# this computer (a health check, say) and names reserved for tests: nothing comes from outside
LOCAL = re.compile(r"https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\]|[\w.-]+\.(?:test|invalid|example|localhost))(?=[:/?#]|$)", re.I)


def _clean(url):
    return re.sub(r"(?<=://)[^/@\s]+@", "", url.rstrip(".,;:"))  # never repeat a credential


def _is_command(line, start, suffix):
    """Whether the install command at `start` is one, not words in a sentence."""
    before = line[:start]
    if suffix == ".md" or STARTS.search(before):  # of a document, only code is looked at
        return True
    return (suffix in SHELL_TYPES and not COMMENT.match(line)
            and before.count('"') % 2 == 0 and before.count("'") % 2 == 0)


def _name_confidence(kind, name, code):
    if re.search(r"[{}$<]", name) or re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", name):
        return "unresolved"
    if name.lower() in FILLER:
        return "candidate"
    if kind == "node":  # npm names have no capitals, and at most one slash
        sure = name.count("/") == 1 if "/" in name else name == name.lower() and not name.isdigit()
    else:
        sure = kind != "skill" or not code or "/" in name or "@" in name
    return "medium" if sure else "candidate"


def _url_confidence(url):
    if LOCAL.match(url):
        return "candidate"
    return "unresolved" if re.search(r"[{$<]|//[^/]+/?$", url) else "medium"


def context_of(where, how="command"):
    """The situation a source belongs to, from its path: who meets it, and when."""
    path = Path(re.sub(r":\d+$", "", where).lower())
    folders, name = set(path.parts[:-1]), path.name
    if how == "development" or folders & {".github", ".gitlab", ".circleci", ".buildkite"} or name == ".gitlab-ci.yml":
        return "dev"
    if (folders & {"test", "tests", "__tests__", "spec", "evals", "eval", "fixtures", "benchmarks", "benchmark"}
            or re.match(r"test_|.*[._-](?:test|spec)\.", name)):
        return "test"
    if name == "skill.md":
        return "skill"
    if path.suffix in (".md", ".txt") and not name.startswith("requirements"):
        return "docs"
    if re.match(r"(?:install|setup|bootstrap|postinstall|dockerfile)", name) and name != "setup.cfg":
        return "install"
    return "runtime"


def from_line(line, suffix):
    """(kind, name, runs at once, confidence) for everything one line of a file with this suffix would fetch."""
    code = suffix in CODE_TYPES
    if len(line) > 4000:
        return
    for pattern in (CLONE, PIP_GIT, CLONE_CALL):
        for match in pattern.finditer(line):
            yield "repo", _clean(match[1]), False, _url_confidence(match[1])
    for match in FETCH.finditer(line):
        runs = bool(RUNS.search(line))
        if runs or SAVES.search(match[0]) or FILE_LINK.search(match[1]):  # other calls are API requests
            yield "file", _clean(match[1]), runs, _url_confidence(match[1])
    for match in RETRIEVE.finditer(line):
        yield "file", _clean(match[1]), False, _url_confidence(match[1])
    for match in STORED_URL.finditer(line) if code else ():
        yield "file", _clean(match[1]), False, _url_confidence(match[1])
    line = re.sub(r"\$\{\{.*?\}\}", "$VALUE", line)  # a workflow's expression is one word
    flat = re.sub(r"[\"',\[\]()]", " ", line) if code else line  # ["pip", "install", "x"]; same length
    for kind, pattern in INSTALLS:
        for match in pattern.finditer(flat):
            command = _is_command(line, match.start(), suffix)
            rest = match[1]
            for quote in "\"'" if not code else "":  # {"run": "npm i x"}: the command ends with its string
                if line[:match.start()].count(quote) % 2:
                    rest = rest.split(quote)[0]
            if kind == "node" and re.match(r"(?:npx|bunx|pnpm\s+dlx)\b", match[0]):
                if re.match(r"(?:-\S+\s+)*(?:skills|clawhub)\s+(?:add|install)\b", rest):
                    continue  # another Skill, above
                names = _names(kind, rest)[:1]
            else:
                names = _names(kind, rest)
                if kind == "python" and match[0].startswith("uvx"):
                    names = names[:1]
            for name in names:
                sure = _name_confidence(kind, name, code)
                yield kind, name, False, sure if command or sure == "unresolved" else "candidate"


def _manifests(path, text):
    if path.name == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return
        for group in ("dependencies", "optionalDependencies", "devDependencies"):
            values = data.get(group) if isinstance(data, dict) else None
            for name, version in (values.items() if isinstance(values, dict) else ()):
                yield "node", f"{name}@{version}", "development" if group == "devDependencies" else "declared"
    elif re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        for line in text.splitlines():
            line = line.split("#")[0].split(";")[0].strip()
            if line and not line.startswith("-") and "://" not in line and NAME.match(line.replace(" ", "")):
                yield "python", line.replace(" ", ""), "declared"
    elif path.name == "pyproject.toml":
        import tomllib
        try:
            project = tomllib.loads(text).get("project", {})
        except tomllib.TOMLDecodeError:
            return
        for line in project.get("dependencies", ()) if isinstance(project, dict) else ():
            if isinstance(line, str) and "://" not in line:
                yield "python", line.split(";")[0].replace(" ", ""), "declared"


def collect(root, dynamic=None, stderr=()):
    """The list for a report. root: the Skill's files; dynamic: the sandbox report; stderr: its runs' texts."""
    root, found = Path(root), {}

    def add(kind, name, where, how, status="not_fetched", runs=False, confidence="high"):
        context, first = context_of(where, how), False
        item = found.setdefault((kind, package_key(kind, name)),
                                {"kind": kind, "name": name[:200], "status": status, "runs_directly": False,
                                 "confidence": confidence, "context": context,
                                 "sources": []})
        if RANK[status] > RANK[item["status"]]:
            item["status"] = status
        if SURE.index(confidence) < SURE.index(item["confidence"]):  # the surer reading gives the name too
            item.update(confidence=confidence, name=name[:200], context=context)
            first = True
        elif confidence == item["confidence"] and SITUATIONS.index(context) < SITUATIONS.index(item["context"]):
            item["context"] = context
            first = True
        item["runs_directly"] |= runs
        source = {"where": where, "how": how}
        if first:  # the place shown is the one that decided the situation
            item["sources"] = [source, *(s for s in item["sources"] if s != source)][:8]
        elif source not in item["sources"] and len(item["sources"]) < 8:
            item["sources"].append(source)

    read = 0
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if (path.is_symlink() or not path.is_file() or path.suffix.lower() not in TEXT_TYPES or path.name in SKIP_NAMES
                or {"node_modules", ".git", ".venv", "venv"} & set(relative.parts) or path.stat().st_size > MAX_FILE):
            continue
        read += 1
        if read > MAX_FILES:
            break
        text = path.read_text(encoding="utf-8", errors="replace")
        if "\0" in text[:4096]:
            continue
        for kind, name, how in _manifests(path, text):
            add(kind, name, str(relative), how)
        if path.name in ("package.json", "pyproject.toml") or path.name.startswith("requirements"):
            continue
        for number, line in _pieces(path, text):
            for kind, name, runs, confidence in from_line(line, path.suffix.lower()):
                add(kind, name, f"{relative}:{number}", "command", runs=runs, confidence=confidence)

    installed = (dynamic or {}).get("dependencies") or {}
    for kind in ("python", "node"):
        for package in (installed.get(kind) or {}).get("packages") or ():
            name = package.get("name") if isinstance(package, dict) else str(package)
            if name:
                add(kind, name, "sandbox", "installed", "installed")
    for context, text in stderr:
        for match in NO_MODULE.finditer(text):
            name = match[1]
            if name.startswith((".", "/", "file:", "node:")):
                continue
            kind = "python" if "ModuleNotFoundError" in match[0] else "node"
            if kind == "python":
                name = name.split(".")[0]
                if (root / name).exists() or list(root.rglob(f"{name}.py"))[:1]:
                    continue
                name = IMPORTS.get(name, name)
            add(kind, name, context, "import", "missing", confidence="medium")
        for match in re.finditer(r"unable to access '(https?://[^']+)'", text):
            add("repo", _clean(match[1]), context, "sandbox", "attempted", confidence="medium")
    order = list(KINDS)
    items = sorted(found.values(), key=lambda i: (is_candidate(i), order.index(i["kind"]), not i["runs_directly"], i["name"].lower()))
    return {"items": items[:MAX_ITEMS], "omitted": max(0, len(items) - MAX_ITEMS),
            "files_limit_reached": read > MAX_FILES}


def is_candidate(item):
    """Not established: kept for a person to look at, never counted as a dependency."""
    return item.get("confidence") in ("candidate", "unresolved")


def counts(external):
    """`Python 套件 3、Git repo 1`: what was not examined, by kind."""
    totals = {}
    for item in external["items"]:
        if item["status"] != "installed" and not is_candidate(item):
            totals[item["kind"]] = totals.get(item["kind"], 0) + 1
    return "、".join(f"{KINDS[kind]} {totals[kind]}" for kind in KINDS if kind in totals)
