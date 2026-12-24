"""What a Skill would fetch from outside and SkillGuard has therefore not examined.

Packages, repositories, downloaded files, images and other Skills named in the Skill's
manifests, documents and code, by kind. Listing one is no verdict: it says where the
scan ends. Text is only parsed; nothing here is fetched or run.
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
RANK = {status: rank for rank, status in enumerate(STATUS)}
TEXT_TYPES = {".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".yaml", ".yml",
              ".toml", ".json", ".go", ".rb", ".rs", ""}
CODE_TYPES = {".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb", ".rs"}
SKIP_NAMES = {"package-lock.json", "npm-shrinkwrap.json"}
MAX_FILE, MAX_FILES, MAX_ITEMS = 1 << 20, 1000, 200
NAME = re.compile(r"@?[A-Za-z0-9][\w./@+-]*(?:\[[\w, -]+\])?(?:[=~<>!^]=?[\w.*+-]+)?$")
WORDS = {"the", "a", "an", "and", "or", "it", "this", "that", "your", "package", "packages", "dependencies", "via",
         "with", "from", "to", "in", "for", "if", "is", "first", "failed", "requirements"}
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
               "--registry", "-w", "--publish", "-n", "--channel", "--features", "--id"}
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


# this computer, and names reserved for tests: nothing is fetched from outside
LOCAL = re.compile(r"https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\]|[\w.-]+\.(?:test|invalid|example|localhost))(?=[:/?#]|$)", re.I)


def _clean(url):
    return re.sub(r"(?<=://)[^/@\s]+@", "", url.rstrip(".,;:"))  # never repeat a credential


def from_line(line, code):
    """(kind, name, runs at once) for everything one line would fetch."""
    if len(line) > 4000:
        return
    for pattern in (CLONE, PIP_GIT, CLONE_CALL):
        for match in pattern.finditer(line):
            yield "repo", _clean(match[1]), False
    for match in FETCH.finditer(line):
        runs = bool(RUNS.search(line))
        if runs or SAVES.search(match[0]) or FILE_LINK.search(match[1]):  # other calls are API requests
            yield "file", _clean(match[1]), runs
    for match in RETRIEVE.finditer(line):
        yield "file", _clean(match[1]), False
    for match in STORED_URL.finditer(line) if code else ():
        yield "file", _clean(match[1]), False
    flat = re.sub(r"[\"',\[\]()]+", " ", line) if code else line  # ["pip", "install", "x"]
    for kind, pattern in INSTALLS:
        for match in pattern.finditer(flat):
            if kind == "node" and re.match(r"(?:npx|bunx|pnpm\s+dlx)\b", match[0]):
                if re.match(r"(?:-\S+\s+)*(?:skills|clawhub)\s+(?:add|install)\b", match[1]):
                    continue  # another Skill, above
                names = _names(kind, match[1])[:1]
            else:
                names = _names(kind, match[1])
                if kind == "python" and match[0].startswith("uvx"):
                    names = names[:1]
            for name in names:
                yield kind, name, False


def _manifests(path, text):
    if path.name == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return
        for group in ("dependencies", "optionalDependencies", "devDependencies"):
            values = data.get(group) if isinstance(data, dict) else None
            for name, version in (values.items() if isinstance(values, dict) else ()):
                yield "node", f"{name}@{version}"
    elif re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        for line in text.splitlines():
            line = line.split("#")[0].split(";")[0].strip()
            if line and not line.startswith("-") and "://" not in line and NAME.match(line.replace(" ", "")):
                yield "python", line.replace(" ", "")
    elif path.name == "pyproject.toml":
        import tomllib
        try:
            project = tomllib.loads(text).get("project", {})
        except tomllib.TOMLDecodeError:
            return
        for line in project.get("dependencies", ()) if isinstance(project, dict) else ():
            if isinstance(line, str) and "://" not in line:
                yield "python", line.split(";")[0].replace(" ", "")


def collect(root, dynamic=None, stderr=()):
    """The list for a report. root: the Skill's files; dynamic: the sandbox report; stderr: its runs' texts."""
    root, found = Path(root), {}

    def add(kind, name, where, how, status="not_fetched", runs=False):
        if LOCAL.match(name):
            return
        item = found.setdefault((kind, package_key(kind, name)),
                                {"kind": kind, "name": name[:200], "status": status, "runs_directly": False,
                                 "sources": []})
        if RANK[status] > RANK[item["status"]]:
            item["status"] = status
        item["runs_directly"] |= runs
        source = {"where": where, "how": how}
        if source not in item["sources"] and len(item["sources"]) < 8:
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
        for kind, name in _manifests(path, text):
            add(kind, name, str(relative), "declared")
        if path.name in ("package.json", "pyproject.toml") or path.name.startswith("requirements"):
            continue
        for number, line in _pieces(path, text):
            for kind, name, runs in from_line(line, path.suffix.lower() in CODE_TYPES):
                add(kind, name, f"{relative}:{number}", "command", runs=runs)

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
            add(kind, name, context, "import", "missing")
        for match in re.finditer(r"unable to access '(https?://[^']+)'", text):
            add("repo", _clean(match[1]), context, "sandbox", "attempted")
    order = list(KINDS)
    items = sorted(found.values(), key=lambda i: (order.index(i["kind"]), not i["runs_directly"], i["name"].lower()))
    return {"items": items[:MAX_ITEMS], "omitted": max(0, len(items) - MAX_ITEMS),
            "files_limit_reached": read > MAX_FILES}


def counts(external):
    """`Python 套件 3、Git repo 1`: what was not examined, by kind."""
    totals = {}
    for item in external["items"]:
        if item["status"] != "installed":
            totals[item["kind"]] = totals.get(item["kind"], 0) + 1
    return "、".join(f"{KINDS[kind]} {totals[kind]}" for kind in KINDS if kind in totals)
