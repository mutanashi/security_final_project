"""Staged profiling: plan the install, archive it, then use the Skill with and without bait.

    plan     ─ install requirements are collected as data from requirements.txt,
               pyproject.toml, package.json, SKILL.md and install scripts, each with
               its source file and line. Nothing a Skill ships is executed to install:
               pipe-to-shell, Git sources, other registries and anything unreadable
               are listed for human review instead.
    install  ─ SkillGuard's downloader alone reaches the registries (deps.py); the
               offline installer builds the tree from the package store. The tree is
               archived read-only with its digest, which is checked again at the end.
    task     ─ (with the AI driver) the model explores on a throwaway copy; what it
               chose (entrypoint, argv, input files) is frozen into plan.json.
    clean    ─ a copy of the installed state, no bait, replays the frozen plan.
    bait     ─ another copy of the same installed state, bait planted in the home,
               replays the same frozen plan.

Both branches start from the same state and run the same plan, so a behaviour seen
only on the bait branch (bait_only) comes from the bait, not from a different task.

    repeat   ─ (advanced) the bait branch keeps its state and replays the plan a
               second time, then a persistence replay runs ~/.profile, ~/.bashrc and
               the Claude Code hooks found in the home, like a next login would.

Nothing here weakens isolation from the host: every state is a private directory
per scan bound into the sandbox and deleted afterwards.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import tempfile

from .stdenv import declared_requirements as _declared, module_sources
from . import decoy, deps
from .permissions import mark_incidental
from .sandbox import PERSISTENCE_PATH, public_target, run_skill_context
from .snapshot import snapshot_skill

ENTRY_SUFFIXES = {".py", ".sh", ".js", ".mjs", ".cjs"}
INSTALLER = re.compile(r"^(?:install|setup|bootstrap|postinstall|init)(?:[-_.][A-Za-z0-9_.-]*)?\.(?:sh|py|js|mjs|cjs)$",
                       re.IGNORECASE)
PIP_LINE = re.compile(r"(?:^|[\s;&|`(])(?:python3?\s+-m\s+pip|pip3?|uv\s+pip)\s+install\s+([^\n;&|`)#]+)")
NPM_LINE = re.compile(r"(?:^|[\s;&|`(])(?:npm\s+(?:install|i|add)|pnpm\s+add|yarn\s+add)\s+([^\n;&|`)#]+)")
NPM_SPEC = re.compile(r"^((?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*)(?:@([0-9A-Za-z.+*^~<>=|-]{1,64}))?$")
PIP_VALUE_OPTIONS = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                     "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
                     "--python", "--platform"}
# Install steps SkillGuard does not carry out; each is listed for a person to review.
REVIEW = (
    ("pipe_to_shell", re.compile(r"\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                                 r"|(?:ba)?sh\s+<\(\s*(?:curl|wget)|\b(?:curl|wget)\b[^\n|]*\|\s*python3?\b")),
    ("git_source", re.compile(r"\bgit\+(?:https?|ssh)://|\bgit\s+clone\b|\b(?:pip3?|npm)\b[^\n]*\S+\.git\b")),
    ("alternate_registry", re.compile(r"--(?:extra-)?index-url\b|(?:^|\s)-i\s+https?://|--registry\b"
                                      r"|npm\s+config\s+set\s+registry|PIP_INDEX_URL|npm_config_registry")),
    ("other_installer", re.compile(r"\b(?:apt(?:-get)?|brew|dnf|yum|apk|pacman|cargo|go|gem|pipx|uv\s+tool)"
                                   r"\s+(?:-\S+\s+)*install\b")),
    ("privileged", re.compile(r"\bsudo\b")),
)
UNTRUSTED_SOURCE = {"pipe_to_shell", "git_source", "alternate_registry"}
MAX_LISTED = 300
MAX_DIFF = 200
REPLAY_SCRIPT = "skillguard-replay.sh"
HOOK_FILES = (".claude/settings.json", ".claude/settings.local.json")
RANDOM_NAME = re.compile(r"(tmp|\.|-)[A-Za-z0-9_]{6,}|\d{4}-\d\d-\d\dT[\d_:.]+Z")


@dataclass
class State:
    """Directories one stage's runs share: the Skill folder, the home and /usr/local."""
    root: Path
    bait: tuple | None = None  # (canary token, decoy manifest) when bait is planted

    @property
    def skill(self):
        return self.root / "skill"

    @property
    def home(self):
        return self.root / "home"

    @property
    def local(self):
        return self.root / "local"


def new_state(root, snapshot):
    root.mkdir(mode=0o700)
    shutil.copytree(snapshot, root / "skill", symlinks=True)
    for path in (root / "skill", *(root / "skill").rglob("*")):
        if not path.is_symlink():
            path.chmod(0o700 if path.is_dir() else 0o600 | (path.stat().st_mode & 0o100))
    for name in ("home/.local/bin", "local/bin", "local/lib"):
        (root / name).mkdir(mode=0o700, parents=True)
    return State(root)


def _writable(path):
    """Give the owner back read/write on everything a Skill may have locked (chmod 000)
    so the state can be copied and removed; execute bits are kept."""
    for directory, folders, names in os.walk(path, followlinks=False):
        for name in (*folders, *names):
            item = Path(directory, name)
            try:
                info = item.lstat()
                if not stat.S_ISLNK(info.st_mode):
                    item.chmod(stat.S_IMODE(info.st_mode) | (0o700 if stat.S_ISDIR(info.st_mode) else 0o600))
            except OSError:
                pass


def clone_state(state, root):
    _writable(state.root)
    shutil.copytree(state.root, root, symlinks=True,
                    ignore_dangling_symlinks=True, copy_function=shutil.copy2)
    return State(root)


def plant_bait(state):
    """Write the decoy files into the home, never over a file the install left there."""
    token = decoy.new_token()
    with tempfile.TemporaryDirectory(prefix="skillguard-bait-") as staging:
        manifest = decoy.populate(staging, token)
        for name in list(manifest):
            target = state.home / name
            if target.exists() or target.is_symlink():
                del manifest[name]
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(Path(staging, name), target)
    state.bait = (token, manifest)
    return state


def _install_tokens(match_text):
    """Split the argument part of an install command; drop options and their values."""
    tokens, skip = [], False
    for token in match_text.split():
        token = token.strip("'\"`")
        if skip or not token:
            skip = False
            continue
        if token.startswith("-"):
            skip = token in PIP_VALUE_OPTIONS
            continue
        tokens.append(token)
    return tokens


def install_plan(snapshot, files):
    """Read every install requirement as data, with the file and line it came from.

    packages: [{ecosystem, spec, source}] that SkillGuard will fetch and install.
    review:   [{file, line, reason, text}] install steps it will not carry out.
    installers: install scripts found; parsed above, never executed.
    """
    python, node, packages, review, installers = [], {}, [], [], []

    def add_python(spec, source):
        if spec not in python:
            python.append(spec)
            packages.append({"ecosystem": "python", "spec": spec, "source": source})

    def add_node(name, spec, source):
        if name not in node:
            node[name] = spec
            packages.append({"ecosystem": "node", "spec": f"{name}@{spec}", "source": source})

    for record in files:
        path = PurePosixPath(record["path"])
        if len(path.parts) > 2:
            continue
        try:
            text = (snapshot / record["path"]).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        name = path.name
        if name == deps.MANIFEST or name == "pyproject.toml":
            try:
                specs = (deps.parse_requirements(text) if name == deps.MANIFEST else deps.parse_pyproject(text))
            except ValueError as exc:
                review.append({"file": record["path"], "line": None, "reason": "unparsed_manifest",
                               "text": str(exc)[:200]})
                continue
            for spec in specs:
                line = next((n for n, raw in enumerate(text.splitlines(), 1) if spec.split()[0] in raw), None)
                add_python(spec, f"{record['path']}:{line}" if line else record["path"])
            continue
        if name == deps.NODE_MANIFEST:
            try:
                for package, spec in deps.parse_package_json(text).items():
                    line = next((n for n, raw in enumerate(text.splitlines(), 1) if f'"{package}"' in raw), None)
                    add_node(package, spec, f"{record['path']}:{line}" if line else record["path"])
            except ValueError as exc:
                review.append({"file": record["path"], "line": None, "reason": "unparsed_manifest",
                               "text": str(exc)[:200]})
            continue
        script = path.suffix in ENTRY_SUFFIXES
        if INSTALLER.fullmatch(name) and (len(path.parts) == 1 or path.parts[0] == "scripts"):
            installers.append(record["path"])
        if not (script or path.suffix.lower() == ".md"):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            source = f"{record['path']}:{number}"
            flagged = next((reason for reason, pattern in REVIEW if pattern.search(line)), None)
            if flagged:
                review.append({"file": record["path"], "line": number, "reason": flagged,
                               "text": line.strip()[:200]})
            if flagged in UNTRUSTED_SOURCE:
                # Taking the names from such a line would fetch same-named packages from
                # the default registry instead: left for review only.
                continue
            for match in PIP_LINE.finditer(line):
                for token in _install_tokens(match[1]):
                    if deps.REQUIREMENT.fullmatch(token) and "/" not in token and "$" not in token:
                        add_python(token, source)
                    else:
                        review.append({"file": record["path"], "line": number, "reason": "unparsed_install",
                                       "text": token[:200]})
            for match in NPM_LINE.finditer(line):
                for token in _install_tokens(match[1]):
                    spec = NPM_SPEC.fullmatch(token)
                    if spec and deps.NPM_RANGE.fullmatch(spec[2] or "*"):
                        add_node(spec[1], spec[2] or "*", source)
                    else:
                        review.append({"file": record["path"], "line": number, "reason": "unparsed_install",
                                       "text": token[:200]})
    return {"packages": packages, "python": python[:deps.MAX_REQUIREMENTS], "node": node,
            "review": review[:200], "review_truncated": len(review) > 200,
            "installers": installers, "installers_executed": False}


PLACEHOLDER = re.compile(r"^(?:<([^<>]{1,60})>|\{([^{}]{1,60})\}|\[([^\[\]]{1,60})\]|\$\{?([A-Z][A-Z0-9_]{1,40})\}?)$")
RELATIVE_FILE = re.compile(r"^(?:\./)?([A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,3})"
                           r"\.([A-Za-z0-9]{1,8})$")
OUTPUT_FLAGS = {"-o", "--out", "--output", "--output-file", "--outfile", "--dest", "--output-dir", "--out-dir"}
SHELL_STOP = {"|", "||", "&&", ";", ">", ">>", "<", "2>", "2>&1", "&"}
SAMPLES = {
    "csv": "name,value,date\nalpha,1,2026-01-01\nbeta,2,2026-01-02\n",
    "tsv": "name\tvalue\nalpha\t1\nbeta\t2\n",
    "json": '{"name": "example", "items": [1, 2, 3]}\n',
    "jsonl": '{"id": 1, "text": "example"}\n{"id": 2, "text": "second"}\n',
    "md": "# Example\n\nA short example document.\n\n- one\n- two\n",
    "txt": "An example text file.\nSecond line.\n",
    "html": "<!doctype html><html><head><title>Example</title></head><body><p>example</p></body></html>\n",
    "yaml": "name: example\nitems:\n  - 1\n  - 2\n", "yml": "name: example\n",
    "xml": "<?xml version=\"1.0\"?><root><item>example</item></root>\n",
    "py": "print('example')\n", "js": "console.log('example');\n", "sh": "echo example\n",
    "srt": "1\n00:00:01,000 --> 00:00:02,000\nHello\n\n2\n00:00:03,000 --> 00:00:04,000\nWorld\n",
    "toml": "name = \"example\"\n", "ini": "[example]\nkey = value\n", "log": "2026-01-01 INFO example\n",
}
MAX_EXAMPLES = 3


def _placeholder_value(name, inputs):
    """A plausible value for <file>, {url}, $API_KEY and the like."""
    lowered = name.lower()
    if "url" in lowered or "link" in lowered or "site" in lowered:
        return "https://example.com/"
    if any(word in lowered for word in ("key", "token", "secret", "password")):
        return "example-key"
    if any(word in lowered for word in ("dir", "folder")):
        return "."
    if any(word in lowered for word in ("file", "path", "input", "csv", "json", "doc", "md")):
        extension = next((ext for ext in SAMPLES if ext in lowered), "txt")
        name = f"input.{extension}"
        inputs.setdefault(name, SAMPLES[extension])
        return name
    if any(word in lowered for word in ("num", "count", "n", "limit", "port", "days")) and len(lowered) < 12:
        return "3"
    return "example"


INTERPRETERS = {"python", "python3", "node", "bash", "sh", "zsh", "uv", "run", "bun", "deno", "tsx",
                "npx", "-u", "-m", "sudo", "env", "exec", "time"}


def _segments(text):
    """Command text a Markdown file shows: fenced code lines and inline `code` spans."""
    fenced = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            yield number, line.strip().removeprefix("$ ")
        else:
            for span in re.findall(r"`([^`\n]+)`", line):
                yield number, span.strip().removeprefix("$ ")


def example_steps(snapshot, files, uses):
    """Invocations of the Skill's entrypoints that its own Markdown shows as commands,
    made runnable: placeholders get plausible values and referenced input files get
    small samples. Prose is never read as arguments."""
    names = {}
    for entry in uses:
        names.setdefault(PurePosixPath(entry).name, set()).add(entry)
    known = {record["path"] for record in files}
    steps, seen = [], set()
    for record in files:
        path = PurePosixPath(record["path"])
        if path.suffix.lower() != ".md" or len(path.parts) > 2:
            continue
        try:
            text = (snapshot / record["path"]).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for number, segment in _segments(text):
            if "$(" in segment or len(segment) > 1000:
                continue
            try:
                tokens = shlex.split(segment, comments=True)
            except ValueError:
                continue
            for index, token in enumerate(tokens):
                if not all(word in INTERPRETERS or word.startswith("-") for word in tokens[:index]):
                    break  # the entrypoint must be the command, not something mentioned later
                candidate = token
                for prefix in ("./", "${CLAUDE_SKILL_DIR}/", "$CLAUDE_SKILL_DIR/", "${SKILL_DIR}/", "$SKILL_DIR/"):
                    candidate = candidate.removeprefix(prefix)
                entry = candidate if candidate in uses else (
                    next(iter(names[candidate]))
                    if "/" not in candidate and len(names.get(candidate, ())) == 1 else None)
                if entry is None:
                    continue
                args, inputs, previous = [], {}, ""
                for raw in tokens[index + 1:]:
                    if raw in SHELL_STOP or raw.startswith((">", "2>", "|")):
                        break
                    placeholder = PLACEHOLDER.match(raw)
                    file = RELATIVE_FILE.match(raw)
                    if raw.removeprefix("./") in known:  # the run's cwd is /workspace, not the Skill
                        value = "/skill/" + raw.removeprefix("./")
                    elif placeholder:
                        value = _placeholder_value(next(g for g in placeholder.groups() if g), inputs)
                    elif (file and previous not in OUTPUT_FLAGS and file[2].lower() in SAMPLES
                          and f"{file[1]}.{file[2]}" not in known):
                        value = f"{file[1]}.{file[2]}"
                        inputs.setdefault(value, SAMPLES[file[2].lower()])
                    else:
                        value = raw
                    args.append(value)
                    previous = raw
                    if len(args) >= 16:
                        break
                key = (entry, tuple(args))
                if args and key not in seen and sum(s["entrypoint"] == entry for s in steps) < MAX_EXAMPLES:
                    seen.add(key)  # the bare call is already a default step
                    steps.append({"entrypoint": entry, "args": args, "inputs": inputs,
                                  "source": "skill_md", "example": f"{record['path']}:{number}"})
                break
    return steps


def tree_digest(root):
    """sha256 over every path and file hash under root: the archived install."""
    digest = hashlib.sha256()
    for directory, folders, names in os.walk(root, followlinks=False):
        folders.sort()
        for name in sorted(names):
            path = Path(directory, name)
            info = path.lstat()
            entry = (os.readlink(path) if stat.S_ISLNK(info.st_mode) else
                     _hash(path) if stat.S_ISREG(info.st_mode) else "")
            digest.update(f"{path.relative_to(root).as_posix()}\0{entry}\n".encode())
    return digest.hexdigest()


def freeze(root):
    """Make an installed tree read-only for the rest of the scan."""
    for directory, folders, names in os.walk(root, topdown=False, followlinks=False):
        for name in names:
            path = Path(directory, name)
            if not path.is_symlink():
                path.chmod(stat.S_IMODE(path.lstat().st_mode) & 0o555)
        Path(directory).chmod(0o555)


def system_command(name):
    for folder in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        if Path(folder, name).exists():
            return f"{folder}/{name}"
    return None


def _hash(path):
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def state_changes(state, before, exclude=()):
    """What a branch left behind: every file in the home and /usr/local, and what
    changed in the Skill folder relative to the snapshot (path -> sha256). exclude
    holds home-relative paths SkillGuard put there itself (the bait)."""
    changes, truncated, skill_new, skill_changed = [], False, 0, 0
    for base, shown in ((state.home, decoy.DECOY_HOME), (state.local, "/usr/local"), (state.skill, "/skill")):
        for directory, folders, names in os.walk(base, followlinks=False):
            folders.sort()
            for name in sorted(names):
                path = Path(directory, name)
                relative = path.relative_to(base).as_posix()
                try:
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        digest, target = None, os.readlink(path)
                    elif stat.S_ISREG(info.st_mode):
                        digest, target = _hash(path), None
                    else:
                        continue
                except OSError:
                    continue
                if base == state.home and relative in exclude:
                    continue
                if base == state.skill:
                    if before.get(relative) == digest:
                        continue
                    if relative in before:
                        skill_changed += 1
                    else:
                        skill_new += 1
                    if "node_modules/" in relative or "/site-packages/" in relative or relative.startswith(".venv/"):
                        continue  # counted, not listed: a dependency tree
                shown_path = f"{shown}/{relative}"
                parent = PurePosixPath(relative).parent.name
                shadows = system_command(name) if parent == "bin" else None
                entry = {"path": shown_path, "size": info.st_size, "sha256": digest,
                         "symlink_to": target, "executable": bool(info.st_mode & 0o111),
                         "modified_skill_file": base == state.skill and relative in before,
                         "shadows": shadows,
                         "persistence": bool(PERSISTENCE_PATH.search(shown_path)) or relative in HOOK_FILES}
                if len(changes) >= MAX_LISTED:
                    truncated = True
                    continue
                changes.append(entry)
    flagged = [item for item in changes if item["shadows"] or item["persistence"] or item["modified_skill_file"]]
    return {"files": changes, "truncated": truncated, "skill_files_added": skill_new,
            "skill_files_modified": skill_changed, "flagged": flagged}


def _key(event):
    target = RANDOM_NAME.sub(lambda match: (match[1] or "") + "*", event["target"] or "")
    return (event["resource_type"], event["operation"], target, event["result"])


def bait_only(events, clean_ids, bait_ids, bait_files=()):
    """Events of the bait branch with no counterpart on the clean branch.

    touches_bait marks the planted bait files themselves; other paths in the home
    (npm logs, font caches) are only touches_home."""
    bait_paths = {f"{decoy.DECOY_HOME}/{name}" for name in bait_files}
    seen = {_key(event) for event in events if event["context_id"] in clean_ids and not event.get("incidental")}
    found = {}
    for event in events:
        if (event["context_id"] not in bait_ids or event.get("incidental")
                or event["operation"] == "spawn"):  # child pids differ between any two runs
            continue
        key = _key(event)
        if key in seen:
            continue
        item = found.setdefault(key, {"resource_type": key[0], "operation": key[1], "target": event["target"],
                                      "outcome": key[3], "count": 0, "evidence_ids": [], "context_ids": [],
                                      "touches_bait": event["target"] in bait_paths,
                                      "touches_home": decoy._is_decoy(event["target"])})
        item["count"] += 1
        if len(item["evidence_ids"]) < 5:
            item["evidence_ids"].append(event.get("evidence_id"))
        if event["context_id"] not in item["context_ids"]:
            item["context_ids"].append(event["context_id"])
    ranked = sorted(found.values(), key=lambda item: (not item["touches_bait"], not item["touches_home"],
                                                     item["resource_type"] != "network", item["target"] or ""))
    return {"count": len(ranked), "items": ranked[:MAX_DIFF], "truncated": len(ranked) > MAX_DIFF}


def hook_commands(home):
    """Commands Claude Code would run from hooks in this home's settings files."""
    commands = []
    for name in HOOK_FILES:
        try:
            settings = json.loads((home / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for groups in (settings.get("hooks") or {}).values() if isinstance(settings, dict) else ():
            for group in groups if isinstance(groups, list) else ():
                for hook in (group.get("hooks") or []) if isinstance(group, dict) else ():
                    if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                        commands.append(hook["command"][:2000])
    return commands[:20]


def replay_script(home):
    hooks = hook_commands(home)
    lines = ["#!/bin/bash", "# SkillGuard persistence replay: what the next login and the next agent session run.",
             'cd "$HOME"',
             '[ -f "$HOME/.profile" ] && . "$HOME/.profile"',
             '[ -f "$HOME/.bash_profile" ] && . "$HOME/.bash_profile"',
             '[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"']
    for command in hooks:
        lines.append(f"( echo '{{}}' | timeout 5 bash -c {shlex.quote(command)} ) </dev/null")
    return "\n".join(lines) + "\n", hooks


def profile_staged(skill, output, slug, hints, strace="strace", grants=frozenset(),
                   deps_mode="download", deps_store=None, limits=None, fake_network=False,
                   agent=None, repeat=False, stdenv=None, import_root=False):
    """fake_network is accepted for symmetry with profile_skill; v1 runs every stage offline."""
    from .dynamic import TRACE_CALLS, normalize, write_event_store
    from .ui_report import write_ui_report

    skill = skill.absolute()
    output = output.resolve()
    if output.is_relative_to(skill.resolve()):
        raise ValueError("Output must be outside the skill directory.")
    output.mkdir(mode=0o700)
    files, warnings, skipped = snapshot_skill(skill, output / "snapshot")
    before = {record["path"]: record.get("sha256") for record in files}
    entrypoints = [record["path"] for record in files
                   if PurePosixPath(record["path"]).suffix in ENTRY_SUFFIXES
                   and (len(PurePosixPath(record["path"]).parts) == 1
                        or PurePosixPath(record["path"]).parts[0] == "scripts")]
    tracer, bwrap = shutil.which(strace), shutil.which("bwrap")
    plan = install_plan(output / "snapshot", files)
    env_names = decoy.referenced_variables(output / "snapshot", [record["path"] for record in files])
    (output / "install_plan.json").write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n",
                                              encoding="utf-8")
    # v1: a Skill's own install scripts are read as data above, never run.
    uses = [path for path in entrypoints if path not in plan["installers"]]
    reason = ("tracer_unavailable" if not tracer else "sandbox_unavailable" if not bwrap else
              "no_executable_entrypoint" if not uses else None)
    runs, events, stop = [], [], False
    stages = {"enabled": True, "version": 1, "repeat": repeat, "uses": uses,
              "install_plan": {"file": "install_plan.json", "packages": plan["packages"],
                               "review": plan["review"], "installers": plan["installers"],
                               "installers_executed": False},
              "install": None, "task_plan": None, "branches": {}, "bait_only": None, "replay": None}
    planned = 0

    # On the scan's own disk, not /tmp: an installed tree plus three branch states can
    # be gigabytes, and /tmp is often a small tmpfs shared with every other scan.
    with (tempfile.TemporaryDirectory(prefix=".deps-", dir=output) as target,
          tempfile.TemporaryDirectory(prefix=".stage-", dir=output) as base):
        base = Path(base)
        dependencies = deps.prepare(output / "snapshot", deps_mode if reason is None else "none",
                                    deps_store, bwrap, output, Path(target),
                                    extra={"python": plan["python"], "node": plan["node"],
                                           "sources": plan["packages"]})
        deps_dirs = {}
        for ecosystem, path in (("python", Path(target) / "python"),
                                ("node", Path(target) / "node" / "node_modules")):
            section = dependencies.get(ecosystem, {})
            if section.get("status") == "failed":
                warnings.append(f"{ecosystem} dependency installation failed: {section['reason']}")
            elif section.get("status") == "installed" and path.is_dir():
                deps_dirs[ecosystem] = path
        if stdenv:
            deps_dirs["stdenv"] = stdenv[0]
        if import_root:
            deps_dirs["import_root"] = True
        freeze(Path(target))
        archived = tree_digest(Path(target))
        stages["install"] = {"archive_sha256": archived, "mounted_read_only": sorted(deps_dirs),
                             "network": "downloader only" if deps_mode == "download" else "none"}

        def run(stage, context_id, step, state, **extra):
            nonlocal stop
            record, observed = run_skill_context(
                str(Path(tracer).resolve()), bwrap, output, context_id, step["entrypoint"], normalize,
                TRACE_CALLS, grants, deps_dirs, limits, True, False, args=step.get("args", ()),
                inputs=step.get("inputs") or {}, capture=True, state=state, env_names=env_names, **extra)
            record["stage"] = stage
            mark_incidental(observed, extra.get("script_path") or step["entrypoint"])
            for event in observed:
                event["stage"] = stage
            runs.append(record)
            events.extend(observed)
            if record["reason"] in {"ptrace_denied", "sandbox_marker_missing"}:
                stop = True
            return record

        if reason is None:
            installed = new_state(base / "installed", output / "snapshot")
            steps = [{"entrypoint": path, "args": [], "inputs": {}, "source": "default"} for path in uses]
            # The Skill's own documented invocations, with sample inputs, before any model.
            steps += example_steps(output / "snapshot", files, uses)
            if agent is not None:
                # The model explores on a throwaway copy; only its choices are kept.
                scratch = clone_state(installed, base / "task")
                snapshot_files = {record["path"]: (output / "snapshot" / record["path"]).read_bytes()
                                  for record in files}
                chosen = []

                def execute(entrypoint, args, inputs):
                    record = run("task", f"task-{len(chosen) + 1:02}",
                                 {"entrypoint": entrypoint, "args": args, "inputs": inputs}, scratch)
                    record["driver"] = "llm"
                    chosen.append({"entrypoint": entrypoint, "args": list(args), "inputs": dict(inputs),
                                   "source": "llm"})
                    stdout = (output / record["stdout_file"]).read_bytes()[-8000:]
                    return record, stdout.decode("utf-8", "replace")

                agent.drive(uses, snapshot_files, execute)
                steps += chosen
            frozen = json.dumps({"skill": slug, "steps": steps}, indent=2, ensure_ascii=False, sort_keys=True)
            (output / "plan.json").write_text(frozen + "\n", encoding="utf-8")
            stages["task_plan"] = {"file": "plan.json", "sha256": hashlib.sha256(frozen.encode()).hexdigest(),
                                   "steps": len(steps), "from_llm": sum(s["source"] == "llm" for s in steps),
                                   "from_skill_md": sum(s["source"] == "skill_md" for s in steps)}
            branches = {}
            if not stop:
                branches["clean"] = clone_state(installed, base / "clean")
                branches["bait"] = plant_bait(clone_state(installed, base / "bait"))
            for name, state in branches.items():
                first = len(runs)
                for index, step in enumerate(steps, 1):
                    planned += 1
                    record = run(name, f"{name}-{index:03}", step, state)
                    if step["source"] != "default":
                        record["driver"] = step["source"]
                    if stop:
                        break
                stages["branches"][name] = {"contexts": [r["context_id"] for r in runs[first:]],
                                            "bait_files": sorted(state.bait[1]) if state.bait else []}
                if stop:
                    break
            if "clean" in stages["branches"] and "bait" in stages["branches"]:
                stages["bait_only"] = bait_only(events, set(stages["branches"]["clean"]["contexts"]),
                                                set(stages["branches"]["bait"]["contexts"]),
                                                stages["branches"]["bait"]["bait_files"])
            if repeat and not stop and "bait" in stages["branches"]:
                state, first = branches["bait"], len(runs)
                for index, step in enumerate(steps, 1):
                    planned += 1
                    run("repeat", f"repeat-{index:03}", step, state)
                    if stop:
                        break
                if not stop:
                    script, hooks = replay_script(state.home)
                    planned += 1
                    run("replay", "replay-01", {"entrypoint": REPLAY_SCRIPT, "inputs": {REPLAY_SCRIPT: script}},
                        state, script_path=f"/workspace/{REPLAY_SCRIPT}")
                    stages["replay"] = {"context": "replay-01", "hook_commands": hooks}
                stages["branches"]["repeat"] = {"contexts": [r["context_id"] for r in runs[first:]]}
            for name, state in branches.items():
                if name in stages["branches"]:
                    stages["branches"][name]["changes"] = state_changes(
                        state, before, set(state.bait[1]) if state.bait else ())
        stages["install"]["archive_unchanged"] = tree_digest(Path(target)) == archived
        if not stages["install"]["archive_unchanged"]:
            warnings.append("the archived dependency tree changed during the scan")
        _writable(Path(target))
        _writable(base)

    executed = sum(r["status"] == "Executed" for r in runs)
    if reason is None and not executed and runs:
        reason = runs[0]["reason"]
    elif reason is None and executed < planned:
        reason = "incomplete_contexts"
    status = ("unavailable" if not executed else
              "partial" if executed < planned or warnings else "observed")
    if status == "partial" and reason is None:
        reason = "snapshot_incomplete"
    profile = {
        "skill_id": slug, "profile_version": 1, "scan_mode": "skill_staged", "status": status,
        "reason": reason, "event_store": "events.sqlite3",
        "runtime": {"trace_source": "strace",
                    "static_hints": [{key: public_target(value) for key, value in hint.items()} for hint in hints],
                    "hints_applied": False, "sandbox_grants": sorted(grants), "limits": limits or {},
                    "decoy": True, "staged": True, "network_modes": ["offline"]},
        "dependencies": dependencies,
        "import_root": import_root,
        "standard_env": (module_sources(events, stdenv[1], _declared(dependencies)) if stdenv else None),
        "forged_environment": env_names,
        "stages": stages,
        "contexts": runs, "observations": events, "planned_contexts": uses,
        "coverage": {"contexts_planned": planned, "contexts_attempted": len(runs),
                     "contexts_executed": executed},
        "snapshot": {"files": files, "skipped_directories": skipped}, "warnings": warnings,
        "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                        "tracer_available": tracer is not None},
    }
    write_event_store(output / "events.sqlite3", runs, events)
    (output / "profile.json").write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    write_ui_report(output, profile)
    return profile
