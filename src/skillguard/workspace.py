"""SkillGuard's own input/ and output/ folders and fetching a skill repo into input/.

input/   skills to check: copy a folder in, or `skillguard fetch URL` (git clone)
output/  reports; `skillguard scan input/NAME` writes to output/NAME by default
"""

import os
from pathlib import Path
import re
import subprocess

from .static.report import report_slug

HTTPS_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::\d+)?/[\w./~-]+")
SSH_URL = re.compile(r"git@[A-Za-z0-9.-]+:[\w./~-]+")
SKILL_FILE = "SKILL.md"


def root():
    """SKILLGUARD_HOME, else this checkout (it has bootstrap.sh), else the current folder."""
    configured = os.environ.get("SKILLGUARD_HOME")
    if configured:
        return Path(configured).expanduser().absolute()
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "bootstrap.sh").is_file():
        return checkout
    return Path.cwd()


def input_dir():
    return root() / "input"


def output_dir():
    return root() / "output"


def slug(target):
    return report_slug({"skill": {"root": Path(target).resolve().name}})


def default_output(target):
    return output_dir() / slug(target)


def check_url(url):
    """Accept only https:// or git@host:path URLs without embedded credentials or options."""
    url = url.strip()
    if not (HTTPS_URL.fullmatch(url) or SSH_URL.fullmatch(url)) or ".." in url.split("/"):
        raise ValueError("請輸入 https://… 或 git@host:owner/repo 形式的 git 網址")
    return url


def repo_name(url):
    name = check_url(url).rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    name = re.sub(r"[^\w.-]+", "-", name.removesuffix(".git")).strip(".-")
    if not name:
        raise ValueError("無法從網址取得資料夾名稱")
    return name


def fetch_destination(url, name=None):
    """A folder under input/ that does not exist yet."""
    base = name or repo_name(url)
    if "/" in base or base in {".", ".."} or not base.strip():
        raise ValueError("資料夾名稱不可包含 /")
    folder = input_dir() / base
    number = 2
    while folder.exists():
        folder = input_dir() / f"{base}-{number}"
        number += 1
    return folder


def clone_command(url, destination):
    """Shallow clone that runs nothing from the repository: no submodules, no hooks,
    no LFS smudge, https/ssh only, never prompts for a password."""
    return ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always",
            "clone", "--depth", "1", "--no-recurse-submodules", "--", check_url(url),
            str(destination)]


def clone_env():
    return dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")


def fetch(url, name=None):
    destination = fetch_destination(url, name)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = subprocess.run(clone_command(url, destination), env=clone_env(),
                            stdin=subprocess.DEVNULL)
    if result.returncode:
        raise OSError(f"git clone failed with exit code {result.returncode}")
    return destination


def find_skills(folder, depth=3):
    """Folders holding SKILL.md, at most depth levels down; a repo may bundle several."""
    folder = Path(folder)
    found = []
    for current, dirs, files in os.walk(folder):
        level = len(Path(current).relative_to(folder).parts)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "node_modules")
        if level >= depth:
            dirs[:] = []
        if SKILL_FILE in files:
            found.append(Path(current))
    return found
