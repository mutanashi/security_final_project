"""Is each model backend ready, and how does the user sign in to it?

Sign-in is always the vendor's own command (`claude auth login`, `codex login`),
run in the user's terminal: SkillGuard never sees those credentials. An Anthropic or
OpenAI API key typed into the menu stays in that process's memory. It reaches the scan
through KEY_VARIABLE, which the scan removes from its environment before anything
else starts, so neither the Skill's sandbox (even with --allow host_env) nor the
claude and codex commands inherit it. It is never written to settings.json, which
a shared installation lets the whole group read.
"""

from dataclasses import dataclass
import json
import os
import shutil
import subprocess
import sys

from .backends import LLMError, make_backend

KEY_VARIABLE = "SKILLGUARD_MODEL_KEY"  # the key of the backend the scan was started with
# Into the user's own folder: npm's default (/usr/local) needs root on most systems.
INSTALL = {"claude": "npm install -g --prefix ~/.local @anthropic-ai/claude-code",
           "codex": "npm install -g --prefix ~/.local @openai/codex"}
# backend -> (label, command)
LOGINS = {
    "claude": (("用 Claude 訂閱登入", ("claude", "auth", "login", "--claudeai")),),
    "codex": (("用 ChatGPT 訂閱登入（瀏覽器就在這台電腦；SSH 連線時不能用）", ("codex", "login")),
              ("用 ChatGPT 訂閱登入（SSH／沒有瀏覽器：用裝置代碼）", ("codex", "login", "--device-auth"))),
}
TEST_SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}},
               "required": ["ok"], "additionalProperties": False}


@dataclass
class Status:
    ready: bool
    text: str
    need: str = ""  # "install", "login", "sdk", "key" or "bwrap" when not ready


def find_user_tools(environment=None):
    """Also look in ~/.local/bin, where INSTALL puts the tools: a login shell only adds that folder
    when it already existed at sign-in. Last, so nothing in it can replace a system program."""
    environment = os.environ if environment is None else environment
    folder = os.path.join(environment.get("HOME") or os.path.expanduser("~"), ".local", "bin")
    path = environment.get("PATH", os.defpath)
    if os.path.isdir(folder) and folder not in path.split(os.pathsep):
        environment["PATH"] = path + os.pathsep + folder


def logins(name, environment=None):
    """Sign-in choices, the one that can work here first. Over SSH the browser runs on another
    computer, so a sign-in that comes back to this host's localhost never finishes."""
    environment = os.environ if environment is None else environment
    choices = LOGINS[name]
    if environment.get("SSH_CONNECTION") or environment.get("SSH_TTY"):
        choices = tuple(sorted(choices, key=lambda choice: "--device-auth" not in choice[1]))
    return choices


def _ask(argv):
    """(exit code, stdout+stderr) of a status command; None when it cannot answer."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")


def status(name, api_key=""):
    """Whether the backend can be used now. Never returns account names or key text."""
    if name == "none":
        return Status(True, "只用規則與沙箱，不呼叫模型")
    if name == "api":
        if not make_backend("api").available():
            return Status(False, "尚未安裝 anthropic 套件", "sdk")
        if api_key:
            return Status(True, "已輸入金鑰（只留在這次選單，離開就清掉）")
        if os.environ.get("ANTHROPIC_API_KEY"):
            return Status(True, "使用環境變數 ANTHROPIC_API_KEY")
        return Status(False, "尚未輸入金鑰", "key")
    tool = "codex" if name == "openai" else name
    if not shutil.which(tool):
        return Status(False, f"尚未安裝：{INSTALL[tool]}", "install")
    if tool == "codex" and not shutil.which("bwrap"):
        return Status(False, "缺少 bubblewrap（bwrap），無法隔離 codex", "bwrap")
    if name == "openai":
        if api_key:
            return Status(True, "已輸入金鑰（只留在這次選單，離開就清掉）")
        if os.environ.get("OPENAI_API_KEY") or os.environ.get("CODEX_API_KEY"):
            return Status(True, "使用環境變數裡的 OpenAI 金鑰")
        return Status(False, "尚未輸入金鑰", "key")
    answer = _ask([name, "auth", "status", "--json"] if name == "claude" else [name, "login", "status"])
    if answer is None:
        return Status(False, "無法取得登入狀態", "login")
    code, text = answer
    if name == "claude":
        try:
            info = json.loads(text)
        except ValueError:
            info = {}
        if not isinstance(info, dict) or info.get("loggedIn") is not True:
            return Status(False, "尚未登入", "login")
        if info.get("authMethod") == "claude.ai":
            return Status(True, "已用 Claude 訂閱登入")
        return Status(True, "已登入，但不是訂閱（可能依 API 用量計費）")
    if code != 0:
        return Status(False, "尚未登入", "login")
    if "ChatGPT" in text:
        return Status(True, "已用 ChatGPT 訂閱登入")
    return Status(True, "已登入，但不是訂閱（可能依 API 用量計費）")


def login(command):
    """Run the vendor's sign-in on the user's terminal."""
    try:
        return subprocess.run(command).returncode
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"無法執行 {command[0]}：{exc.strerror}")
        return 127


def install_sdk():
    try:
        return subprocess.run([sys.executable, "-m", "pip", "install", "anthropic"],
                              stdin=subprocess.DEVNULL).returncode
    except KeyboardInterrupt:
        return 130


def clean_key(text):
    """A pasted key without surrounding space; ValueError when it cannot be one."""
    key = text.strip()
    if not key or not key.isascii() or not key.isprintable() or " " in key:
        raise ValueError("金鑰是空的，或含有空白等不該有的字元")
    return key


def take_key():
    """The menu's key for this scan, removed from the environment child processes inherit."""
    return os.environ.pop(KEY_VARIABLE, "")


def scan_environment(api_key, base=None):
    """Environment for a scan the menu starts."""
    environment = dict(os.environ if base is None else base)
    environment.pop(KEY_VARIABLE, None)
    if api_key:
        environment[KEY_VARIABLE] = api_key
    return environment


def test(name, model="", api_key="", timeout=90):
    """One tiny real call through the same path a scan uses. Returns its Reply."""
    reply = make_backend(name, model, timeout, api_key).complete(
        "You are a connection test. Answer only with JSON matching the schema.",
        'Answer {"ok": true}.', TEST_SCHEMA)
    if reply.data.get("ok") is not True:
        raise LLMError("模型有回應，但格式不對")
    return reply
