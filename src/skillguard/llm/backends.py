"""One-shot model calls through a subscribed CLI or the Anthropic API.

Every call is a fresh process (or request) with one prompt and a JSON Schema for
the answer. The model gets no tools: SkillGuard decides and performs every
action itself, so a prompt injected through Skill content can at most change
the JSON that comes back, which is validated before use.

* claude:  `claude -p` with built-in tools and MCP servers off, no saved
           session, structured output. Uses the user's Claude Code login.
* codex:   `codex exec` with an ephemeral session in an empty directory, run
           inside bubblewrap so it cannot read the user's files. Codex has no
           "no tools" switch, so every tool feature is turned off by name and
           an answer is refused if any tool was called anyway, or if it holds
           text from the login file. Uses the user's Codex login.
* openai:  the same jailed `codex exec`, billed to an OpenAI API key instead of a
           login: an empty CODEX_HOME for each call, so the user's own login is
           neither used nor visible. The key comes from the menu or from
           OPENAI_API_KEY / CODEX_API_KEY and is never stored.
* api:     the Anthropic Messages API through the optional `anthropic` SDK
           (`pip install 'skillguard[api]'`); credentials come from the host
           environment (ANTHROPIC_API_KEY or an `ant auth login` profile) or
           from a key typed into the menu (connect.py), and are never stored
           by SkillGuard.

Credentials never enter the Skill's sandbox: these calls run on the host, after
or between sandbox runs, and only their validated JSON reaches the next step.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

BACKENDS = ("claude", "codex", "api", "openai")
LABELS = {"none": "不使用", "claude": "Claude Code（訂閱，claude -p）",
          "codex": "Codex（訂閱，codex exec）", "api": "Anthropic API（金鑰）",
          "openai": "OpenAI API（金鑰，用 codex）"}
DEFAULT_API_MODEL = "claude-opus-5-5"
MAX_OUTPUT_BYTES = 4 << 20
# What gives codex a tool: shell, files, web, the ChatGPT account's apps, subagents, plugins.
# code_mode_host runs the nested ones, so they fail even where codex still lists them.
CODEX_TOOL_FEATURES = (
    "shell_tool", "unified_exec", "code_mode_host", "apps", "plugins", "remote_plugin", "multi_agent",
    "browser_use", "browser_use_external", "browser_use_full_cdp_access", "in_app_browser", "computer_use",
    "image_generation", "view_image", "goals", "sleep_tool", "tool_suggest", "hooks", "shell_snapshot",
    "skill_mcp_dependency_install", "workspace_dependencies")
CODEX_TEXT_ITEMS = {"agent_message", "reasoning", "error"}
# Private codex state the model call does not need: hidden inside the jail.
CODEX_PRIVATE = ("sessions", "archived_sessions", "shell_snapshots", "history.jsonl", "session_index.jsonl")
CODEX_ENVIRONMENT = {"PATH", "LANG", "LC_ALL", "TERM", "OPENAI_API_KEY", "CODEX_API_KEY", "SSL_CERT_FILE",
                     "SSL_CERT_DIR", "CODEX_CA_CERTIFICATE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                     "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"}


class LLMError(Exception):
    """The model call failed or returned something unusable."""


@dataclass
class Reply:
    data: dict
    backend: str
    model: str | None
    seconds: float
    prompt_sha256: str


def _digest(*parts):
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def _codex_failure(events):
    """Why codex gave up, from its --json events: stderr holds only connection noise."""
    for line in reversed(events.splitlines()):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == "turn.failed":
            message = str((event.get("error") or {}).get("message"))
            if "401" in message:
                return "OpenAI 拒絕了登入或 API 金鑰（401）：請重新登入，或按 l 換一把金鑰"
            if "insufficient_quota" in message or "429" in message:
                return "OpenAI 額度用完或流量受限（429）"
            return message[:600]
    return None


def _run(argv, prompt, timeout, cwd, env=None):
    try:
        done = subprocess.run(argv, input=prompt.encode("utf-8"), capture_output=True, cwd=cwd,
                              env=env, timeout=timeout, start_new_session=True)
    except subprocess.TimeoutExpired:
        raise LLMError(f"{Path(argv[0]).name} did not answer within {timeout} seconds") from None
    except OSError as exc:
        raise LLMError(f"cannot start {argv[0]}: {exc.strerror}") from None
    if done.returncode != 0:
        if reason := _codex_failure(done.stdout.decode("utf-8", "replace")):
            raise LLMError(reason)
        tail = done.stderr.decode("utf-8", "replace").strip()[-600:] or \
            done.stdout.decode("utf-8", "replace").strip()[-600:]
        raise LLMError(f"{Path(argv[0]).name} exited with {done.returncode}: {tail}")
    if len(done.stdout) > MAX_OUTPUT_BYTES:
        raise LLMError("model output is too large")
    return done.stdout.decode("utf-8", "replace")


def _parse_object(text):
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    try:
        value = json.loads(text)
    except ValueError:
        raise LLMError("model answer is not JSON") from None
    if not isinstance(value, dict):
        raise LLMError("model answer is not a JSON object")
    return value


def _refuse_tool_use(events):
    """codex --json events: fail if the model called, or tried to call, any tool."""
    for line in events.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        item = event.get("item") if isinstance(event, dict) else None
        if isinstance(item, dict) and item.get("type") not in CODEX_TEXT_ITEMS:
            raise LLMError(f"codex 嘗試使用工具（{str(item.get('type'))[:40]}），這次回答不採用；"
                           "Skill 內容可能含有提示注入")


def _refuse_credentials(text, auth_path):
    """Fail if an answer repeats a stretch of the login file's secrets."""
    def strings(value):
        if isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, str) and len(value) >= 40:
            yield value

    try:
        secrets = list(strings(json.loads(Path(auth_path).read_text(encoding="utf-8"))))
    except (OSError, ValueError):
        return
    if any(secret[start:start + 24] in text for secret in secrets
           for start in range(0, len(secret) - 23, 8)):
        raise LLMError("codex 的回答含有登入憑證，已丟棄")


class ClaudeCLI:
    name = "claude"

    def __init__(self, model=None, timeout=180, executable="claude"):
        self.model, self.timeout, self.executable = model or None, timeout, executable

    def available(self):
        return shutil.which(self.executable) is not None

    def complete(self, system, prompt, schema):
        claude = shutil.which(self.executable)
        if not claude:
            raise LLMError("找不到 claude 指令；請先安裝並登入 Claude Code")
        argv = [claude, "-p", "--tools", "", "--strict-mcp-config", "--no-session-persistence",
                "--output-format", "json", "--json-schema", json.dumps(schema),
                "--system-prompt", system]
        if self.model:
            argv += ["--model", self.model]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="skillguard-llm-") as empty:
            out = _run(argv, prompt, self.timeout, empty)
        envelope = _parse_object(out)
        if envelope.get("is_error"):
            raise LLMError(f"claude reported an error: {str(envelope.get('result'))[:600]}")
        data = envelope.get("structured_output")
        if not isinstance(data, dict):
            data = _parse_object(str(envelope.get("result", "")))
        model = self.model or next(iter(envelope.get("modelUsage") or {}), None)
        return Reply(data, self.name, model, time.monotonic() - started, _digest(system, prompt))


class CodexCLI:
    name = "codex"

    def __init__(self, model=None, timeout=300, executable="codex"):
        self.model, self.timeout, self.executable = model or None, timeout, executable

    def available(self):
        return shutil.which(self.executable) is not None

    def _codex_home(self, workdir):
        return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")

    def _environment(self):
        return {name: value for name, value in os.environ.items() if name in CODEX_ENVIRONMENT}

    def _jail(self, codex, workdir, codex_home):
        """bubblewrap around codex: system files read-only, its own login and install
        directory, an empty work directory, network for the model call, nothing else
        from the home directory."""
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise LLMError("codex 後端需要 bubblewrap（bwrap）來隔離 codex 本身")
        home = Path.home()
        install = Path(codex).resolve()
        argv = [bwrap, "--unshare-all", "--share-net", "--die-with-parent", "--new-session",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", str(home)]
        for name in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/opt"):
            if Path(name).exists():
                argv += ["--ro-bind", name, name]
        # the npm or standalone install: the package root holding the codex launcher
        roots = {install.parent.parent, Path(codex).parent}
        for root in sorted(roots):
            if root.is_dir() and not str(root).startswith(("/usr", "/bin")):
                argv += ["--ro-bind", str(root), str(root)]
        node = shutil.which("node")
        if node and not node.startswith(("/usr", "/bin")):
            node_root = Path(node).resolve().parent.parent
            argv += ["--ro-bind", str(node_root), str(node_root)]
        if not codex_home.is_dir():
            raise LLMError(f"找不到 Codex 登入資料（{codex_home}）；請先執行 codex login")
        hidden = []
        for name in CODEX_PRIVATE:
            path = codex_home / name
            if path.is_dir():
                hidden += ["--tmpfs", str(path)]
            elif path.exists():
                hidden += ["--ro-bind", "/dev/null", str(path)]
        argv += ["--bind", str(codex_home), str(codex_home),
                 *hidden, "--bind", workdir, workdir, "--chdir", workdir,
                 "--setenv", "HOME", str(home), "--setenv", "CODEX_HOME", str(codex_home), "--"]
        return argv

    def _check(self, text):
        _refuse_credentials(text, self._codex_home(None) / "auth.json")

    def complete(self, system, prompt, schema):
        codex = shutil.which(self.executable)
        if not codex:
            raise LLMError("找不到 codex 指令；請先安裝並登入 Codex")
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="skillguard-llm-") as workdir:
            codex_home = self._codex_home(workdir)
            schema_path = Path(workdir, "schema.json")
            answer_path = Path(workdir, "answer.json")
            schema_path.write_text(json.dumps(schema), encoding="utf-8")
            argv = [codex, "exec", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
                    "--ignore-rules", "-s", "read-only", "-C", workdir, "--color", "never", "--json",
                    "-c", 'web_search="disabled"', "-c", 'approval_policy="never"',
                    "--output-schema", str(schema_path), "-o", str(answer_path)]
            for feature in CODEX_TOOL_FEATURES:
                argv += ["--disable", feature]
            if self.model:
                argv += ["-m", self.model]
            argv.append("-")
            _refuse_tool_use(_run(
                self._jail(codex, workdir, codex_home) + argv, f"{system}\n\n{prompt}", self.timeout, workdir,
                self._environment()))
            try:
                text = answer_path.read_text(encoding="utf-8")
            except OSError:
                raise LLMError("codex wrote no answer") from None
        self._check(text)
        return Reply(_parse_object(text), self.name, self.model, time.monotonic() - started,
                     _digest(system, prompt))


class OpenAIAPI(CodexCLI):
    name = "openai"

    def __init__(self, model=None, timeout=300, executable="codex", api_key=""):
        super().__init__(model, timeout, executable)
        self._api_key = api_key

    def _key(self):
        return self._api_key or os.environ.get("OPENAI_API_KEY") or os.environ.get("CODEX_API_KEY") or ""

    def _codex_home(self, workdir):
        home = Path(workdir, "codex-home")
        home.mkdir(mode=0o700)
        return home

    def _environment(self):
        environment = {name: value for name, value in super()._environment().items()
                       if name not in ("OPENAI_API_KEY", "CODEX_API_KEY")}
        return {**environment, "CODEX_API_KEY": self._key()}

    def _check(self, text):
        key = self._key()
        if any(key[start:start + 24] in text for start in range(0, max(1, len(key) - 23), 8)):
            raise LLMError("模型的回答含有 API 金鑰，已丟棄")

    def complete(self, system, prompt, schema):
        key = self._key()
        if not key:
            raise LLMError("沒有 OpenAI API 金鑰：請在選單的「AI 連線」輸入，或設定 OPENAI_API_KEY")
        try:
            return super().complete(system, prompt, schema)
        except LLMError as exc:  # codex may quote the request in its error
            raise LLMError(str(exc).replace(key, "[金鑰]")) from None


class AnthropicAPI:
    name = "api"

    def __init__(self, model=None, timeout=300, api_key=""):
        self.model, self.timeout = model or DEFAULT_API_MODEL, timeout
        self._api_key = api_key or None  # None: the SDK reads the host environment

    def available(self):
        try:
            import anthropic  # noqa: F401
        except ImportError:
            return False
        return True

    def complete(self, system, prompt, schema):
        try:
            import anthropic
        except ImportError:
            raise LLMError("Anthropic API 後端需要 SDK：pip install 'skillguard[api]'") from None
        started = time.monotonic()
        try:
            client = anthropic.Anthropic(api_key=self._api_key, timeout=self.timeout)
            response = client.beta.messages.create(
                model=self.model, max_tokens=16000, system=system,
                messages=[{"role": "user", "content": prompt}],
                output_config={"effort": "medium",
                               "format": {"type": "json_schema", "schema": schema}},
                # a declined request is retried server-side on Anthropic's recommended model
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
        except anthropic.AuthenticationError:
            raise LLMError("API 驗證失敗：請在選單的「AI 連線」重新輸入金鑰，或設定 ANTHROPIC_API_KEY") from None
        except anthropic.RateLimitError:
            raise LLMError("API 流量限制，請稍後再試") from None
        except anthropic.APIStatusError as exc:
            raise LLMError(f"API 錯誤 {exc.status_code}: {exc.message}") from None
        except anthropic.APIConnectionError:
            raise LLMError("無法連線到 Anthropic API") from None
        if response.stop_reason == "refusal":
            raise LLMError("模型拒絕回答這個請求")
        if response.stop_reason == "max_tokens":
            raise LLMError("模型回答超過長度上限")
        text = next((block.text for block in response.content if block.type == "text"), "")
        return Reply(_parse_object(text), self.name, response.model, time.monotonic() - started,
                     _digest(system, prompt))


def make_backend(name, model=None, timeout=None, api_key=""):
    classes = {"claude": ClaudeCLI, "codex": CodexCLI, "api": AnthropicAPI, "openai": OpenAIAPI}
    if name not in classes:
        raise ValueError(f"unknown LLM backend: {name}")
    kwargs = {"model": model}
    if timeout:
        kwargs["timeout"] = timeout
    if name in ("api", "openai"):
        kwargs["api_key"] = api_key
    return classes[name](**kwargs)
