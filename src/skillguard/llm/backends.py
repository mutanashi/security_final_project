"""One-shot model calls through a subscribed CLI or the Anthropic API.

Every call is a fresh process (or request) with one prompt and a JSON Schema for
the answer. The model gets no tools: SkillGuard decides and performs every
action itself, so a prompt injected through Skill content can at most change
the JSON that comes back, which is validated before use.

* claude:  `claude -p` with built-in tools and MCP servers off, no saved
           session, structured output. Uses the user's Claude Code login.
* codex:   `codex exec` with an ephemeral session in an empty directory, run
           inside bubblewrap so its read-only sandbox cannot read the user's
           files. Uses the user's Codex login.
* api:     the Anthropic Messages API through the optional `anthropic` SDK
           (`pip install 'skillguard[api]'`); credentials come from the host
           environment (ANTHROPIC_API_KEY or an `ant auth login` profile) and
           are never stored by SkillGuard.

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

BACKENDS = ("claude", "codex", "api")
LABELS = {"none": "不使用", "claude": "Claude Code（訂閱，claude -p）",
          "codex": "Codex（訂閱，codex exec）", "api": "Anthropic API（金鑰）"}
DEFAULT_API_MODEL = "claude-opus-5-5"
MAX_OUTPUT_BYTES = 4 << 20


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


def _run(argv, prompt, timeout, cwd, env=None):
    try:
        done = subprocess.run(argv, input=prompt.encode("utf-8"), capture_output=True, cwd=cwd,
                              env=env, timeout=timeout, start_new_session=True)
    except subprocess.TimeoutExpired:
        raise LLMError(f"{Path(argv[0]).name} did not answer within {timeout} seconds") from None
    except OSError as exc:
        raise LLMError(f"cannot start {argv[0]}: {exc.strerror}") from None
    if done.returncode != 0:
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

    def _jail(self, codex, workdir):
        """bubblewrap around codex: system files read-only, its own login and install
        directory, an empty work directory, network for the model call, nothing else
        from the home directory."""
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise LLMError("codex 後端需要 bubblewrap（bwrap）來隔離 codex 本身")
        home = Path.home()
        codex_home = Path(os.environ.get("CODEX_HOME") or home / ".codex")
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
        argv += ["--bind", str(codex_home), str(codex_home),
                 "--bind", workdir, workdir, "--chdir", workdir,
                 "--setenv", "HOME", str(home), "--setenv", "CODEX_HOME", str(codex_home), "--"]
        return argv

    def complete(self, system, prompt, schema):
        codex = shutil.which(self.executable)
        if not codex:
            raise LLMError("找不到 codex 指令；請先安裝並登入 Codex")
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="skillguard-llm-") as workdir:
            schema_path = Path(workdir, "schema.json")
            answer_path = Path(workdir, "answer.json")
            schema_path.write_text(json.dumps(schema), encoding="utf-8")
            argv = [codex, "exec", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
                    "--ignore-rules", "-s", "read-only", "-C", workdir, "--color", "never",
                    "--output-schema", str(schema_path), "-o", str(answer_path)]
            if self.model:
                argv += ["-m", self.model]
            argv.append("-")
            _run(self._jail(codex, workdir) + argv,
                 f"{system}\n\n{prompt}", self.timeout, workdir)
            try:
                text = answer_path.read_text(encoding="utf-8")
            except OSError:
                raise LLMError("codex wrote no answer") from None
        return Reply(_parse_object(text), self.name, self.model, time.monotonic() - started,
                     _digest(system, prompt))


class AnthropicAPI:
    name = "api"

    def __init__(self, model=None, timeout=300):
        self.model, self.timeout = model or DEFAULT_API_MODEL, timeout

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
            client = anthropic.Anthropic(timeout=self.timeout)  # host environment credentials
            response = client.beta.messages.create(
                model=self.model, max_tokens=16000, system=system,
                messages=[{"role": "user", "content": prompt}],
                output_config={"effort": "medium",
                               "format": {"type": "json_schema", "schema": schema}},
                # a declined request is retried server-side on Anthropic's recommended model
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
        except anthropic.AuthenticationError:
            raise LLMError("API 驗證失敗：請設定 ANTHROPIC_API_KEY 或執行 ant auth login") from None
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


def make_backend(name, model=None, timeout=None):
    classes = {"claude": ClaudeCLI, "codex": CodexCLI, "api": AnthropicAPI}
    if name not in classes:
        raise ValueError(f"unknown LLM backend: {name}")
    kwargs = {"model": model}
    if timeout:
        kwargs["timeout"] = timeout
    return classes[name](**kwargs)
