"""Saved SkillGuard settings with defaults, validation and undo.

settings.json holds every value. Each change first appends the previous state to
settings.history.json (newest last, at most HISTORY entries), so `undo` steps
back one change at a time and `reset` restores the built-in defaults.

limits.* and sandbox.* apply to every scan. defaults.* only seed the
interactive menu; command lines stay explicit so scripts are reproducible.
"""

import json
import os
import re
from pathlib import Path

HISTORY = 20
MODES = ("none", "offline", "download")
FORMATS = ("all", "json", "markdown")
LANGUAGES = ("zh-TW", "en")
GRANTS = ("host_env", "network", "skill_write", "workspace_exec")
USER_MODES = ("normal", "advanced")
LLM_BACKENDS = ("none", "claude", "codex", "api", "openai")
MODEL_NAME = r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}"

# key: (default, kind, constraint, zh-TW label)
SPEC = {
    "limits.max_files": (1000, "int", (1, 100_000), "掃描檔案數上限"),
    "limits.max_file_mb": (2, "int", (1, 1024), "單一檔案大小上限 (MB)"),
    "limits.max_total_mb": (20, "int", (1, 10_240), "總大小上限 (MB)"),
    "limits.max_depth": (12, "int", (1, 64), "目錄深度上限"),
    "sandbox.timeout_seconds": (10, "int", (1, 600), "每個進入點執行逾時 (秒)"),
    "sandbox.memory_mb": (256, "int", (64, 65_536), "Python/Shell 記憶體上限 (MB)"),
    "sandbox.node_memory_mb": (2048, "int", (1024, 65_536), "Node.js 記憶體上限 (MB)"),
    "sandbox.decoy": ("on", "choice", ("on", "off"), "誘餌環境（假的使用者檔案與 DNS，讓惡意行為現形）"),
    "sandbox.staged": ("off", "choice", ("on", "off"), "分階段沙箱（先安裝，再分別在無蜜罐／有蜜罐的副本上使用）"),
    "sandbox.standard_env": ("off", "choice", ("on", "off"),
                             "SkillGuard 標準環境（唯讀預裝常用套件，需先執行 skillguard deps stdenv）"),
    "sandbox.import_root": ("off", "choice", ("on", "off"),
                            "匯入路徑：Skill 資料夾放在 Python 匯入路徑最前面，相對匯入的腳本以 -m 執行"),
    "sandbox.repeat": ("off", "choice", ("on", "off"), "進階：連續執行與持久化重播（需分階段沙箱，掃描時間加倍）"),
    "defaults.format": ("all", "choice", FORMATS, "選單預設：報告格式"),
    "defaults.language": ("zh-TW", "choice", LANGUAGES, "選單預設：報告語言"),
    "defaults.deps": ("none", "choice", MODES, "選單預設：安裝相依套件"),
    "defaults.allow": ([], "list", GRANTS, "選單預設：勾選的沙箱權限"),
    "defaults.user_mode": ("normal", "choice", USER_MODES, "權限審查模式（normal 普通／advanced 進階）"),
    "deps.dir": ("", "path", None, "隔離套件庫路徑（空白＝預設）"),
    "llm.backend": ("none", "choice", LLM_BACKENDS, "AI 模型（none／claude 訂閱／codex 訂閱／api＝Anthropic 金鑰／openai＝OpenAI 金鑰）"),
    "llm.model": ("", "text", MODEL_NAME, "AI 模型名稱（空白＝後端預設）"),
    "llm.static": ("on", "choice", ("on", "off"), "AI 靜態輔助（推測意圖與權限）"),
    "llm.agent": ("on", "choice", ("on", "off"), "AI 動態驅動（模型扮演 Agent 執行 Skill）"),
    "llm.decoy": ("on", "choice", ("on", "off"), "AI 誘餌：依 Skill 用途加入假的設定檔與金鑰（經檢查才放入）"),
    "llm.interpret": ("on", "choice", ("on", "off"), "AI 判讀：掃描後由模型閱讀證據，給參考意見（不改判定）"),
    "llm.max_turns": (6, "int", (1, 12), "AI 動態驅動最多回合"),
    "llm.timeout_seconds": (300, "int", (30, 1800), "AI 每次呼叫逾時 (秒)"),
}
DEFAULTS = {key: spec[0] for key, spec in SPEC.items()}


def settings_path():
    configured = os.environ.get("SKILLGUARD_CONFIG")
    if configured:
        return Path(configured)
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "bootstrap.sh").is_file():
        return checkout / "settings.json"
    return Path.home() / ".config" / "skillguard" / "settings.json"


def parse(key, raw):
    """Turn user text (or a JSON value) into a valid value for key; raise ValueError if not."""
    if key not in SPEC:
        raise ValueError(f"unknown setting: {key}")
    _, kind, constraint, _ = SPEC[key]
    if kind == "int":
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise ValueError(f"{key} must be an integer") from None
        low, high = constraint
        if not low <= value <= high:
            raise ValueError(f"{key} must be between {low} and {high}")
        return value
    if kind == "choice":
        if raw not in constraint:
            raise ValueError(f"{key} must be one of: {', '.join(constraint)}")
        return raw
    if kind == "list":
        items = raw if isinstance(raw, list) else [item.strip() for item in str(raw).split(",")]
        items = sorted({item for item in items if item and item != "none"})
        unknown = set(items) - set(constraint)
        if unknown:
            raise ValueError(f"{key} accepts: {', '.join(constraint)}")
        return items
    if kind == "text":
        value = str(raw).strip()
        if value and not re.fullmatch(constraint, value):
            raise ValueError(f"{key} has characters that are not allowed")
        return value
    if not isinstance(raw, str):
        raise ValueError(f"{key} must be a path")
    return str(Path(raw).expanduser().absolute()) if raw.strip() else ""


def show(key, value):
    if SPEC[key][1] == "list":
        return ", ".join(value) or "（無）"
    if SPEC[key][1] in ("path", "text"):
        return value or "（預設）"
    return str(value)


class Settings:
    def __init__(self, path=None):
        self.path = Path(path) if path else settings_path()
        self.history_path = self.path.with_name(self.path.stem + ".history.json")
        self.values = dict(DEFAULTS)
        self.problems = []
        try:
            stored = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            stored = {}
        except (OSError, ValueError) as exc:
            stored = {}
            self.problems.append(f"{self.path}: {exc}; using defaults")
        for key, raw in (stored.items() if isinstance(stored, dict) else ()):
            try:
                self.values[key] = parse(key, raw)
            except ValueError as exc:
                self.problems.append(f"ignored {exc}")

    def __getitem__(self, key):
        return self.values[key]

    def changed(self):
        return {key for key, value in self.values.items() if value != DEFAULTS[key]}

    def _history(self):
        try:
            history = json.loads(self.history_path.read_text(encoding="utf-8"))
            return history if isinstance(history, list) else []
        except (OSError, ValueError):
            return []

    def _write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".partial")
        temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temporary.replace(path)

    def _commit(self, values):
        if values == self.values and self.path.exists():
            return False
        history = (self._history() + [dict(self.values)])[-HISTORY:]
        self._write(self.history_path, history)
        self.values = values
        self._write(self.path, values)
        return True

    def save(self):
        """Write the current values, e.g. to record the initial settings."""
        self._write(self.path, self.values)

    def set(self, key, raw):
        return self._commit({**self.values, key: parse(key, raw)})

    def reset(self, key=None):
        if key is not None and key not in SPEC:
            raise ValueError(f"unknown setting: {key}")
        return self._commit(dict(DEFAULTS) if key is None else {**self.values, key: DEFAULTS[key]})

    def undo(self):
        history = self._history()
        if not history:
            return False
        previous = dict(DEFAULTS)
        for key, raw in history.pop().items():
            try:
                previous[key] = parse(key, raw)
            except ValueError:
                pass
        self.values = previous
        self._write(self.path, previous)
        self._write(self.history_path, history)
        return True

    def undo_depth(self):
        return len(self._history())

    def scan_limits(self):
        return {"max_files": self["limits.max_files"],
                "max_file_bytes": self["limits.max_file_mb"] * 1024 * 1024,
                "max_total_bytes": self["limits.max_total_mb"] * 1024 * 1024,
                "max_depth": self["limits.max_depth"]}

    def llm_options(self):
        return {"backend": self["llm.backend"], "model": self["llm.model"],
                "static": self["llm.static"] == "on", "agent": self["llm.agent"] == "on",
                "decoy": self["llm.decoy"] == "on", "interpret": self["llm.interpret"] == "on",
                "max_turns": self["llm.max_turns"], "timeout": self["llm.timeout_seconds"]}

    def sandbox_limits(self):
        return {"timeout_seconds": self["sandbox.timeout_seconds"],
                "memory_bytes": self["sandbox.memory_mb"] * 1024 * 1024,
                "node_memory_bytes": self["sandbox.node_memory_mb"] * 1024 * 1024}
