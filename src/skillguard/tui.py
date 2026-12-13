"""Interactive terminal menu that builds and runs a `skillguard scan` command line."""

import curses
import locale
import os
from pathlib import Path
import subprocess
import sys
import termios
import unicodedata

from .dynamic import deps
from .dynamic.policy import PERMISSIONS
from . import settings as settings_module

FORMATS = ("all", "json", "markdown")
LANGUAGES = ("zh-TW", "en")
RISKY = {"network", "host_env", "workspace_exec"}
DEPS_LABELS = {"none": "不安裝", "offline": "離線（只用套件庫）", "download": "下載缺少的套件並安裝"}
HELP = "↑↓ 移動  Enter 選擇/切換  空白 勾選  e 輸入路徑  s 設定  r 開始掃描  q 離開"
SETTINGS_HELP = "↑↓ 移動  Enter 修改  d 此項恢復預設  R 全部恢復預設  u 復原上一步  Esc 返回"


def build_command(target, output, *, static_only, fmt, language, grants, deps_mode="none",
                  deps_dir=None):
    """Return the CLI argv the menu runs; the menu adds no behaviour of its own."""
    command = [sys.executable, "-m", "skillguard", "scan", str(target), "--output", str(output),
               "--format", fmt, "--language", language]
    if static_only:
        command.append("--static-only")
        return command
    for name in sorted(grants):
        command += ["--allow", name]
    if deps_mode != "none":
        command += ["--deps", deps_mode]
        if deps_dir:
            command += ["--deps-dir", str(deps_dir)]
    return command


def width_of(text):
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def clip(text, width):
    out, used = [], 0
    for ch in text:
        size = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
        if used + size > width:
            break
        out.append(ch)
        used += size
    return "".join(out)


def put(screen, row, col, text, attr=0):
    height, width = screen.getmaxyx()
    if 0 <= row < height and col < width - 1:
        try:
            screen.addstr(row, col, clip(text, width - 1 - col), attr)
        except curses.error:
            pass


class State:
    def __init__(self, settings):
        self.settings = settings
        self.target = ""
        self.output = ""
        self.static_only = False
        self.cursor = 0
        self.message = ""
        self.apply_defaults(settings_module.SPEC)

    def default_store(self):
        return self.settings["deps.dir"] or str(deps.default_store())

    def apply_defaults(self, keys):
        """Copy the saved menu defaults for keys into the current choices."""
        settings = self.settings
        if "defaults.format" in keys:
            self.fmt = settings["defaults.format"]
        if "defaults.language" in keys:
            self.language = settings["defaults.language"]
        if "defaults.allow" in keys:
            self.grants = set(settings["defaults.allow"])
        if "defaults.deps" in keys:
            self.deps_mode = settings["defaults.deps"]
        if "deps.dir" in keys:
            self.deps_dir = self.default_store()

    def items(self):
        rows = [("target", "Skill 資料夾（輸入）", self.target or "（未選擇）"),
                ("output", "報告輸出資料夾", self.output or "（未選擇）"),
                ("static_only", "只做靜態分析", "[x]" if self.static_only else "[ ]"),
                ("format", "報告格式", f"< {self.fmt} >"),
                ("language", "報告語言", f"< {self.language} >")]
        for name, (label, _, _) in PERMISSIONS.items():
            mark = "[-]" if self.static_only else "[x]" if name in self.grants else "[ ]"
            rows.append((name, f"{mark} {label}", name))
        rows.append(("deps_mode", "安裝相依套件", "（只做靜態時不適用）" if self.static_only
                     else f"< {DEPS_LABELS[self.deps_mode]} >"))
        rows.append(("deps_dir", "隔離套件庫", self.deps_dir))
        rows += [("settings", "⚙ 設定（檔案上限、逾時、記憶體、選單預設值）", ""),
                 ("run", "▶ 開始掃描", ""), ("quit", "離開", "")]
        return rows

    def command(self):
        default = self.default_store()
        return build_command(self.target, self.output, static_only=self.static_only, fmt=self.fmt,
                             language=self.language, grants=self.grants, deps_mode=self.deps_mode,
                             deps_dir=None if self.deps_dir == default else self.deps_dir)

    def problem(self):
        if not self.target or not Path(self.target).is_dir():
            return "請先選擇存在的 skill 資料夾。"
        if not self.output:
            return "請先選擇報告輸出資料夾。"
        if Path(self.output).resolve().is_relative_to(Path(self.target).resolve()):
            return "輸出資料夾不能放在 skill 資料夾裡面。"
        return None


def edit_line(screen, prompt, initial):
    """Read one line with Tab completion for directories; None when cancelled."""
    text = initial
    curses.curs_set(1)
    try:
        while True:
            height, width = screen.getmaxyx()
            row = height - 2
            screen.move(row, 0)
            screen.clrtoeol()
            shown = prompt + text
            if width_of(shown) > width - 2:
                shown = "…" + shown[-(width - 4):]
            put(screen, row, 0, shown, curses.A_BOLD)
            screen.move(row, min(width_of(shown), width - 2))
            key = screen.get_wch()
            if key in ("\n", "\r", curses.KEY_ENTER):
                return text.strip()
            if key == "\x1b":
                return None
            if key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                text = text[:-1]
            elif key == "\t":
                text = complete(text)
            elif isinstance(key, str) and key.isprintable():
                text += key
    finally:
        curses.curs_set(0)


def complete(text):
    path = Path(os.path.expanduser(text or "."))
    parent, stem = (path, "") if text.endswith("/") or not text else (path.parent, path.name)
    try:
        names = sorted(entry.name for entry in os.scandir(parent)
                       if entry.is_dir() and entry.name.startswith(stem))
    except OSError:
        return text
    if not names:
        return text
    common = os.path.commonprefix(names)
    done = str(parent / common) if common else str(parent)
    return done + "/" if len(names) == 1 else done


def browse(screen, title, start, allow_new):
    """Directory picker; returns the chosen path or None."""
    current = Path(os.path.expanduser(start)) if start else Path.cwd()
    while not current.is_dir() and current != current.parent:
        current = current.parent
    current = current.resolve()
    cursor, top, hidden = 0, 0, False
    while True:
        try:
            dirs = sorted((entry.name for entry in os.scandir(current)
                           if entry.is_dir() and (hidden or not entry.name.startswith("."))),
                          key=str.lower)
        except OSError:
            dirs = []
        entries = [("select", "[ 選擇這個資料夾 ]")]
        if allow_new:
            entries.append(("new", "[ 在這裡建立新資料夾… ]"))
        entries.append(("up", "../"))
        entries += [("dir", name + "/") for name in dirs]
        cursor = min(cursor, len(entries) - 1)

        screen.erase()
        height, _ = screen.getmaxyx()
        put(screen, 0, 0, title, curses.A_BOLD)
        put(screen, 1, 0, str(current), curses.A_UNDERLINE)
        visible = max(1, height - 5)
        top = min(max(top, cursor - visible + 1), cursor)
        for index, (_, label) in enumerate(entries[top:top + visible]):
            row = index + 3
            put(screen, row, 2, label, curses.A_REVERSE if top + index == cursor else 0)
        put(screen, height - 1, 0, "↑↓ 移動  Enter 進入/選擇  ← 上一層  . 顯示隱藏  e 輸入路徑  Esc 取消",
            curses.A_DIM)
        screen.refresh()

        key = screen.get_wch()
        if key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = min(len(entries) - 1, cursor + 1)
        elif key == curses.KEY_PPAGE:
            cursor = max(0, cursor - visible)
        elif key == curses.KEY_NPAGE:
            cursor = min(len(entries) - 1, cursor + visible)
        elif key in (curses.KEY_LEFT, curses.KEY_BACKSPACE, "\x7f", "h"):
            current, cursor, top = current.parent, 0, 0
        elif key == ".":
            hidden = not hidden
        elif key in ("\x1b", "q"):
            return None
        elif key == "e":
            typed = edit_line(screen, "路徑: ", str(current) + "/")
            if typed:
                return str(Path(os.path.expanduser(typed)).absolute())
        elif key in ("\n", "\r", curses.KEY_ENTER, curses.KEY_RIGHT, "l"):
            kind, label = entries[cursor]
            if kind == "select":
                return str(current)
            if kind == "up":
                current, cursor, top = current.parent, 0, 0
            elif kind == "dir":
                current, cursor, top = current / label[:-1], 0, 0
            elif kind == "new":
                name = edit_line(screen, "新資料夾名稱: ", "")
                if name and "/" not in name and name not in {".", ".."}:
                    # The scan creates it; nothing is written until then.
                    return str(current / name)


def confirm(screen, lines):
    screen.erase()
    for row, line in enumerate(lines):
        put(screen, row + 1, 2, line, curses.A_BOLD if row == 0 else 0)
    put(screen, len(lines) + 2, 2, "確定執行？ (y/N)", curses.A_BOLD)
    screen.refresh()
    return screen.get_wch() in ("y", "Y")


def settings_screen(screen, settings):
    """Edit saved settings; every change is written at once and can be undone."""
    keys = list(settings_module.SPEC)
    cursor, message = 0, " / ".join(settings.problems)
    while True:
        screen.erase()
        height, _ = screen.getmaxyx()
        changed = settings.changed()
        put(screen, 0, 0, "SkillGuard 設定", curses.A_BOLD)
        put(screen, 1, 0, f"{settings.path}   （* 表示已改過；可復原 {settings.undo_depth()} 步）", curses.A_DIM)
        for index, key in enumerate(keys):
            default, _, _, label = settings_module.SPEC[key]
            attr = curses.A_REVERSE if index == cursor else 0
            mark = "*" if key in changed else " "
            put(screen, index + 3, 0, f"{mark} {label}", attr)
            value = settings_module.show(key, settings[key])
            if key in changed:
                value += f"   （預設 {settings_module.show(key, default)}）"
            put(screen, index + 3, 36, value, curses.A_BOLD if key in changed else 0)
        if message:
            put(screen, height - 2, 0, message, curses.A_BOLD)
        put(screen, height - 1, 0, SETTINGS_HELP, curses.A_DIM)
        screen.refresh()

        key = screen.get_wch()
        message = ""
        name = keys[cursor]
        _, kind, constraint, label = settings_module.SPEC[name]
        try:
            if key in (curses.KEY_UP, "k"):
                cursor = (cursor - 1) % len(keys)
            elif key in (curses.KEY_DOWN, "j", "\t"):
                cursor = (cursor + 1) % len(keys)
            elif key in ("\x1b", "q"):
                return
            elif key == "d":
                settings.reset(name)
                message = f"已將「{label}」恢復預設值（按 u 可復原）"
            elif key == "R":
                if confirm(screen, ["將所有設定恢復為預設值？", "  之後仍可按 u 復原。"]):
                    settings.reset()
                    message = "已全部恢復預設值（按 u 可復原）"
            elif key == "u":
                message = "已復原上一步" if settings.undo() else "沒有可以復原的變更"
            elif key in ("\n", "\r", curses.KEY_ENTER, " ", curses.KEY_LEFT, curses.KEY_RIGHT):
                if kind == "choice":
                    step = -1 if key == curses.KEY_LEFT else 1
                    settings.set(name, constraint[(constraint.index(settings[name]) + step) % len(constraint)])
                elif kind == "list":
                    typed = edit_line(screen, f"以逗號分隔（{','.join(constraint)}，空白＝無）: ",
                                      ",".join(settings[name]))
                    if typed is not None:
                        settings.set(name, typed)
                else:
                    current = "" if kind == "path" and not settings[name] else str(settings[name])
                    hint = f"{constraint[0]}–{constraint[1]}" if kind == "int" else "空白＝預設"
                    typed = edit_line(screen, f"{label}（{hint}）: ", current)
                    if typed is not None:
                        settings.set(name, typed)
        except ValueError as exc:
            message = f"無效：{exc}"


def menu(screen, state):
    """Draw the menu until the user runs a scan or quits; returns 'run' or 'quit'."""
    curses.curs_set(0)
    screen.keypad(True)
    if curses.has_colors():
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_YELLOW, -1)
        curses.init_pair(2, curses.COLOR_RED, -1)
    warn = curses.color_pair(1) if curses.has_colors() else curses.A_DIM
    error = curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
    while True:
        rows = state.items()
        state.cursor = min(state.cursor, len(rows) - 1)
        screen.erase()
        height, _ = screen.getmaxyx()
        put(screen, 0, 0, "SkillGuard 掃描設定", curses.A_BOLD)
        line = 2
        for index, (key, label, value) in enumerate(rows):
            if key == "static_only":
                line += 1
            if key == next(iter(PERMISSIONS)):
                line += 1
                put(screen, line, 0, "沙箱權限（預設全部拒絕，只用於動態分析）", curses.A_BOLD)
                line += 1
            if key in ("deps_mode", "settings"):
                line += 1
            attr = curses.A_REVERSE if index == state.cursor else 0
            if key in PERMISSIONS:
                put(screen, line, 2, label, attr | (curses.A_DIM if state.static_only else 0))
                if index == state.cursor:
                    put(screen, line, 4 + width_of(label), PERMISSIONS[key][2], warn)
            elif value:
                put(screen, line, 2, f"{label:<10}", attr)
                put(screen, line, 24, value)
            else:
                put(screen, line, 2, label, attr)
            line += 1
        if state.message:
            put(screen, height - 3, 0, state.message, error)
        if not state.problem():
            put(screen, height - 2, 0, "$ skillguard " + subprocess.list2cmdline(state.command()[3:]), curses.A_DIM)
        put(screen, height - 1, 0, HELP, curses.A_DIM)
        screen.refresh()

        key = screen.get_wch()
        state.message = ""
        name = rows[state.cursor][0]
        if key in (curses.KEY_UP, "k"):
            state.cursor = (state.cursor - 1) % len(rows)
        elif key in (curses.KEY_DOWN, "j", "\t"):
            state.cursor = (state.cursor + 1) % len(rows)
        elif key == "s" or (name == "settings" and key in ("\n", "\r", curses.KEY_ENTER)):
            before = dict(state.settings.values)
            settings_screen(screen, state.settings)
            state.apply_defaults({k for k, v in state.settings.values.items() if before[k] != v})
        elif key == "q" or (name == "quit" and key in ("\n", "\r", curses.KEY_ENTER)):
            return "quit"
        elif key == "r" or (name == "run" and key in ("\n", "\r", curses.KEY_ENTER)):
            problem = state.problem()
            if problem:
                state.message = problem
                continue
            risky = sorted(state.grants & RISKY) if not state.static_only else []
            lines = [f"  • {PERMISSIONS[n][0]}：{PERMISSIONS[n][2]}" for n in risky]
            if state.deps_mode == "download" and not state.static_only:
                lines.append("  • 下載相依套件：pip 會在獨立沙箱中連網，只下載 wheel，skill 本身不連網。")
            if lines and not confirm(screen, ["本次掃描將："] + lines):
                continue
            return "run"
        elif name in ("target", "output", "deps_dir") and key == "e":
            typed = edit_line(screen, "路徑: ", getattr(state, name))
            if typed is not None:
                setattr(state, name, str(Path(os.path.expanduser(typed)).absolute()) if typed else "")
        elif key in ("\n", "\r", curses.KEY_ENTER, " ", curses.KEY_LEFT, curses.KEY_RIGHT):
            backwards = key == curses.KEY_LEFT
            if name in ("target", "output", "deps_dir") and key not in (curses.KEY_LEFT, curses.KEY_RIGHT):
                title = {"target": "選擇 skill 資料夾（輸入）", "output": "選擇報告輸出資料夾",
                         "deps_dir": "選擇隔離套件庫資料夾"}[name]
                chosen = browse(screen, title, getattr(state, name) or state.target,
                                allow_new=name != "target")
                if chosen:
                    setattr(state, name, chosen)
            elif name == "static_only":
                state.static_only = not state.static_only
            elif name == "format":
                state.fmt = FORMATS[(FORMATS.index(state.fmt) + (-1 if backwards else 1)) % len(FORMATS)]
            elif name == "language":
                state.language = LANGUAGES[(LANGUAGES.index(state.language) + 1) % len(LANGUAGES)]
            elif name == "deps_mode" and not state.static_only:
                modes = deps.MODES
                state.deps_mode = modes[(modes.index(state.deps_mode) + (-1 if backwards else 1)) % len(modes)]
            elif name in PERMISSIONS and not state.static_only:
                state.grants ^= {name}


def main(argv=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("The interactive menu needs a terminal. Use `skillguard scan ...` in scripts.")
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    settings = settings_module.Settings()
    state = State(settings)
    while True:
        if curses.wrapper(menu, state) == "quit":
            return 0
        command = state.command()
        print("$ skillguard " + subprocess.list2cmdline(command[3:]), flush=True)
        try:
            code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
        except KeyboardInterrupt:
            code = 130
        print(f"\n[exit {code}] " + ("完成。" if code == 0 else "失敗。"))
        termios.tcflush(sys.stdin, termios.TCIFLUSH)  # drop keys typed during the scan
        try:
            answer = input("按 Enter 回到選單，輸入 q 離開：")
        except (EOFError, KeyboardInterrupt):
            return code
        if answer.strip().lower() == "q":
            return code


if __name__ == "__main__":
    raise SystemExit(main())
