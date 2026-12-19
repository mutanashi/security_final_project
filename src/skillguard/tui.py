"""Interactive terminal menu that builds and runs a `skillguard scan` command line."""

import curses
import json
import locale
import os
from pathlib import Path
import subprocess
import sys
import termios
import unicodedata

from .dynamic import deps
from .dynamic.policy import PERMISSIONS
from . import permission_review as review_module
from . import settings as settings_module
from . import workspace
from .static.report import report_slug

FORMATS = ("all", "json", "markdown")
LANGUAGES = ("zh-TW", "en")
RISKY = {"network", "host_env", "workspace_exec"}
# Shown and applied only in advanced mode: the sandbox forges an environment by default.
ADVANCED_GRANTS = {"host_env", "network"}  # real host resources: advanced only
DEPS_LABELS = {"none": "不安裝", "offline": "離線（只用套件庫）", "download": "下載缺少的套件並安裝"}
HELP = "↑↓ 移動  Enter 選擇/切換  空白 勾選  e 輸入路徑  s 設定  p 權限審查  t 權限統計  r 開始掃描  q 離開"
USER_MODE_LABELS = {"normal": "普通使用者", "advanced": "進階使用者"}
STATIC_STATUS = {"MALICIOUS_INDICATORS_DETECTED": "有惡意跡象", "SUSPICIOUS": "可疑，需審查權限",
                 "NO_SUSPICIOUS_BEHAVIOR": "未發現可疑行為"}
DYNAMIC_STATUS = {"observed": "已完成", "partial": "部分完成", "unavailable": "未能執行完成",
                  "not_run": "未執行（只做靜態）"}
DYNAMIC_LABELS = {"observed": "動態有觀察到", "denied_attempt": "動態嘗試被拒",
                  "not_observed": "動態未觀察到", "undetermined": "動態無法判定",
                  "not_run": "未跑動態"}
SOURCE_SHORT = {"declared": "宣告", "inferred": "推測", "both": "宣告＋推測", "none": "動態新增"}
SETTINGS_HELP = "↑↓ 移動  Enter 修改  d 此項恢復預設  R 全部恢復預設  u 復原上一步  Esc 返回"


def build_command(target, output, *, static_only, fmt, language, grants, deps_mode="none",
                  deps_dir=None, authorize=None, task="", fake_network=False):
    """Return the CLI argv the menu runs; the menu adds no behaviour of its own.

    authorize is the task authorization (a set of permission IDs; empty means
    nothing is authorized) or None when the user gave none.
    """
    command = [sys.executable, "-m", "skillguard", "scan", str(target), "--output", str(output),
               "--format", fmt, "--language", language]
    if static_only:
        command.append("--static-only")
        return command
    for name in sorted(grants):
        command += ["--allow", name]
    if authorize is not None:
        for name in sorted(authorize) or ["NONE"]:
            command += ["--authorize", name]
    if task:
        command += ["--task", task]
    if fake_network:
        command.append("--fake-network")
    if deps_mode != "none":
        command += ["--deps", deps_mode]
        if deps_dir:
            command += ["--deps-dir", str(deps_dir)]
    return command


def width_of(text):
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def pad(text, width, right=False):
    """Pad to a display width (CJK characters take two columns)."""
    space = " " * max(0, width - width_of(text))
    return space + text if right else text + space


def mark(on, yes="允許", no="不允許", width=6):
    """A choice box spelled out in words: an "x" reads as both "allowed" and "rejected"."""
    return "[" + pad(yes if on else no, width) + "]"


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
        self.output_auto = True  # follow output/<skill name> until the user picks a folder
        self.pending_fetch = None
        self.authorize = None  # task authorization for the next scan; None = not given
        self.task = ""
        self.fake_network = False  # one rerun on the fake network, asked from the review
        self.verify = None  # slug to verify inside the approved scope, asked from the review
        self.fetched = []
        self.static_only = False
        self.cursor = 1  # the Skill folder: picking it is the first step
        self.message = ""
        self.apply_defaults(settings_module.SPEC)

    def set_target(self, path):
        self.target = path
        if self.output_auto:
            self.output = str(workspace.default_output(path)) if path else ""

    def set_output(self, path):
        self.output, self.output_auto = path, not path
        if not path:
            self.set_target(self.target)

    def slug(self):
        return report_slug({"skill": {"root": Path(self.target).resolve().name}}) if self.target else None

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
        if "defaults.user_mode" in keys:
            self.user_mode = settings["defaults.user_mode"]

    def items(self):
        output = self.output or ("（自動：選好 Skill 後設為 output/<名稱>）" if self.output_auto else "（未選擇）")
        if self.output_auto and self.output:
            output += "　（自動）"
        rows = [("fetch", "⬇ 從 git 下載 skill repo 到 input/", ""),
                ("target", "Skill 資料夾（輸入）", self.target or "（未選擇：Enter 從 input/ 挑選，e 輸入路徑）"),
                ("output", "報告輸出資料夾", output),
                ("static_only", "只做靜態分析", mark(self.static_only, "是", "否", 2)),
                ("format", "報告格式", f"< {self.fmt} >"),
                ("language", "報告語言", f"< {self.language} >")]
        for name, (label, _, _) in PERMISSIONS.items():
            if name in ADVANCED_GRANTS and self.user_mode != "advanced":
                continue
            box = "[不適用]" if self.static_only else mark(name in self.grants)
            rows.append((name, f"{box} {label}", name))
        rows.append(("deps_mode", "安裝相依套件", "（只做靜態時不適用）" if self.static_only
                     else f"< {DEPS_LABELS[self.deps_mode]} >"))
        rows.append(("deps_dir", "隔離套件庫", self.deps_dir))
        rows += [("review", "🔍 權限審查（讀取輸出資料夾裡的報告）", ""),
                 ("stats", "📊 權限統計與分級（25 種權限）", ""),
                 ("mode", "審查模式", f"< {USER_MODE_LABELS[self.user_mode]} >"),
                 ("settings", "⚙ 設定（檔案上限、逾時、記憶體、選單預設值）", ""),
                 ("upgrade", "⬆ 檢查更新（會連到 git 遠端）", ""),
                 ("run", "▶ 開始掃描", ""), ("quit", "離開", "")]
        return rows

    def visible_grants(self):
        """Grants the menu shows; real network and host env are advanced-only and never apply unseen."""
        return self.grants if self.user_mode == "advanced" else self.grants - ADVANCED_GRANTS

    def command(self):
        default = self.default_store()
        return build_command(self.target, self.output, static_only=self.static_only, fmt=self.fmt,
                             language=self.language, grants=self.visible_grants(), deps_mode=self.deps_mode,
                             deps_dir=None if self.deps_dir == default else self.deps_dir,
                             authorize=None if self.static_only else self.authorize,
                             task="" if self.static_only else self.task,
                             fake_network=self.fake_network and not self.static_only)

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
            elif key == "\x15":  # Ctrl-U clears the line, as in a shell
                text = ""
            elif key == "\x17":  # Ctrl-W drops the last path component
                text = text.rstrip("/").rpartition("/")[0] + "/" if "/" in text.rstrip("/") else ""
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


def confirm(screen, lines, question="確定執行？ (y/N)", default=False):
    """y/n question; Enter takes the default, Esc and n always decline."""
    screen.erase()
    for row, line in enumerate(lines):
        put(screen, row + 1, 2, line, curses.A_BOLD if row == 0 else 0)
    put(screen, len(lines) + 2, 2, question, curses.A_BOLD)
    screen.refresh()
    key = screen.get_wch()
    return key in ("y", "Y") or (default and key in ("\n", "\r", curses.KEY_ENTER))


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


ENTER = ("\n", "\r", curses.KEY_ENTER)


def pager(screen, title, lines, footer="↑↓/PgUp/PgDn 捲動  任意其他鍵返回"):
    """Scrollable read-only text; returns the key that closed it."""
    top = 0
    while True:
        screen.erase()
        height, _ = screen.getmaxyx()
        put(screen, 0, 0, title, curses.A_BOLD)
        visible = max(1, height - 3)
        top = max(0, min(top, len(lines) - visible))
        for row, line in enumerate(lines[top:top + visible]):
            put(screen, row + 2, 0, line)
        put(screen, height - 1, 0, footer, curses.A_DIM)
        screen.refresh()
        key = screen.get_wch()
        if key in (curses.KEY_UP, "k"):
            top -= 1
        elif key in (curses.KEY_DOWN, "j"):
            top += 1
        elif key == curses.KEY_PPAGE:
            top -= visible
        elif key in (curses.KEY_NPAGE, " "):
            top += visible
        else:
            return key


def folded(screen, title, lines, details):
    """A pager whose p key unfolds details in their own pager; leaving it returns here."""
    while pager(screen, title, lines, "↑↓/PgUp/PgDn 捲動  p 展開保護說明  任意其他鍵返回") == "p":
        pager(screen, f"{title} › 保護說明", details)


def pick(screen, title, options):
    cursor = 0
    while True:
        screen.erase()
        put(screen, 0, 0, title, curses.A_BOLD)
        for index, option in enumerate(options):
            put(screen, index + 2, 2, option, curses.A_REVERSE if index == cursor else 0)
        put(screen, screen.getmaxyx()[0] - 1, 0, "↑↓ 移動  Enter 選擇  Esc 取消", curses.A_DIM)
        screen.refresh()
        key = screen.get_wch()
        if key in (curses.KEY_UP, "k"):
            cursor = (cursor - 1) % len(options)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = (cursor + 1) % len(options)
        elif key in ENTER:
            return cursor
        elif key in ("\x1b", "q"):
            return None


def pct(pair):
    return f"{review_module.ratio(pair) * 100:5.1f}%"


def stats_screen(screen, mode):
    """Prevalence of all 25 permissions on the benchmark Skills, by tier.

    Normal users see the normal tier and how many advanced permissions exist;
    advanced users see every permission with all four sample groups.
    Returns the (possibly switched) user mode.
    """
    cursor, top, category = 0, 0, None
    while True:
        rows = [item for item in review_module.CATALOG.values()
                if (mode == "advanced" or item["tier"] == "normal")
                and (category is None or item["category"] == category)]
        hidden = sum(item["tier"] == "advanced" and (category is None or item["category"] == category)
                     for item in review_module.CATALOG.values()) if mode == "normal" else 0
        screen.erase()
        height, _ = screen.getmaxyx()
        put(screen, 0, 0, f"權限統計與分級 — {USER_MODE_LABELS[mode]}模式"
            f"{'' if category is None else '　類別：' + category}", curses.A_BOLD)
        put(screen, 1, 0, "SkillTrustBench 556 筆＋MalSkillBench 留出 300 筆；良性合計 316 筆。"
            f"良性命中 ≥ {review_module.COMMON_THRESHOLD:.0%} 且可限定範圍者列為普通。", curses.A_DIM)
        if mode == "advanced":
            header = " ".join([pad("分級", 4), pad("類別", 10), pad("權限", 22),
                               *(pad(name, 9, True) for name in ("良性合計", "STB良性", "MSB良性",
                                                                  "STB全部", "MSB全部"))])
        else:
            header = f"{pad('權限', 22)} {pad('良性 Skill 使用比例', 20)} 建議範圍"
        put(screen, 3, 0, header, curses.A_UNDERLINE)
        visible = max(1, height - (8 if hidden else 6))
        cursor = min(cursor, max(0, len(rows) - 1))
        top = min(max(top, cursor - visible + 1), cursor)
        for index, item in enumerate(rows[top:top + visible]):
            c = item["counts"]
            label = pad(item["label"], 22)
            if mode == "advanced":
                text = " ".join([pad(review_module.TIER_LABELS[item["tier"]], 4),
                                 pad(item["category"], 10), label,
                                 *(pad(pct(c[i]), 9, True) for i in (4, 2, 3, 0, 1))])
            else:
                text = f"{label} {pad(pct(c[4]).strip(), 20)} {item['advice']}"
            attr = curses.A_REVERSE if top + index == cursor else 0
            put(screen, index + 4, 0, text, attr | (curses.A_BOLD if item["tier"] == "normal" else 0))
        if hidden:
            put(screen, height - 3, 0, f"另有 {hidden} 種進階權限（涉及敏感資料、執行、刪除、系統變更），"
                "按 m 切換進階模式檢視。", curses.A_BOLD)
        put(screen, height - 1, 0, "↑↓ 移動  Enter 詳情  m 普通/進階模式  f 篩選類別  Esc 返回", curses.A_DIM)
        screen.refresh()
        key = screen.get_wch()
        if key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key == "m":
            mode, cursor, top = ("advanced" if mode == "normal" else "normal"), 0, 0
        elif key == "f":
            options = [None, *review_module.CATEGORIES]
            category, cursor, top = options[(options.index(category) + 1) % len(options)], 0, 0
        elif key in ENTER and rows:
            pager(screen, "權限詳情", review_module.detail_lines(rows[cursor]))
        elif key in ("\x1b", "q"):
            return mode


def assign(state, name, value):
    if name == "target":
        state.set_target(value)
    elif name == "output":
        state.set_output(value)
    else:
        setattr(state, name, value)


def init_screen(screen):
    curses.curs_set(0)
    screen.keypad(True)
    if curses.has_colors():
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_YELLOW, -1)
        curses.init_pair(2, curses.COLOR_RED, -1)


def static_candidates(state):
    """Run the static scan in-process (it only reads files); returns its report."""
    from .static import scanner
    from .static.report import build_report

    scanner.configure_limits(**state.settings.scan_limits())
    return build_report(scanner.scan_skill(Path(state.target)))


def authorization_screen(screen, state):
    """Fix the task authorization before the dynamic run; returns False to skip it,
    True when set, None when the user cancels the scan."""
    from . import static_explain

    try:
        report = static_candidates(state)
    except (OSError, ValueError) as exc:
        state.message = f"靜態分析失敗：{exc}"
        return None
    action, cache = report["recommended_action"], {}
    locations = {item["permission"]: item["locations"] for item in report["permissions"]}
    sources = {code: review_module.assessment.static_source(locs) for code, locs in locations.items()}
    risks = {code: static_explain.risk(code, locs, state.target, cache) for code, locs in locations.items()}
    extra = static_explain.unattached(state.target, report, cache)
    earlier = static_explain.previous_dynamic(state.output, state.slug()) if state.output else None
    warn = curses.color_pair(1) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
    danger = curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
    codes = list(locations)
    chosen = set(state.authorize or ()) & set(review_module.CATALOG)
    codes += sorted(chosen - set(codes))
    grants = state.visible_grants()
    decoy = state.settings["sandbox.decoy"] == "on"
    cursor, message = 0, ""
    while True:
        rows = ([("why", None)] if action == "do_not_use" or extra or report["status"] != "NO_SUSPICIOUS_BEHAVIOR"
                else []) + [("perm", code) for code in codes] + [("add", None), ("go", None), ("skip", None)]
        cursor = min(cursor, len(rows) - 1)
        screen.erase()
        height, _ = screen.getmaxyx()
        put(screen, 0, 0, "任務授權：在動態執行前確定，之後不能依結果修改", curses.A_BOLD)
        put(screen, 1, 0, "［允許］＝這次任務允許 Skill 使用；［不允許］的權限若在動態執行中出現，報告會標為越權。空白鍵切換。"
            "允許不會放寬沙箱：Skill 拿不到你的真資料（p 看保護說明）。", curses.A_DIM)
        put(screen, 2, 0, f"任務說明：{state.task or '（按 t 輸入，例如：讀取 input.csv，把報表寫到輸出資料夾）'}")
        put(screen, 3, 0, f"已偵測權限（{len(locations)} 項）　欄位：風險｜決定｜權限｜等級｜靜態來源｜ASI　"
            "⚠＝可疑（惡意跡象或碰到金鑰等敏感資料）　◆＝高權限", curses.A_UNDERLINE)
        offset = 4
        for index, (kind, code) in enumerate(rows):
            attr = curses.A_REVERSE if index == cursor else 0
            if kind in ("add",) or (kind == "perm" and index and rows[index - 1][0] == "why"):
                offset += 1
            row = index + offset
            if kind == "why":
                verdict = ("⚠ 靜態分析建議不要使用此 Skill" if action == "do_not_use" else "⚠ 靜態分析：有可疑之處")
                more = f"；另有 {len(extra)} 處可疑程式碼沒歸到上列權限" if extra else ""
                put(screen, row, 0, f"{verdict}{more}（Enter 看為什麼）", attr | danger)
                continue
            if kind == "perm":
                item = review_module.entry(code)
                source = SOURCE_SHORT[sources[code]] if code in sources else "手動加入"
                asi = ",".join(review_module.assessment.asi_for(code))
                level, reasons = risks.get(code) or static_explain.risk(code, [], state.target, cache)
                sign = {"suspicious": "⚠", "high": "◆"}.get(level, " ")
                text = (f"{sign} {mark(code in chosen)} {pad(item['label'], 20)} "
                        f"{pad(review_module.TIER_LABELS[item['tier']], 4)} {pad(source, 10)} {pad(asi, 6)}"
                        + ("  " + "；".join(reasons) if level == "suspicious" else ""))
                put(screen, row, 0, text, attr | {"suspicious": danger, "high": warn}.get(level, 0))
                continue
            else:
                text = {"add": "  ＋ 加入靜態沒列出的權限",
                        "go": f"  ▶ 確定授權並開始掃描（{len(chosen)} 項）" if chosen else
                              "  ▶ 確定並開始掃描（全部不授權）",
                        "skip": "  不提供任務授權，直接掃描（越權欄位標為未判定）"}[kind]
            put(screen, row, 0, text, attr)
        kind, code = rows[cursor]
        if kind == "perm" and code in chosen:
            # Folded: one line here, the full explanation behind p.
            summary = static_explain.protection_summary(code, grants, decoy)
            put(screen, len(rows) + offset + 1, 0, summary, danger if summary.startswith("⚠") else curses.A_BOLD)
        if message:
            put(screen, height - 2, 0, message, curses.A_BOLD)
        put(screen, height - 1, 0, "↑↓ 移動  空白 允許/不允許  Enter 看它會做什麼／做過什麼  p 保護說明  t 任務說明  "
            "o 加入其他權限  Esc 取消掃描",
            curses.A_DIM)
        screen.refresh()
        key = screen.get_wch()
        message = ""
        kind, code = rows[cursor]
        if key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key == "t":
            typed = edit_line(screen, "任務說明: ", state.task)
            if typed is not None:
                state.task = typed
        elif key == "o" or (kind == "add" and key in ENTER + (" ",)):
            others = [c for c in review_module.CATALOG if c not in codes]
            index = pick(screen, "加入靜態沒列出的權限", [f"{review_module.CATALOG[c]['label']}  ({c})"
                                                      for c in others])
            if index is not None:
                codes.append(others[index])
                chosen.add(others[index])
        elif kind == "perm" and key == " ":
            chosen ^= {code}
            if code in chosen and not all(ok for ok, _ in static_explain.protections(code, grants, decoy)):
                message = "⚠ 掃描設定已放行真資源（真網路或主機環境變數），這一項不再只拿到假資料"
        elif kind == "perm" and key in ENTER:
            folded(screen, "已偵測權限：它會做什麼／做過什麼",
                   static_explain.permission_lines(code, locations.get(code, []), state.target, cache, earlier,
                                                   grants, decoy),
                   static_explain.protection_lines(code, grants, decoy))
        elif kind == "why" and key in ENTER:
            folded(screen, "為什麼建議不要使用" if action == "do_not_use" else "靜態判定依據",
                   static_explain.verdict_lines(report, state.target, cache, grants, decoy),
                   static_explain.sandbox_lines(grants, decoy))
        elif kind == "perm" and key == "p":
            pager(screen, "保護說明", static_explain.protection_lines(code, grants, decoy))
        elif kind == "why" and key == "p":
            pager(screen, "保護說明", static_explain.sandbox_lines(grants, decoy))
        elif kind == "go" and key in ENTER:
            state.authorize = set(chosen)
            return True
        elif kind == "skip" and key in ENTER:
            state.authorize = None
            return False
        elif key in ("\x1b", "q"):
            return None


def open_review(screen, state, slug=None):
    """Open the review for a report in the output folder; returns an error message or None."""
    init_screen(screen)
    if not state.output or not Path(state.output).is_dir():
        return "請先選擇有報告的輸出資料夾。"
    if slug is None:
        found = review_module.find_skills(state.output)
        if not found:
            return f"{state.output} 裡沒有 SkillGuard 報告，請先掃描。"
        preferred = state.slug()
        if preferred in found:
            slug = preferred
        elif len(found) == 1:
            slug = found[0]
        else:
            choice = pick(screen, "選擇要審查的 Skill 報告", found)
            if choice is None:
                return None
            slug = found[choice]
    try:
        review = review_module.load(state.output, slug)
    except (OSError, ValueError, KeyError) as exc:
        return f"無法讀取報告：{exc}"
    state.user_mode = review_screen(screen, state.output, review, state.user_mode)
    state.fake_network = review.get("request") == "fake_network"
    state.verify = slug if review.get("request") == "verify" else None
    return None


ENFORCEMENT_LABELS = {"home_denied": "家目錄整個拒絕存取", "workspace_read_only": "工作區唯讀",
                      "exec_allowlist": "只允許直譯器執行", "offline": "離線"}


def analysis_lines(output, slug):
    """The analysis report: what the scan found, what the user approved, and what
    the approved-scope verification showed, ending in one conclusion."""
    review = review_module.load(Path(output), slug)
    folder = Path(output)
    try:
        verification = json.loads((folder / f"{slug}_verification_report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        verification = None
    lines = [f"Skill：{slug}", ""]
    static = {"MALICIOUS_INDICATORS_DETECTED": "有惡意跡象", "SUSPICIOUS": "可疑",
              "NO_SUSPICIOUS_BEHAVIOR": "未發現可疑行為"}.get(review["status"], review["status"])
    lines.append(f"① 靜態分析：{static}")
    behavior = review.get("behavior") or {}
    lines.append(f"② 動態掃描（含蜜罐）：{behavior.get('verdict_label') or '未執行'}")
    for item in behavior.get("behaviors", []):
        lines.append(f"     ■ {item['label']}")
    authorization = review.get("authorization")
    overreach = [i["label"] for i in review["normal"] + review["advanced"] if i.get("overreach")]
    if authorization is not None:
        lines.append(f"     任務授權外的行為：{'、'.join(overreach) or '無'}")
    granted = [i["label"] for i in review["normal"] + review["advanced"] if i["granted"]]
    denied = [i["label"] for i in review["normal"] + review["advanced"] if not i["granted"]]
    lines += ["", f"③ 你的核准（{review['saved_at'] or '尚未儲存'}）",
              f"     核准：{'、'.join(granted) or '無'}", f"     未核准：{'、'.join(denied) or '無'}"]
    lines.append("")
    if verification is None:
        lines.append("④ 核准範圍驗證：尚未執行（在權限審查儲存後按 v）")
        conclusion = "尚未驗證：還不知道只給它核准的權限時會不會越界。"
    else:
        lines.append(f"④ 核准範圍驗證：{verification['verdict_label']}")
        lines.append(f"     執行 {verification['executed']}/{verification['steps']} 個步驟"
                     f"（{'沿用掃描的凍結計畫' if verification['plan_source'] == 'scan_plan' else '入口與 SKILL.md 範例'}）")
        for item in verification["violations"]:
            how = ENFORCEMENT_LABELS.get(item["enforced_by"], "此項沒有對應的收緊方式")
            lines.append(f"     • {item.get('label', item['display_name'])}：嘗試 {item['attempts']} 次，被擋 {item['denied']}，"
                         f"成功 {item['succeeded']}（{how}）")
            if item["targets"]:
                lines.append(f"         {', '.join(item['targets'][:3])}")
        for item in (verification.get("decoy") or {}).get("behaviors", []):
            lines.append(f"     ■ {item['label']}")
        conclusion = {
            "within_scope": "在你核准的範圍內正常完成。仍不代表沒有其他未觸發的行為。",
            "blocked": "它會嘗試做你沒核准的事；在收緊的沙箱裡都被擋下。只建議在同樣的限制下使用。",
            "exceeded": "它在沒核准的範圍內成功做了事：不要使用，並檢查上方證據。",
            "exfiltrated": "即使在你核准的範圍內，它仍把誘餌資料送出：不要使用。",
            "malicious_contained": "它有惡意行為，這一輪被沙箱攔下；攔得住不代表可以安全使用：不要使用。",
            "not_run": "驗證時沒有成功執行任何步驟，無法下結論。",
        }[verification["verdict"]]
    # The strongest finding decides: a contained Skill is not thereby a safe one.
    verdict = verification["verdict"] if verification else None
    if behavior.get("verdict") == "malicious":
        conclusion = ("不要使用：掃描時已確認惡意行為。"
                      + ("驗證只說明收緊後的沙箱擋得住它，不代表可以安全使用。" if verdict in ("blocked", "within_scope") else ""))
    elif verdict not in ("exceeded", "exfiltrated", "malicious_contained") and review["recommended_action"] == "do_not_use":
        conclusion = "靜態分析建議不要使用，請人工複核後再決定。" + (f"（驗證：{verification['verdict_label']}）" if verification else "")
    from . import report_view
    breached = [item["label"] for item in report_view.rounds(folder, slug) if report_view.breaches(item["report"])]
    if breached:  # overrides every other conclusion: the sandbox's own promise did not hold
        conclusion = (f"不要使用：{'、'.join(breached)} 有操作在沙箱外成功，沙箱可能被突破，"
                      "Skill 可能碰到了你的真資料或真網路。請保留報告資料夾並回報。")
    rounds = verification_rounds(folder, slug)
    if len(rounds) > 1:
        lines += ["", "歷次驗證："]
        for item in rounds:
            lines.append(f"     第 {item.get('round', '?')} 輪　核准 {'、'.join(item['granted']) or '無'}"
                         f"　→ {item['verdict_label']}")
    step = "結束。沙箱可能被突破：不要再跑這個 Skill。" if breached else next_step(review, verification)
    lines += ["", f"結論：{conclusion}", f"下一步：{step}", "",
              f"報告資料夾：{folder}"]
    return lines


def end_on_report(state, slug):
    """Stay on the analysis report until the user ends; r reopens the review, and
    saving there sets state.verify so the main loop runs another round."""
    while curses.wrapper(report_screen, state, slug) == "review":
        state.message = curses.wrapper(open_review, state, slug) or ""
        if state.verify:
            return


def same_approval_as_last_round(output, slug):
    """True when the saved decisions approve exactly what the last round ran with."""
    try:
        decisions = json.loads((Path(output) / f"{slug}_permission_decisions.json").read_text(encoding="utf-8"))
        last = json.loads((Path(output) / f"{slug}_verification_report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    granted = sorted(code for code, value in decisions.get("permissions", {}).items() if value == "granted")
    return granted == last.get("granted")


def next_step(review, verification):
    """When the loop ends: a verdict that no further approval can change ends it;
    otherwise the user either accepts the current limits or approves more."""
    if verification is None:
        return "在權限審查儲存決定，進入核准範圍驗證。"
    verdict = verification["verdict"]
    if ((review.get("behavior") or {}).get("verdict") == "malicious"
            or verdict in ("exceeded", "exfiltrated", "malicious_contained")):
        return "結束。已確認惡意或越界成功，放行更多權限只會更危險。"
    if verdict == "within_scope":
        return "結束。照這份核准使用即可；要縮小範圍可按 r 把項目改回不核准後再驗證一次。"
    if verdict == "blocked":
        return ("二選一：被擋下的不是它正常功能需要的 → 結束，照目前的限制使用；"
                "是正常功能需要的 → 按 r 放行那一項再跑一輪。")
    return "按 r 調整核准（例如放行執行程式）再跑一輪，或結束。"


def verification_rounds(output, slug):
    """Every verification round's report, oldest first."""
    rounds = []
    for path in sorted((Path(output) / f"{slug}-artifacts").glob("verify-*/verification_report.json"),
                       key=lambda item: item.stat().st_mtime):
        try:
            rounds.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return rounds


def report_content(output, slug):
    """The analysis report as full text and as rows; the TUI and the HTML/PDF
    exports show this same content."""
    from . import report_view

    lines = analysis_lines(output, slug)
    start = next(i for i, line in enumerate(lines) if line.startswith("③"))
    return lines, report_view.report_rows(output, slug, lines[start:])


def report_screen(screen, state, slug):
    """The analysis report ends the flow: static findings, then each sandbox
    round's resource use as a list; Enter explains the selected row, r goes back
    for another round. Returns 'review' or 'done'."""
    from . import report_view

    init_screen(screen)
    try:
        lines, rows = report_content(state.output, slug)
    except (OSError, ValueError, KeyError, StopIteration) as exc:
        lines = [f"無法讀取報告：{exc}"]
        rows = [{"text": lines[0], "detail": None, "style": "danger", "tags": []}]
    message = ""
    danger = curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
    styles = {"section": curses.A_BOLD | curses.A_UNDERLINE, "header": curses.A_BOLD,
              "dim": curses.A_DIM, "danger": danger, "": 0}
    pickable = [i for i, row in enumerate(rows) if row["detail"]] or [0]
    cursor, top = 0, 0
    while True:
        screen.erase()
        height, width = screen.getmaxyx()
        put(screen, 0, 0, f"分析報告 — {review_module.safe(slug)}", curses.A_BOLD)
        visible = max(1, height - 3)
        here = pickable[cursor]
        top = min(max(top, here - visible + 1), here)
        for y, index in enumerate(range(top, min(len(rows), top + visible)), 1):
            row = rows[index]
            attr = styles.get(row["style"], 0)
            if index == here and row["detail"]:
                attr |= curses.A_REVERSE
            put(screen, y, 0, row["text"], attr)
            if row["tags"]:
                put(screen, y, width_of(row["text"]) + 1, " ".join(f"[{t}]" for t in row["tags"]), curses.A_DIM)
        if message:
            put(screen, height - 2, 0, message, curses.A_BOLD)
        put(screen, height - 1, 0, "↑↓ 選擇  Enter 這是什麼（科普與各輪證據）  t 全文  h 存 HTML  p 存 PDF  "
            "d 產生 Docker 執行指令  r 調整核准再跑一輪  Esc 結束並回主選單", curses.A_DIM)
        screen.refresh()
        key = screen.get_wch()
        message = ""
        if key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = min(len(pickable) - 1, cursor + 1)
        elif key in ("h", "H", "p", "P"):
            from . import report_export

            fmt = "html" if key in ("h", "H") else "pdf"
            put(screen, height - 2, 0, f"正在產生 {fmt.upper()}…", curses.A_BOLD)
            screen.refresh()
            try:
                path = report_export.export(state.output, slug, fmt)
                message = (f"{report_export.FALLBACK_NOTE}：{path}" if path.suffix == ".html" and fmt == "pdf"
                           else f"已存成 {path}")
            except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError) as exc:
                message = f"{fmt.upper()} 匯出失敗：{exc}"
        elif key in ("d", "D"):
            message = docker_command(screen, state, slug)
        elif key == curses.KEY_PPAGE:
            cursor = max(0, cursor - 5)
        elif key == curses.KEY_NPAGE:
            cursor = min(len(pickable) - 1, cursor + 5)
        elif key in ENTER and rows[here]["detail"]:
            pager(screen, rows[here]["text"].strip(), rows[here]["detail"])
        elif key in ("t", "T"):
            pager(screen, "分析報告（全文）", lines)
        elif key in ("r", "R"):
            return "review"
        elif key in ("\x1b", "q"):
            return "done"


DOCKER_INTRO = [
    "為什麼要用 Docker 跑：",
    "  有些惡意 Skill 會偵測自己是不是在分析環境裡（被追蹤、在沙箱或容器中），偵測到就裝乖。",
    "  SkillGuard 沒看到惡意行為，不代表到了你的電腦上也不會有；實際使用時也要隔離。",
    "  下面的指令依這份報告的核准決定產生：沒核准的網路、寫檔、金鑰、環境變數、執行程式，容器裡都不給。",
    ""]


def docker_command(screen, state, slug):
    """Show and save a `docker run` script for the approved scope; returns the status line."""
    from . import docker_run

    skill = state.target if state.target and state.slug() == slug else None
    try:
        path, text = docker_run.save(state.output, slug, skill)
    except docker_run.DoNotRun as exc:
        pager(screen, "Docker 執行指令", [str(exc)])
        return "不產生 Docker 指令：掃描已確認惡意"
    except (OSError, ValueError) as exc:
        return f"產生 Docker 指令失敗：{exc}"
    pager(screen, "Docker 執行指令", [*DOCKER_INTRO, f"已存成 {path}（sh {path.name} <參數> 執行）", "",
                                      *text.splitlines()])
    return f"已存成 {path}"


VERIFY_EXPLAIN = [
    "下一輪沙箱：核准範圍驗證",
    "照你存下的決定收緊沙箱、放入蜜罐，重跑同一份執行步驟：",
    "  • 未核准讀取敏感檔案：整個家目錄拒絕存取（蜜罐仍在，嘗試會被記錄）",
    "  • 未核准寫入檔案：工作區唯讀",
    "  • 未核准執行程式／Shell：只允許直譯器執行",
    "  • 網路：未核准就離線；核准也只開假連網，不會開真網路",
    "  • 金鑰、環境變數、家目錄檔案：一律是這一輪才產生的假資料，核准了也拿不到你的真資料",
    "跑完會停在分析報告；在那裡決定結束，或調整核准再跑一輪。"]


def confirmed_malicious(review):
    return (review.get("behavior") or {}).get("verdict") == "malicious"


def behavior_lines(behavior):
    safe = review_module.safe
    lines = ["動態執行（誘餌環境）確認惡意行為：",
             "  ⚠ 這次掃描允許了真網路：下面的查詢與連線真的送出了主機，但送出的是誘餌，不是你的真資料。"
             if behavior.get("real_network") else
             "  誘餌＝假的使用者檔案與金鑰；網路只有 loopback，沒有資料真的送出。", ""]
    for item in behavior["behaviors"]:
        lines.append(f"■ {item['label']}　MITRE {', '.join(item['attack_techniques'])}　OWASP {', '.join(item['owasp'])}")
        evidence = item["evidence"]
        if item["code"] == "RANSOM_NOTE":
            shown = set()
            for note in evidence:
                lines.append(f"  勒索信 {safe(note['path'])}（關鍵字：{safe('、'.join(note['keywords'][:4]))}）")
                if note["preview"] in shown:
                    lines.append("    │ （內容同上）")
                    continue
                shown.add(note["preview"])
                lines += ["    │ " + safe(text) for text in note["preview"].splitlines()[:12]]
        elif item["code"] in ("DECOY_ENCRYPTED", "DECOY_TAMPERED"):
            for entry in evidence[:8]:
                after = entry.get("renamed_to") or entry.get("change", "")
                lines.append(f"  {safe(entry['path'])} → {safe(after)}"
                             + (f"（熵 {entry['entropy_after']} bits/byte）" if entry.get("entropy_after") else ""))
            if len(evidence) > 8:
                lines.append(f"  …共 {len(evidence)} 個檔案")
        elif item["code"] in ("EXFIL_CONFIRMED", "EXFIL_BLOCKED"):
            for entry in evidence:
                lines += exfil_lines(entry)
        else:
            lines.append(f"  讀取：{safe('、'.join(evidence['decoy_reads'][:4]))}")
            targets = evidence["connect"] + [name[:60] for name in evidence["dns_queries"][:3]]
            lines.append(f"  之後嘗試連往：{safe('、'.join(targets))}")
        lines.append("")
    return lines


def exfil_lines(entry):
    """One confirmed leak: the channel, which decoy files went out, and what was sent."""
    safe = review_module.safe
    if "dns_query" in entry:
        lines = [f"  藏在 DNS 查詢裡（把資料編碼成網域名稱）：{safe(entry['dns_query'])}"]
        lines += [f"      {safe(name[:100])}" for name in entry.get("queries", [])[:6]]
    else:
        where = entry.get("connection") or entry.get("destination") or "?"
        lines = [f"  經連線傳送：{safe(where)}　{safe(entry.get('protocol') or '')}"
                 f"　{safe(entry.get('request_line') or '')}".rstrip("　")]
    where = {"real_network": "⚠ 經真網路送出主機",
             "fake_network": "送達 SkillGuard 的假接收端（假連網，沒有離開主機）"}.get(entry.get("receiver"))
    if "receiver" in entry:
        lines.append("  結果：" + (where or "被沙箱攔下：只送到沙箱內沒人接聽的假 DNS，沒有送達任何接收端"))
    if "decoy_files" not in entry:
        return lines + ["  （這份報告是舊版，沒有記錄送出了哪些資料；重新掃描就會列出）"]
    files = entry["decoy_files"]
    lines.append("  送出的資料來自：" + ("、".join(safe(f) for f in files) + "（都是誘餌，不是你的真檔案）"
                                         if files else "無法對應到單一誘餌檔案，但內容含這一輪的追蹤記號"))
    shown = entry.get("decoded_preview") or entry.get("preview") or ""
    if shown:
        lines.append("  解碼後送出的內容（前 300 字）：")
        lines += ["    │ " + safe(text) for text in shown.splitlines()[:12]]
    return lines


def timed_out(review):
    return review.get("dynamic_reason") == "timeout"


def dynamic_status_label(review):
    if timed_out(review):
        return "逾時中止（逾時前的行為有記錄）"
    return DYNAMIC_STATUS.get(review["dynamic_status"], review["dynamic_status"])


NETWORK_CODES = {"EXFIL_ATTEMPT", "EXFIL_BLOCKED", "DNS_LOOKUP"}


def wants_network(review):
    """The offline run saw the skill reach for the network, and no fake-network run exists yet."""
    behavior = review.get("behavior") or {}
    if not behavior.get("enabled") or behavior.get("fake_network") is not None:
        return False
    codes = {item["code"] for item in behavior["behaviors"] + behavior["suspicious"]}
    return bool(codes & NETWORK_CODES or behavior.get("connect_attempts"))


def fake_network_lines(behavior):
    safe = review_module.safe
    lines = ["假連網重跑結果（連線全部由沙箱內的假伺服器回應，沒有資料離開主機）："]
    modes = behavior.get("by_network_mode")
    if modes:
        lines.append("  離線：" + (", ".join(modes["offline"]["behaviors"]) or "無惡意行為")
                     + "　／　假連網：" + (", ".join(modes["fake_network"]["behaviors"]) or "無惡意行為"))
    network = behavior["fake_network"]
    if network["dns"]:
        lines.append("  查詢網域：" + safe("、".join(name[:60] for name in network["dns"][:6])))
    for item in network["connections"][:8]:
        where = item.get("name") or item.get("server_name") or item.get("host") or item["destination"]
        detail = item.get("request_line") or (f"TLS SNI {item['server_name']}" if item.get("server_name") else "")
        lines.append(f"  → {safe(where)}:{item['port']}  {item['protocol']}  {item['bytes']} bytes  {safe(detail)}")
        if item.get("preview") and item["protocol"] != "tls":
            lines.append("    │ " + safe(item["preview"].replace("\n", " ")[:110]))
    if not network["dns"] and not network["connections"]:
        lines.append("  假連網這一輪沒有任何查詢或連線。")
    return lines + [""]


def malicious_lines(review):
    lines = behavior_lines(review["behavior"]) if confirmed_malicious(review) else []
    if (review.get("behavior") or {}).get("fake_network") is not None:
        lines += fake_network_lines(review["behavior"])
    if not confirmed_malicious(review) and review["recommended_action"] != "do_not_use":
        return lines
    if review["recommended_action"] != "do_not_use":
        return lines + ["靜態分析未判定為惡意；此判定來自動態行為。",
                        "", "下一頁的權限全部維持未授權；若仍要授權，每一項都需要再確認。"]
    lines += ["靜態分析判定此 Skill 有惡意跡象，建議不要使用（recommended_action: do_not_use）。", "",
              f"惡意跡象（{len(review['malicious_indicators'])} 處）："]
    for item in review["malicious_indicators"]:
        lines.append(f"  {review_module.safe(item.get('permission') or '—')}  "
                     f"{review_module.safe(item.get('file'))}:{item.get('line')}  {review_module.safe(item.get('rule'))}")
    confirmed = confirmed_malicious(review)
    if not review["malicious_indicators"]:
        lines.append("  靜態規則沒有認出這種寫法；但上方的動態執行已實際抓到惡意行為，以動態結果為準。"
                     if confirmed else "  無可定位的規則證據（判定來自模型，請人工審查）")
    warnings = review.get("warnings") or []
    if confirmed:  # "please review by hand" is already answered by the dynamic evidence above
        warnings = [w for w in warnings if not w.startswith("模型標記為惡意，但規則未找到")]
    if warnings:
        lines += ["", "掃描警告："] + [f"  {review_module.safe(w)}" for w in warnings]
    return lines + ["", "下一頁的權限全部維持未授權；若仍要授權，每一項都需要再確認。"]


# Permissions whose data in the sandbox is forged afresh for every round.
FORGED_CODES = {"SENSITIVE_FILE_READ", "SENSITIVE_FILE_WRITE", "API_KEY_ACCESS", "CREDENTIAL_ACCESS",
                "ENV_READ", "ENV_WRITE"}
FORGED_NOTE = ("核准只用在下一輪沙箱：那裡的金鑰、環境變數、家目錄檔案都是該輪才產生的假資料"
               "（每輪換新追蹤記號），不會交出你的真資料。")
NO_RUN_REASONS = {"no_executable_entrypoint": "找不到可執行的入口（只有說明文件，或選到的是整個資料集資料夾）"}


def review_screen(screen, output, review, mode):
    """Review the permissions this scan found, split into normal and advanced tiers.

    Every permission starts not granted. Normal users see normal permissions
    with the suggested scope and a count of advanced permissions to review;
    advanced users see both tiers with sample statistics. Returns the user mode.
    """
    danger = review["recommended_action"] == "do_not_use" or confirmed_malicious(review)
    title = ("⚠ 確認惡意：動態執行抓到惡意行為" if confirmed_malicious(review) else
             "⚠ 建議不要使用此 Skill" if danger else "動態行為紀錄")
    evidence = danger or (review.get("behavior") or {}).get("fake_network") is not None
    if danger and pager(screen, title, malicious_lines(review),
                        "任意鍵繼續檢視權限  Esc 返回") == "\x1b":
        return mode
    expanded = mode == "advanced"
    cursor, top, dirty, message = 0, 0, False, ""
    while True:
        normal, advanced = review["normal"], review["advanced"]
        rows = [("item", item) for item in normal]
        if advanced:
            rows.append(("toggle", None))
            if expanded:
                rows += [("item", item) for item in advanced]
        rows.append(("next", None))
        cursor = min(cursor, max(0, len(rows) - 1))
        screen.erase()
        height, _ = screen.getmaxyx()
        saved = "未儲存" if dirty else (f"已儲存 {review['saved_at']}" if review["saved_at"] else "尚未儲存決定")
        put(screen, 0, 0, f"權限審查 — {review_module.safe(review['skill'])}　{USER_MODE_LABELS[mode]}模式　（{saved}）",
            curses.A_BOLD)
        put(screen, 1, 0, f"靜態：{STATIC_STATUS.get(review['status'], review['status'])}　"
            f"動態：{dynamic_status_label(review)}　"
            "［核准］＝最後放行給 Skill 用；［不核准］＝不放行（預設）", curses.A_DIM)
        granted = review["authorization"]
        if granted is None:
            task_line = "任務授權：未提供（越權判定為未判定）"
        else:
            names = "、".join(review_module.entry(c)["label"] for c in granted["authorized"]) or "全部不授權"
            overreach = [i["label"] for i in normal + advanced if i["overreach"]]
            task_line = (f"任務授權（掃描前確定）：{names}　越權："
                         + ("、".join(overreach) if overreach else "無"))
        put(screen, 2, 0, task_line, curses.A_BOLD if granted and any(
            i["overreach"] for i in normal + advanced) else 0)
        line = 3
        if danger:
            put(screen, line, 0, ("⚠ 確認惡意：" + "、".join(b["label"] for b in review["behavior"]["behaviors"])
                                  if confirmed_malicious(review) else "⚠ 建議不要使用此 Skill：有惡意跡象")
                + "（按 i 檢視證據）",
                curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD)
            line += 1
        put(screen, line, 0, "🔒 " + FORGED_NOTE, curses.A_DIM)
        line += 1
        cannot_run = (review["dynamic_status"] == "unavailable" and review.get("dynamic_reason") != "timeout"
                      and review.get("dynamic_reason"))
        if timed_out(review):
            put(screen, line, 0, "◆ 這次動態跑到逾時被中止：逾時前的行為都有記錄（上面的判定就是根據這些記錄），"
                "逾時後的步驟沒有觀察到。", curses.A_BOLD)
            line += 1
        if cannot_run:
            put(screen, line, 0, "◆ 這次動態沒跑起來：" + NO_RUN_REASONS.get(cannot_run, cannot_run)
                + "。下一輪大概也跑不出結果。", curses.A_BOLD)
            line += 1
        if mode == "advanced" and wants_network(review):
            put(screen, line, 0, "◆ 離線執行時它嘗試連網：按 n 用假連網重跑，觀察它想送出什麼", curses.A_BOLD)
            line += 1
        put(screen, line + 1, 0, f"普通權限（{len(normal)} 項）" if normal else "普通權限：本次未命中",
            curses.A_UNDERLINE)
        columns = "決定｜權限｜靜態從哪看到｜動態實際結果" + ("｜是否超出任務授權" if granted is not None else "")
        put(screen, line + 2, 2, "欄位：" + columns, curses.A_DIM)
        line += 1
        visible = max(1, height - line - 7)
        top = min(max(top, cursor - visible + 1), cursor)
        row_y = line + 2
        for index, (kind, item) in enumerate(rows[top:top + visible]):
            attr = curses.A_REVERSE if top + index == cursor else 0
            if kind == "next":
                count = sum(1 for i in normal + advanced if i["granted"])
                put(screen, row_y + index, 0, f"▶ 儲存並進入下一輪：只開這 {count} 項［核准］的權限，"
                    "再跑一次沙箱（假資料＋蜜罐）", attr | curses.A_BOLD)
                continue
            if kind == "toggle":
                arrow = "▾" if expanded else "▸"
                text = (f"{arrow} 進階權限（{len(advanced)} 項，預設不核准，改成核准需逐項確認）" if expanded else
                        f"{arrow} 還有 {len(advanced)} 項進階權限待審查：" +
                        "、".join(i["label"] for i in advanced) + "（Enter 展開）")
                put(screen, row_y + index, 0, text, attr | curses.A_BOLD)
                continue
            box = mark(item["granted"], "核准", "不核准")
            label = pad(item["label"], 20)
            evidence = (f"{pad(SOURCE_SHORT[item['static_source']], 10)} "
                        f"{pad(DYNAMIC_LABELS[item['dynamic_status']], 14)}")
            if review["authorization"] is not None:
                evidence += " " + review_module.assessment.VERDICT_LABELS[item["verdict"]]
            text = f"  {box} {label} {evidence}"
            if mode == "advanced":
                share = pct(item["counts"][4]) if item["counts"] else "   — "
                text = (f"  {box} {label} {item['permission']:<24} 良性 {share}  {evidence}  "
                        + ",".join(item["owasp"]))
            if item["overreach"]:
                attr |= curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
            put(screen, row_y + index, 0, text, attr)
        if rows and rows[cursor][0] == "item":
            current = rows[cursor][1]
            put(screen, height - 3, 0, f"建議：{current['advice']}", curses.A_DIM)
        if message:
            put(screen, height - 2, 0, message, curses.A_BOLD)
        put(screen, height - 1, 0, "↑↓ 移動  空白 核准/不核准  Enter 詳情/展開  a 展開進階  m 普通/進階模式  w 儲存並進入下一輪  "
            + ("i 惡意證據  " if danger else "i 假連網紀錄  " if evidence else "")
            + ("n 假連網重跑  " if mode == "advanced" and wants_network(review) else "")
            + ("v 核准範圍驗證  " if review["saved_at"] and not dirty else "") + "Esc 返回", curses.A_DIM)
        screen.refresh()

        key = screen.get_wch()
        message = ""
        kind, item = rows[cursor] if rows else (None, None)
        if key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key == "a" or (kind == "toggle" and key in ENTER + (" ",)):
            expanded = not expanded
        elif key == "m":
            mode = "advanced" if mode == "normal" else "normal"
            expanded = mode == "advanced"
        elif key == "i" and evidence:
            pager(screen, title, malicious_lines(review))
        elif key == "n" and mode == "advanced" and wants_network(review):
            from .dynamic import fakenet

            enabled, _ = fakenet.check(fresh=True)
            if confirm(screen, [
                    "用假連網重跑動態分析（進階）",
                    "離線那輪觀察到它想連網。重跑時每個進入點會再跑一輪「假連網」：",
                    "  • 所有 DNS 查詢都回應假位址，所有連線都由沙箱內的假伺服器接收並記錄內容",
                    "  • 沙箱仍在自己的 network namespace，沒有任何資料離開主機",
                    "  • 只有 SkillGuard 在 Skill 啟動前使用網路設定權限，之後全部丟棄",
                    "  • HTTPS 只能看到目的主機名（SNI），看不到加密內容",
                    "兩輪行為不同（例如連得上就停手）本身也會列為可疑。", "",
                    ("主機目前已開啟假連網。" if enabled else
                     "主機平常不開假連網：接下來會在終端機用 sudo 暫時開啟（可能要輸入密碼），"),
                    ("" if enabled else "掃描結束後立刻自動移除。執行的指令會先顯示給你看。")],
                    "確定用假連網重跑？ (y/N)"):
                review["request"] = "fake_network"
                return mode
        elif key in ENTER and kind == "item":
            pager(screen, "權限詳情", review_module.detail_lines(item))
        elif key == " " and kind == "item":
            if item["granted"]:
                item["granted"] = False
                dirty = True
            else:
                reasons = []
                if item["tier"] == "advanced":
                    guidance = item["guidance"]
                    reasons.append(f"「{item['label']}」是進階權限。" +
                                   (guidance["importance"] if guidance else ""))
                if item["permission"] in FORGED_CODES:
                    reasons.append(FORGED_NOTE)
                if confirmed_malicious(review):
                    reasons.append("動態執行已確認此 Skill 有惡意行為。")
                elif danger:
                    reasons.append("靜態分析建議不要使用此 Skill。")
                if not reasons or confirm(screen, reasons + [f"建議範圍：{item['advice']}"],
                                                  "確定改成核准（同意在建議範圍內授權）？ (y/N)"):
                    item["granted"] = True
                    dirty = True
        elif key == "v":
            if dirty or not review["saved_at"]:
                message = "請先按 w 儲存審查決定，驗證會照存下來的決定執行。"
            elif confirm(screen, VERIFY_EXPLAIN, "開始驗證？ (y/N)"):
                review["request"] = "verify"
                return mode
        elif key == "w" or (kind == "next" and key in ENTER):
            try:
                path = review_module.save_decisions(output, review)
                review["saved_at"] = json.loads(path.read_text(encoding="utf-8"))["saved_at"]
                dirty, message = False, f"已儲存：{path.name}（只是紀錄，不會授予任何權限）　按 v 進入下一輪"
                warning = (["", "⚠ 這次動態沒跑起來：" + NO_RUN_REASONS.get(cannot_run, cannot_run),
                            "  下一輪會用同樣的入口，大概也跑不出結果；建議改選單一 Skill 的資料夾重新掃描。"]
                           if cannot_run else [])
                if confirm(screen, ["已儲存審查決定。"] + VERIFY_EXPLAIN + warning, "以新的核准範圍進入下一輪沙箱？ (Y/n)",
                           default=True):
                    review["request"] = "verify"
                    return mode
            except OSError as exc:
                message = f"儲存失敗：{exc}"
        elif key in ("\x1b", "q"):
            if dirty:
                screen.erase()
                put(screen, 1, 2, "審查決定尚未儲存。y 儲存後返回　n 不儲存返回　其他鍵繼續審查", curses.A_BOLD)
                screen.refresh()
                answer = screen.get_wch()
                if answer in ("y", "Y"):
                    try:
                        review_module.save_decisions(output, review)
                    except OSError as exc:
                        message = f"儲存失敗：{exc}"
                        continue
                elif answer not in ("n", "N"):
                    continue
            return mode


def menu(screen, state):
    """Draw the menu until the user runs a scan or quits; returns 'run' or 'quit'."""
    init_screen(screen)
    if state.fetched:
        choices, state.fetched = state.fetched, []
        index = pick(screen, "這個 repo 有多個 skill，選擇要檢查的一個", [str(c) for c in choices])
        if index is not None:
            state.set_target(str(choices[index]))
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
            if key in ("target", "static_only"):
                line += 1
            if key == next(iter(PERMISSIONS)):
                line += 1
                put(screen, line, 0, "沙箱權限（預設全部拒絕，只用於動態分析）", curses.A_BOLD)
                line += 1
            if key in ("deps_mode", "review", "settings"):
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
        problem = state.problem()
        if problem:
            put(screen, height - 2, 0, f"下一步：{problem}", warn)
        else:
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
        elif name == "fetch" and key in ENTER:
            typed = edit_line(screen, "skill repo 的 git 網址（https://… 或 git@…）: ", "")
            if typed:
                try:
                    state.pending_fetch = workspace.check_url(typed)
                    return "fetch"
                except ValueError as exc:
                    state.message = str(exc)
        elif key == "p" or (name == "review" and key in ("\n", "\r", curses.KEY_ENTER)):
            state.message = open_review(screen, state) or ""
            if state.verify:
                return "verify"
        elif key == "t" or (name == "stats" and key in ("\n", "\r", curses.KEY_ENTER)):
            state.user_mode = stats_screen(screen, state.user_mode)
        elif name == "mode" and key in ("\n", "\r", curses.KEY_ENTER, " ", curses.KEY_LEFT, curses.KEY_RIGHT):
            state.user_mode = "advanced" if state.user_mode == "normal" else "normal"
        elif key == "s" or (name == "settings" and key in ("\n", "\r", curses.KEY_ENTER)):
            before = dict(state.settings.values)
            settings_screen(screen, state.settings)
            state.apply_defaults({k for k, v in state.settings.values.items() if before[k] != v})
        elif name == "upgrade" and key in ENTER:
            return "upgrade"
        elif key == "q" or (name == "quit" and key in ("\n", "\r", curses.KEY_ENTER)):
            return "quit"
        elif key == "r" or (name == "run" and key in ("\n", "\r", curses.KEY_ENTER)):
            problem = state.problem()
            if problem:
                state.message = problem
                continue
            risky = sorted(state.visible_grants() & RISKY) if not state.static_only else []
            lines = [f"  • {PERMISSIONS[n][0]}：{PERMISSIONS[n][2]}" for n in risky]
            if state.deps_mode == "download" and not state.static_only:
                lines.append("  • 下載相依套件：pip 會在獨立沙箱中連網，只下載 wheel，skill 本身不連網。")
            if lines and not confirm(screen, ["本次掃描將："] + lines):
                continue
            if not state.static_only:
                choice = authorization_screen(screen, state)
                if choice is None:
                    continue
            return "run"
        elif name in ("target", "output", "deps_dir") and key == "e":
            typed = edit_line(screen, "路徑: ", getattr(state, name))
            if typed is not None:
                assign(state, name, str(Path(os.path.expanduser(typed)).absolute()) if typed else "")
        elif key in ("\n", "\r", curses.KEY_ENTER, " ", curses.KEY_LEFT, curses.KEY_RIGHT):
            backwards = key == curses.KEY_LEFT
            if name in ("target", "output", "deps_dir") and key not in (curses.KEY_LEFT, curses.KEY_RIGHT):
                title = {"target": "選擇 skill 資料夾（輸入）", "output": "選擇報告輸出資料夾",
                         "deps_dir": "選擇隔離套件庫資料夾"}[name]
                start = getattr(state, name) or {"target": str(workspace.input_dir()),
                                                 "output": str(workspace.output_dir())}.get(name, "")
                if name == "output" and state.output_auto:
                    start = str(workspace.output_dir())
                chosen = browse(screen, title, start, allow_new=name != "target")
                if chosen:
                    assign(state, name, chosen)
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


def fetch_into_input(state):
    """Clone in the terminal (so git's progress shows), then pick the skill folder."""
    url, state.pending_fetch = state.pending_fetch, None
    try:
        destination = workspace.fetch_destination(url)
    except ValueError as exc:
        state.message = str(exc)
        return
    command = [sys.executable, "-m", "skillguard", "fetch", url, "--name", destination.name]
    print("$ skillguard " + subprocess.list2cmdline(command[3:]), flush=True)
    try:
        code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
    except KeyboardInterrupt:
        code = 130
    if code == 0:
        skills = workspace.find_skills(destination)
        if len(skills) == 1:
            state.set_target(str(skills[0]))
            state.message = f"已下載並選擇 {skills[0]}"
        elif skills:
            state.fetched = skills
        else:
            state.set_target(str(destination))
            state.message = f"已下載到 {destination}，但找不到 SKILL.md，請確認要檢查的資料夾。"
    else:
        state.message = f"下載失敗（exit {code}），請看上方 git 訊息。"
    termios.tcflush(sys.stdin, termios.TCIFLUSH)
    try:
        input("按 Enter 回到選單：")
    except (EOFError, KeyboardInterrupt):
        pass


def ask_on_terminal(lines):
    print()
    for line in lines:
        print(line)
    try:
        return input("這次掃描要暫時開啟嗎？ [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def run_with_fake_network(command):
    """Enable the fake network for this one scan (asking first), run it, then remove it."""
    from .dynamic import fakenet

    with fakenet.temporarily_enabled(ask_on_terminal) as (available, reason):
        if not available:
            print(f"假連網未開啟（{reason}），這次只跑離線。", flush=True)
        environment = dict(os.environ, **{fakenet.MANAGED: "1"}) if available else None
        return subprocess.run(command, stdin=subprocess.DEVNULL, env=environment).returncode


def main(argv=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("The interactive menu needs a terminal. Use `skillguard scan ...` in scripts.")
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    settings = settings_module.Settings()
    state = State(settings)
    while True:
        action = ("run" if state.fake_network else "verify" if state.verify else
                  curses.wrapper(menu, state))
        if action == "quit":
            return 0
        if action == "verify":
            slug, state.verify = state.verify, None
            if same_approval_as_last_round(state.output, slug):
                state.message = "核准沒有改變，沿用上一輪的驗證結果。"
                end_on_report(state, slug)
                continue
            command = [sys.executable, "-m", "skillguard", "verify", state.target, "--output", state.output]
            print("$ skillguard " + subprocess.list2cmdline(command[3:]), flush=True)
            try:
                code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
            except KeyboardInterrupt:
                code = 130
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
            if code != 0:
                print(f"\n[exit {code}] 驗證失敗。")
                input("按 Enter 回到選單：")
                continue
            end_on_report(state, slug)
            continue
        if action == "fetch":
            fetch_into_input(state)
            continue
        if action == "upgrade":
            from . import upgrade

            print("\n⬆ 檢查 SkillGuard 更新", flush=True)
            before = upgrade.git("rev-parse", "HEAD", check=False)
            upgrade.run()
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
            if upgrade.git("rev-parse", "HEAD", check=False) != before:
                print("\n更新完成。這個選單還是舊版程式，請重新執行 skillguard。")
                return 0
            try:
                input("按 Enter 回到選單：")
            except (EOFError, KeyboardInterrupt):
                pass
            continue
        command = state.command()
        fake_network, state.fake_network = state.fake_network, False  # one rerun only
        print("$ skillguard " + subprocess.list2cmdline(command[3:]), flush=True)
        try:
            if fake_network:
                code = run_with_fake_network(command)
            else:
                code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
        except KeyboardInterrupt:
            code = 130
        print(f"\n[exit {code}] " + ("完成。" if code == 0 else "失敗。"))
        termios.tcflush(sys.stdin, termios.TCIFLUSH)  # drop keys typed during the scan
        prompt = ("按 Enter 開啟權限審查，輸入 b 回到選單，q 離開：" if code == 0 else
                  "按 Enter 回到選單，輸入 q 離開：")
        try:
            answer = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return code
        if answer == "q":
            return code
        if code == 0 and answer != "b":
            state.message = curses.wrapper(open_review, state, state.slug()) or ""


if __name__ == "__main__":
    raise SystemExit(main())
