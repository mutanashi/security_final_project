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
from . import permission_review as review_module
from . import settings as settings_module
from . import workspace
from .static.report import report_slug

FORMATS = ("all", "json", "markdown")
LANGUAGES = ("zh-TW", "en")
RISKY = {"network", "host_env", "workspace_exec"}
DEPS_LABELS = {"none": "不安裝", "offline": "離線（只用套件庫）", "download": "下載缺少的套件並安裝"}
HELP = "↑↓ 移動  Enter 選擇/切換  空白 勾選  e 輸入路徑  s 設定  p 安全報表  t 權限統計  r 開始掃描  q 離開"
USER_MODE_LABELS = {"normal": "普通使用者", "advanced": "進階使用者"}
STATIC_STATUS = {"MALICIOUS_INDICATORS_DETECTED": "有惡意跡象", "SUSPICIOUS": "可疑，需審查權限",
                 "NO_SUSPICIOUS_BEHAVIOR": "未發現可疑行為"}
DYNAMIC_STATUS = {"observed": "已完成", "partial": "部分完成", "unavailable": "未能執行完成",
                  "not_run": "未執行（只做靜態）"}
DYNAMIC_LABELS = {"observed": "動態有觀察到", "denied_attempt": "動態嘗試被拒",
                  "not_observed": "動態未觀察到", "not_run": "未跑動態"}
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


def pad(text, width, right=False):
    """Pad to a display width (CJK characters take two columns)."""
    space = " " * max(0, width - width_of(text))
    return space + text if right else text + space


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
        self.fetched = []
        self.static_only = False
        self.cursor = 0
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
        output = self.output or "（未選擇）"
        if self.output_auto and self.output:
            output += "　（自動）"
        rows = [("fetch", "⬇ 從 git 下載 skill repo 到 input/", ""),
                ("target", "Skill 資料夾（輸入）", self.target or f"（未選擇，放在 {workspace.input_dir()}/）"),
                ("output", "報告輸出資料夾", output),
                ("static_only", "只做靜態分析", "[x]" if self.static_only else "[ ]"),
                ("format", "報告格式", f"< {self.fmt} >"),
                ("language", "報告語言", f"< {self.language} >")]
        for name, (label, _, _) in PERMISSIONS.items():
            mark = "[-]" if self.static_only else "[x]" if name in self.grants else "[ ]"
            rows.append((name, f"{mark} {label}", name))
        rows.append(("deps_mode", "安裝相依套件", "（只做靜態時不適用）" if self.static_only
                     else f"< {DEPS_LABELS[self.deps_mode]} >"))
        rows.append(("deps_dir", "隔離套件庫", self.deps_dir))
        rows += [("review", "🔍 安全報表與下載", ""),
                 ("stats", "📊 權限統計與分級（25 種權限）", ""),
                 ("mode", "統計顯示模式", f"< {USER_MODE_LABELS[self.user_mode]} >"),
                 ("settings", "⚙ 設定（檔案上限、逾時、記憶體、選單預設值）", ""),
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


def confirm(screen, lines, question="確定執行？ (y/N)"):
    screen.erase()
    for row, line in enumerate(lines):
        put(screen, row + 1, 2, line, curses.A_BOLD if row == 0 else 0)
    put(screen, len(lines) + 2, 2, question, curses.A_BOLD)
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


REPORT_TABS = ("風險總覽", "檢測證據", "沙箱設定")


def report_palette():
    """Use named roles so monochrome terminals retain the same hierarchy."""
    pairs = {
        "brand": (16, 80, 0, 6), "accent": (80, -1, 6, -1),
        "critical": (203, -1, 1, -1), "high": (215, -1, 3, -1),
        "medium": (222, -1, 3, -1), "low": (78, -1, 2, -1),
        "muted": (110, -1, 6, -1), "line": (60, -1, 4, -1),
    }
    roles = {"accent": curses.A_BOLD, "brand": curses.A_REVERSE, "muted": curses.A_DIM, "line": curses.A_DIM}
    if curses.has_colors():
        for index, (role, colors) in enumerate(pairs.items(), 3):
            if index >= curses.COLOR_PAIRS:
                break
            try:
                curses.init_pair(index, *(colors[:2] if curses.COLORS >= 256 else colors[2:]))
                roles[role] = curses.color_pair(index)
            except curses.error:
                continue
    return roles


def report_rows(data, tab, width):
    """Each line consists of (text, role, bold) fragments in terminal columns."""
    from .user_report import EVIDENCE_NOTE, RISK, findings, sandbox_settings, scan_notes
    items = list(findings(data))
    rows = []

    def row(*parts):
        rows.append(parts)

    def section(title):
        row((title + "  ", "accent", True), ("─" * max(0, width - width_of(title) - 2), "line", False))

    def field(label, text, color="muted", bold=False):
        prefix = pad("  " + label, 14) if label else "  "
        while text:
            piece = clip(text, width - width_of(prefix))
            if not piece:
                raise ValueError("report width too small")
            row((prefix, color, bold), (piece, "", bold))
            text = text[len(piece):]
            prefix = " " * width_of(prefix)

    if tab == 0:
        verdict = data["assessment"]
        row(("▌ " + verdict["label"], verdict["level"], True))
        field("", verdict["reason"])
        row()
        section(f"操作風險分布  /  {len(items)} 類")
        size = min(32, width - 20)
        for risk, label in RISK.items():
            count = sum(item["risk"] == risk for _, item, _, _ in items)
            filled = round(size * count / max(1, len(items)))
            row((pad("  " + label + "風險", 12), risk, True),
                ("█" * filled, risk, False), ("─" * (size - filled), "line", False),
                (f"  {count:2} 類", risk, True))
        row()
        section("操作與防護建議")
    elif tab == 1:
        section("程式碼與沙箱實測")
        field("", EVIDENCE_NOTE)
    else:
        section("動態檢測前的沙箱權限設定")
        row()
        for label, state in sandbox_settings(data):
            field(state, label, "high" if state == "已開放" else "muted")
        row()
        section("測試範圍與結果")
        for label, value in scan_notes(data):
            row()
            row(("  " + label, "muted", True))
            field("", value)
        return rows

    if not items:
        field("", "未偵測到權限操作。未測行為仍屬未知。")
    for idx, (_, item, places, runs) in enumerate(items, 1):
        risk = item["risk"]
        row()
        row((f"  {idx:02}  ", "muted", False), (item["label"], "", True),
            ("   " + RISK[risk] + "風險", risk, True))
        if tab == 0:
            field("可能影響", item["impact"])
            field("建議做法", item["advice"], "accent", True)
        else:
            field("程式碼", places)
            for run in runs:
                label, sep, value = run.partition("　")
                if sep and label.endswith(("明細", "原因")):
                    field(label, value, "high" if label.endswith("原因") else "muted")
                else:
                    field("沙箱實測", run)
    return rows


def report_view(screen, data, output):
    colors = report_palette()
    tab = top = 0
    while True:
        screen.erase()
        height, width = screen.getmaxyx()
        left = max(1, (width - 104) // 2)
        span = width - 2 * left
        visible = height - 6
        if span < 36 or visible < 3:
            put(screen, 0, 0, "Esc 返回 · 請放大視窗")
            visible = 1
        else:
            rows = report_rows(data, tab, span)
            top = min(max(0, top), max(0, len(rows) - visible))
            put(screen, 0, left, " SkillGuard ", colors["brand"] | curses.A_BOLD)
            put(screen, 0, left + 14, clip("安全檢測報告  /  " + data["skill"], span - 14), curses.A_BOLD)
            for i, title in enumerate(REPORT_TABS):
                attr = colors["brand"] | curses.A_BOLD if tab == i else colors["muted"]
                put(screen, 2, left + i * (14 if span >= 40 else 12), f" {i+1} {title}", attr)
            for y, parts in enumerate(rows[top:top + visible], 4):
                x = left
                for text, role, bold in parts:
                    put(screen, y, x, text, colors.get(role, 0) | (curses.A_BOLD if bold else 0))
                    x += width_of(text)
            put(screen, height - 2, left, "─" * span, colors["line"])
            hint = "← → 切換  D 下載  Esc 返回" if span < 68 else "1–3 / ← → 切換分頁    ↑ ↓ 捲動    D 下載    Esc 返回"
            progress = f"{top + 1}–{min(top + visible, len(rows))} / {len(rows)}"
            put(screen, height - 1, left, hint, colors["muted"])
            if width_of(hint + progress) < span:
                put(screen, height - 1, left + span - width_of(progress), progress, colors["accent"])
        screen.refresh()
        key = screen.get_wch()
        if key in ("\x1b", "q", "x"):
            return
        if key in ("d", "D"):
            download_view(screen, data, output)
        elif key in ("1", "2", "3"):
            tab, top = int(key) - 1, 0
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT, "\t"):
            tab, top = (tab + (-1 if key == curses.KEY_LEFT else 1)) % 3, 0
        elif key in (curses.KEY_UP, "k", curses.KEY_DOWN, "j"):
            top += -1 if key in (curses.KEY_UP, "k") else 1
        elif key in (curses.KEY_PPAGE, curses.KEY_NPAGE, " "):
            top += -visible if key == curses.KEY_PPAGE else visible
        elif key in (curses.KEY_HOME, curses.KEY_END):
            top = 0 if key == curses.KEY_HOME else 10**9


def report_library(output):
    """List real scan folders first. Only load bundled snapshots from this checkout."""
    from .policy_adapter import adapt, read
    entries = []
    seen = set()
    roots = ([Path(output)] if output else []) + [workspace.output_dir()]
    for root in roots:
        if not root.is_dir():
            continue
        folders = [root]
        if root == workspace.output_dir() or not review_module.find_skills(root):
            folders.extend(sorted(p for p in root.iterdir() if not p.is_symlink() and p.is_dir()))
        for folder in folders:
            for slug in review_module.find_skills(folder):
                key = (folder.resolve(), slug)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    data = adapt(folder, slug)
                    entries.append(("我的掃描", slug, data, str(folder), folder))
                except (ValueError, OSError) as exc:
                    entries.append(("無法讀取", review_module.safe(slug), None, review_module.safe(str(exc)), None))
    examples = Path(__file__).resolve().parents[2] / "docs/examples/detection"
    for slug in ("unit-converter", "benign", "demo-config"):
        try:
            data = read(examples / slug / f"{slug}_assessment.json")
            if data and data["skill"] == slug and data["schema_version"] == "2.0":
                report_rows(data, 0, 78)
                entries.append(("範例", slug, data, "內建範例 · 不會執行 Skill", None))
        except (ValueError, OSError, KeyError, TypeError, AttributeError):
            continue
    return entries


def download_view(screen, data, output):
    from .report_export import export_report
    folder = Path(output).expanduser().absolute()
    message = ""
    palette = report_palette()
    while True:
        screen.erase()
        height, width = screen.getmaxyx()
        put(screen, 0, 1, " SkillGuard ", palette["brand"] | curses.A_BOLD)
        put(screen, 0, 15, "下載報表  /  " + data["skill"], curses.A_BOLD)
        put(screen, 2, 2, "H   HTML    瀏覽器開啟，可離線閱讀", palette["accent"] | curses.A_BOLD)
        put(screen, 4, 2, "P   PDF     列印或分享", palette["accent"] | curses.A_BOLD)
        put(screen, 6, 2, "E   更改下載資料夾", palette["muted"])
        row = 7
        for text in (str(folder), message):
            while text and width > 6 and row < height - 1:
                part = clip(text, width - 4)
                put(screen, row, 2, part)
                text = text[len(part):]
                row += 1
            row += 1
        put(screen, height - 1, 1, "H / P 下載    E 更改位置    Esc 返回", palette["muted"])
        screen.refresh()
        key = screen.get_wch()
        if key in ("q", "\x1b"):
            return
        if key in ("e", "E") and height >= 10 and width >= 20:
            name = edit_line(screen, "資料夾  ", str(folder))
            if name:
                try:
                    folder = Path(name).expanduser().absolute()
                    message = ""
                except (RuntimeError, OSError):
                    message = "無法解析資料夾路徑"
        if key in ("h", "H", "p", "P"):
            fmt = "html" if key.lower() == "h" else "pdf"
            put(screen, height - 2, 1, "產生報表中…", curses.A_BOLD)
            screen.refresh()
            try:
                path = export_report(data, fmt, folder)
                message = "已儲存  " + str(path)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                message = "下載失敗  " + review_module.safe(str(exc))


def browse_reports(screen, state):
    init_screen(screen)
    try:
        entries = report_library(state.output)
    except (ValueError, OSError) as exc:
        return f"無法列出報表：{review_module.safe(str(exc))}"
    if not entries:
        return "沒有可用報表，請先掃描或選擇輸出資料夾。"
    palette = report_palette()
    cursor = 0
    while True:
        screen.erase()
        h, w = screen.getmaxyx()
        put(screen, 0, 1, " SkillGuard ", palette["brand"] | curses.A_BOLD)
        put(screen, 0, 15, "安全報表  /  選擇與下載", curses.A_BOLD)
        size = max(1, h - 7)
        start = cursor // size * size
        col = max(10, min(40, w - 25))
        put(screen, 2, 2, "來源      Skill", palette["muted"])
        put(screen, 2, col, "檢測結果", palette["muted"])
        for i in range(start, min(start + size, len(entries))):
            category, slug, data, _, _ = entries[i]
            a = data["assessment"] if data else {"level": "critical", "label": "請檢查來源"}
            name = pad(category, 10) + slug
            attr = palette["brand"] | curses.A_BOLD if i == cursor else 0
            put(screen, 3 + i - start, 2, pad(clip(name, col - 3), col - 3), attr)
            put(screen, 3 + i - start, col, a["label"], palette.get(a["level"], 0) | curses.A_BOLD)
        _, slug, selected, note, source = entries[cursor]
        output = (Path(state.output) if state.output and not state.output_auto
                  else source or workspace.default_output(slug))
        put(screen, h - 3, 2, f"{cursor+1}/{len(entries)}  {slug}  ·  {note}", palette["muted"])
        put(screen, h - 1, 1, "↑↓ 選擇  Enter 預覽  D 下載  Esc 返回", curses.A_BOLD)
        screen.refresh()
        key = screen.get_wch()
        if key in ("\x1b", "q"):
            return
        if key in (curses.KEY_UP, "k", curses.KEY_DOWN, "j"):
            cursor = (cursor + (-1 if key in (curses.KEY_UP, "k") else 1)) % len(entries)
        elif selected and key in ENTER:
            report_view(screen, selected, output)
        elif selected and key in ("d", "D"):
            download_view(screen, selected, output)


def open_report(screen, state, slug=None):
    """Open the browser, or a specific scan immediately after it completes."""
    if slug is None:
        return browse_reports(screen, state)
    init_screen(screen)
    if not state.output or not Path(state.output).is_dir():
        return "請先選擇有報告的輸出資料夾。"
    from .policy_adapter import adapt
    try:
        data = adapt(state.output, slug)
    except (OSError, ValueError) as exc:
        return f"無法讀取報告：{review_module.safe(str(exc))}"
    report_view(screen, data, state.output)
    return None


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
        if os.getenv("SKILLGUARD_DEMO_VM"):
            put(screen, 1, 0, "離線示範 VM · 僅限三個內建範例 · 請維持四項未勾選及不安裝套件", warn)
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
        elif name == "fetch" and key in ENTER:
            typed = edit_line(screen, "skill repo 的 git 網址（https://… 或 git@…）: ", "")
            if typed:
                try:
                    state.pending_fetch = workspace.check_url(typed)
                    return "fetch"
                except ValueError as exc:
                    state.message = str(exc)
        elif key == "p" or (name == "review" and key in ("\n", "\r", curses.KEY_ENTER)):
            state.message = open_report(screen, state) or ""
        elif key == "t" or (name == "stats" and key in ("\n", "\r", curses.KEY_ENTER)):
            state.user_mode = stats_screen(screen, state.user_mode)
        elif name == "mode" and key in ("\n", "\r", curses.KEY_ENTER, " ", curses.KEY_LEFT, curses.KEY_RIGHT):
            state.user_mode = "advanced" if state.user_mode == "normal" else "normal"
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


def main(argv=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("The interactive menu needs a terminal. Use `skillguard scan ...` in scripts.")
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    settings = settings_module.Settings()
    state = State(settings)
    while True:
        action = curses.wrapper(menu, state)
        if action == "quit":
            return 0
        if action == "fetch":
            fetch_into_input(state)
            continue
        command = state.command()
        print("$ skillguard " + subprocess.list2cmdline(command[3:]), flush=True)
        try:
            code = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
        except KeyboardInterrupt:
            code = 130
        print(f"\n[exit {code}] " + ("完成。" if code == 0 else "失敗。"))
        termios.tcflush(sys.stdin, termios.TCIFLUSH)  # drop keys typed during the scan
        if code == 0:
            state.message = curses.wrapper(open_report, state, state.slug()) or ""
            continue
        try:
            if input("按 Enter 回到選單，輸入 q 離開：").strip().lower() == "q":
                return code
        except (EOFError, KeyboardInterrupt):
            return code


if __name__ == "__main__":
    raise SystemExit(main())
