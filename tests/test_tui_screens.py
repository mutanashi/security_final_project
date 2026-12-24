"""The menu in a real terminal: every entry reachable in a 24-row window, and a way back."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

SOURCE = str(Path(__file__).resolve().parents[1] / "src")


@unittest.skipUnless(shutil.which("tmux"), "tmux is not installed")
class SmallTerminalTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.skill = root / "demo"
        self.skill.mkdir()
        (self.skill / "SKILL.md").write_text("---\nname: demo\ndescription: Say hello.\n---\nHello.\n")
        self.socket = f"skillguard-test-{os.getpid()}"
        self.tmux("-f", "/dev/null", "new-session", "-d", "-x", "100", "-y", "24",
                  "env", f"HOME={root}", f"PYTHONPATH={SOURCE}", "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
                  sys.executable, "-m", "skillguard", "menu")
        self.addCleanup(self.tmux, "kill-server")

    def tmux(self, *args):
        return subprocess.run(["tmux", "-u", "-L", self.socket, *args], capture_output=True, text=True).stdout

    def screen(self, wanted):
        for _ in range(100):
            shown = self.tmux("capture-pane", "-p")
            if wanted in shown:
                return shown
            time.sleep(0.1)
        self.fail(f"{wanted!r} is not on the screen:\n{shown}")

    def test_every_entry_is_reachable_and_settings_survive(self):
        self.assertIn("↓ 還有", self.screen("掃描設定"))
        self.tmux("send-keys", "Up", "Up", "Up")  # wraps around to the end of the menu
        self.assertIn("離開", self.screen("▶ 開始掃描"))
        self.tmux("send-keys", "Down", "Down", "Down", "e")
        self.screen("路徑:")
        self.tmux("send-keys", "-l", str(self.skill))
        self.tmux("send-keys", "Enter")
        self.screen("$ skillguard scan")
        self.tmux("send-keys", "r")
        self.assertIn("Esc 回掃描設定", self.screen("← 回到掃描設定"))
        self.tmux("send-keys", "o", "Up")
        self.screen("↑ 還有")
        self.tmux("send-keys", "Escape")
        self.screen("← 回到掃描設定")
        self.tmux("send-keys", "Up", "Down", "Down", "Down", "Enter")
        self.assertIn(str(self.skill), self.screen("SkillGuard 掃描設定"))

    def test_ctrl_c_leaves_without_a_traceback(self):
        self.tmux("set-option", "remain-on-exit", "on")
        self.screen("掃描設定")
        self.tmux("send-keys", "c")
        self.screen("只用規則與沙箱")
        self.tmux("send-keys", "C-c")
        self.assertNotIn("Traceback", self.screen("已離開 SkillGuard"))

    def test_choosing_an_ai_setting_returns_to_the_menu(self):
        self.screen("掃描設定")
        self.tmux("send-keys", "c")
        self.screen("只用規則與沙箱")
        self.tmux("send-keys", "Enter")  # "none" is in use from the start
        self.assertIn("不使用", self.screen("SkillGuard 掃描設定"))
        self.tmux("send-keys", "c")
        self.screen("只用規則與沙箱")
        self.tmux("send-keys", "t")
        self.screen("不需要登入或測試")
        self.tmux("send-keys", "Escape")
        self.screen("SkillGuard 掃描設定")


if __name__ == "__main__":
    unittest.main()
