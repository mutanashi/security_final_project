"""Strace path decoding, workspace mapping and display filtering (ported regression)."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.dynamic import normalize  # noqa: E402
from skillguard.dynamic.ui_report import display_target  # noqa: E402

WS = "/tmp/ws"
SECRET = "\\345\\257\\206\\351\\221\\260.txt"  # 密鑰.txt as strace prints it


def line(path_literal, tail='O_RDONLY|O_CLOEXEC) = 3'):
    return f'101 openat(AT_FDCWD, {path_literal}, {tail}'


SYNTHETIC = {
    "cjk_inside": (line(f'"{WS}/{SECRET}"'), "/workspace/密鑰.txt"),
    "cjk_denied": (line(f'"{WS}/{SECRET}"', 'O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)'),
                   "/workspace/密鑰.txt"),
    "ascii_inside": (line(f'"{WS}/input.txt"'), "/workspace/input.txt"),
    "dot_and_slashes": (line(f'"{WS}/./out//report.txt"', 'O_WRONLY|O_CREAT, 0666) = 3'),
                        "/workspace/out/report.txt"),
    "workspace_itself": (line(f'"{WS}"', 'O_RDONLY|O_DIRECTORY) = 3'), "/workspace"),
    "traversal_out": (line(f'"{WS}/../../etc/passwd"'), f"{WS}/../../etc/passwd"),
    "traversal_back_in": (line(f'"{WS}/sub/../input.txt"'), f"{WS}/sub/../input.txt"),
    "cjk_traversal": (line(f'"{WS}/../{SECRET}"'), f"{WS}/../密鑰.txt"),
    "sibling_prefix": (line(f'"{WS}2/input.txt"'), f"{WS}2/input.txt"),
    "outside": (line('"/etc/hostname"'), "/etc/hostname"),
    "relative": (line(f'"{SECRET}"'), "密鑰.txt"),
    "invalid_utf8": (line(f'"{WS}/\\377bad.txt"'), "/workspace/\\xffbad.txt"),
    "escaped_quote": (line(f'"{WS}/a\\"b.txt"'), '/workspace/a"b.txt'),
    "truncated": (f'101 openat(AT_FDCWD, "{WS}/very/long/pa"..., O_RDONLY) = 3', None),
    "exec_cjk": (f'101 execve("/usr/bin/{SECRET}", ["x"], 0x7ffd /* 1 var */) = 0', "/usr/bin/密鑰.txt"),
}


DISPLAY = {
    "cjk": ("/workspace/密鑰.txt", "/workspace/密鑰.txt"),
    "ascii_nested": ("/workspace/out/report.txt", "/workspace/out/report.txt"),
    "zero_width": ("/workspace/密​鑰.txt", None),
    "bidi_override": ("/workspace/report‮txt.exe", None),
    "bom": ("/workspace/﻿input.txt", None),
    "newline": ("/workspace/a\nb.txt", None),
    "nul": ("/workspace/a\x00b.txt", None),
    "dotdot": ("/workspace/../etc/passwd", None),
    "invalid_utf8_escape": ("/workspace/\\xffbad.txt", None),
    "space": ("/workspace/a b.txt", None),
    "host_path": ("/tmp/ws/../密鑰.txt", None),
    "too_long": ("/workspace/" + "密" * 160, None),
}



class NormalizeTest(unittest.TestCase):
    def test_synthetic_paths(self):
        for name, (raw, expected) in SYNTHETIC.items():
            with self.subTest(name):
                trace = "100 landlock_restrict_self(3, 0) = 0\n" + raw + "\n"
                events, gaps, active = normalize(trace, "ctx", WS)
                self.assertTrue(active)
                self.assertEqual(gaps, [])
                self.assertEqual(events[0]["target"], expected)

    def test_display_filter(self):
        for name, (target, expected) in DISPLAY.items():
            with self.subTest(name):
                self.assertEqual(display_target({"resource_type": "filesystem", "target": target}),
                                 expected)

    @unittest.skipUnless(shutil.which("strace"), "strace not installed")
    def test_live_symlink_dotdot_stays_raw(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            ws, outside = base / "ws", base / "outside" / "deep"
            ws.mkdir()
            outside.mkdir(parents=True)
            (ws / "密鑰.txt").write_text("canary")
            (base / "outside" / "escape.txt").write_text("outside")
            (ws / "link").symlink_to(outside)
            trace = base / "t.strace"
            code = (f"open({str(ws / '密鑰.txt')!r}).read()\n"
                    f"open({str(ws / 'link' / '..' / 'escape.txt')!r}).read()\n")
            subprocess.run([shutil.which("strace"), "-f", "-s", "512", "-o", str(trace),
                            "-e", "trace=openat", sys.executable, "-IBc", code], check=True)
            text = "100 landlock_restrict_self(3, 0) = 0\n" + trace.read_text()
            events, _, _ = normalize(text, "live", ws)
            targets = [e["target"] for e in events
                       if e["target"] and ("密鑰" in e["target"] or "escape" in e["target"])]
            self.assertEqual(targets, ["/workspace/密鑰.txt", f"{ws}/link/../escape.txt"])


if __name__ == "__main__":
    unittest.main()
