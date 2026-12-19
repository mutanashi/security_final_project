"""The isolated PDF environment: integrity, hostile input, and what its sandbox lets out.

The renderer is not traced by strace, so "observed" does not apply here: a probe
script run in exactly the renderer's sandbox reports what each attempt returned.
"""

import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.security import record

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from skillguard import pdfenv, report_export  # noqa: E402

BUILT = pdfenv.current()
PROBE = r'''
import json, os, socket, sys
out = {}
def attempt(name, action):
    try:
        action(); out[name] = "ok"
    except Exception as exc:
        out[name] = type(exc).__name__
attempt("connect_outside", lambda: socket.create_connection(("1.1.1.1", 443), timeout=3).close())
attempt("resolve_name", lambda: socket.getaddrinfo("example.com", 443))
attempt("read_checkout", lambda: open(sys.argv[1]).read())
attempt("read_home", lambda: os.listdir(sys.argv[2]))
attempt("read_shadow", lambda: open("/etc/shadow").read())
attempt("write_environment", lambda: open("/pdfenv/planted.py", "w").write("x"))
attempt("write_system", lambda: open("/usr/planted", "w").write("x"))
attempt("write_scratch", lambda: open("/work/ok.txt", "w").write("x"))
print(json.dumps(out))
'''
DOCUMENT = {"slug": "hostile", "generated": "2026-12-19 00:00 UTC", "conclusion": "結論：不要使用：測試。",
            "next_step": "下一步：結束。", "bad": True, "footer": "測試", "rows": []}


def writable_copy(tree, destination):
    shutil.copytree(tree, destination, symlinks=True)
    for path in [destination, *destination.rglob("*")]:
        if not path.is_symlink():
            path.chmod(path.stat().st_mode | stat.S_IWUSR | (stat.S_IXUSR if path.is_dir() else 0))
    return destination


@unittest.skipUnless(BUILT, "PDF environment not built (skillguard deps pdf)")
class PdfEnvironmentSecurityTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="skillguard-pdfsec-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.tree, self.lock = BUILT

    def tampered(self, change):
        tree = writable_copy(self.tree, self.folder / "tree")
        change(tree)
        return tree

    def test_changed_package_file_is_refused(self):
        def change(tree):
            target = next(tree.rglob("fpdf/fpdf.py"))
            target.write_text(target.read_text() + "\nimport os  # planted\n")
        tree = self.tampered(change)
        with self.assertRaises(ValueError) as caught:
            pdfenv.check(tree, self.lock)
        self.assertTrue(record("PDF 環境完整性", "套件檔案被改過 → 拒絕產生 PDF", None, True,
                               note=str(caught.exception)))

    def test_changed_font_is_refused(self):
        tree = self.tampered(lambda t: (t / "fonts" / "NotoSansTC-Bold.otf").write_bytes(b"not a font"))
        with self.assertRaisesRegex(ValueError, "字型"):
            pdfenv.check(tree, self.lock)
        self.assertTrue(record("PDF 環境完整性", "字型被換掉 → 拒絕產生 PDF", None, True))

    def test_added_file_is_refused(self):
        tree = self.tampered(lambda t: (t / "sitecustomize.py").write_text("print('planted')\n"))
        with self.assertRaises(ValueError):
            pdfenv.check(tree, self.lock)
        self.assertTrue(record("PDF 環境完整性", "多出檔案（sitecustomize.py）→ 拒絕產生 PDF", None, True))

    def test_hostile_text_renders_or_fails_safely(self):
        hostile = ("\x00\x1b[31m紅字\u202eevil\u202c\u200b" + "A" * 20000 + "🔒▸\ud800" + "長" * 3000)
        document = dict(DOCUMENT, conclusion="結論：" + hostile, rows=[
            {"text": hostile, "detail": [hostile, "\n".join(["x"] * 500)], "style": "danger", "tags": ["<b>"]}])
        content = pdfenv.render(document)
        self.assertTrue(content.startswith(b"%PDF-"))
        self.assertTrue(record("PDF 異常輸入", "控制字元、雙向覆寫、孤立代理字元、超長字串", None, True,
                               note=f"正常產生 {len(content)} bytes"))

    @unittest.skipUnless(shutil.which("bwrap"), "the renderer only runs sandboxed with Bubblewrap")
    def test_renderer_sandbox_reaches_nothing_outside(self):
        scratch = self.folder / "work"
        scratch.mkdir()
        probe = self.folder / "probe.py"
        probe.write_text(PROBE)
        command, environment = pdfenv.sandbox_command(self.tree, probe, scratch,
                                                      [str(ROOT / "README.md"), str(Path.home())])
        done = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        out = json.loads(done.stdout.strip().splitlines()[-1])
        for check, key in (("對外連線", "connect_outside"), ("解析網域名稱", "resolve_name"),
                           ("讀取專案原始碼（主機檔案）", "read_checkout"), ("讀取家目錄", "read_home"),
                           ("讀取 /etc/shadow", "read_shadow"), ("改寫 PDF 環境", "write_environment"),
                           ("寫入系統目錄", "write_system")):
            blocked = out[key] != "ok"
            record("PDF 產生程序的沙箱", check, None, blocked, note=out[key])
            self.assertTrue(blocked, (key, out))
        self.assertEqual(out["write_scratch"], "ok", "the renderer must still be able to write its output")

    def test_missing_generator_falls_back_to_html(self):
        with mock.patch.object(pdfenv, "current", return_value=None), \
                mock.patch.object(report_export.shutil, "which", return_value=None), \
                mock.patch.object(report_export, "_windows_temp", return_value=None), \
                mock.patch("skillguard.tui.report_content",
                           return_value=(["結論：測試。", "下一步：結束。"], [])):
            path = report_export.export(self.folder, "demo", "pdf")
        self.assertEqual(path.suffix, ".html")
        self.assertTrue(record("PDF 環境不存在", "自動改存 HTML", None, True, note=path.name))


if __name__ == "__main__":
    unittest.main()
