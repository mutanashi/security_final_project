import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from skillguard import pdfenv, report_export

DOCUMENT = {"slug": "demo", "generated": "2026-12-19 00:00 UTC", "conclusion": "結論：不要使用：測試。",
            "next_step": "下一步：結束。", "bad": True, "footer": "測試",
            "rows": [{"text": "② 動態：各輪沙箱實際用到的資源", "detail": None, "style": "section", "tags": []},
                     {"text": "  使用 Socket 連線      沙箱內35/擋1 ⚠ ▸ 🔒", "detail": ["  │ /home/user/.ssh/id_rsa"],
                      "style": "danger", "tags": ["ASI02"]}]}


class PdfEnvironmentTest(unittest.TestCase):
    def test_font_with_another_hash_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(pdfenv.urllib.request, "urlopen",
                                  return_value=mock.MagicMock(__enter__=lambda s: io.BytesIO(b"not the font"),
                                                              __exit__=lambda *a: False)):
            with self.assertRaisesRegex(ValueError, "does not match"):
                pdfenv.fetch_font("NotoSansTC-Regular.otf", Path(folder) / "font.otf")
            self.assertFalse((Path(folder) / "font.otf").exists())

    def test_font_urls_are_pinned_to_a_commit(self):
        self.assertIn(pdfenv.FONT_COMMIT, pdfenv.FONT_BASE)
        self.assertNotIn("/main/", pdfenv.FONT_BASE)

    def test_without_environment_or_browser_the_error_names_both_ways_out(self):
        with mock.patch.object(pdfenv, "current", return_value=None), \
                mock.patch.object(report_export.shutil, "which", return_value=None), \
                mock.patch.object(report_export, "_windows_temp", return_value=None):
            with self.assertRaisesRegex(ValueError, "deps pdf"):
                report_export.pdf_from(DOCUMENT, "<html></html>")

    @unittest.skipUnless(pdfenv.current(), "PDF environment not built (skillguard deps pdf)")
    def test_renders_cjk_report_in_the_isolated_environment(self):
        content = pdfenv.render(DOCUMENT)
        self.assertTrue(content.startswith(b"%PDF-"))
        self.assertIn(b"NotoSansTC", content)


if __name__ == "__main__":
    unittest.main()
