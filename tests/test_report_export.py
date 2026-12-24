import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from skillguard import report_export

ROWS = [{"text": "② 動態：各輪沙箱實際用到的資源", "detail": None, "style": "section", "tags": []},
        {"text": "  讀取 <script>alert(1)</script>", "detail": ["目標 <img src=x onerror=alert(1)>"],
         "style": "danger", "tags": ["ASI02"]}]
LINES = ["結論：不要使用：掃描時已確認惡意行為。", "下一步：結束。"]


class ReportExportTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patches = [mock.patch("skillguard.tui.report_content", return_value=(LINES, ROWS)),
                   # the browser path: as if the isolated PDF environment were not built
                   mock.patch("skillguard.pdfenv.current", return_value=None)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_html_escapes_skill_text_and_folds_details(self):
        html = report_export.html_report(self.folder, "demo")
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("<details><summary>", html)
        self.assertIn("<details open><summary>", report_export.html_report(self.folder, "demo", unfold=True))
        self.assertIn('class="verdict bad"', html)
        self.assertIn("<h2>② 動態", html)

    def test_page_loads_nothing_from_outside(self):
        html = report_export.html_report(self.folder, "demo")
        self.assertIn('id="find"', html)
        for outside in ("http://", "https://", "fetch(", "XMLHttpRequest", " src="):
            self.assertNotIn(outside, html.replace("&lt;img src=x", ""))

    def test_items_can_be_sorted_by_risk(self):
        html = report_export.html_report(self.folder, "demo")
        self.assertIn('<button id="sort" type="button" aria-pressed="false">依風險排序</button>', html)
        self.assertIn('data-from="② 動態：各輪沙箱實際用到的資源"', html)  # a moved item still names its section

    def test_export_never_overwrites(self):
        first = report_export.export(self.folder, "demo", "html")
        second = report_export.export(self.folder, "demo", "html")
        self.assertEqual((first.name, second.name), ("demo_analysis_report.html", "demo_analysis_report-2.html"))

    def test_pdf_goes_through_the_headless_browser(self):
        browser = self.folder / "fake-browser"
        browser.write_text("#!/bin/sh\nfor a; do case $a in --print-to-pdf=*) "
                           "printf '%%PDF-1.4\\n%%%%EOF\\n' > \"${a#--print-to-pdf=}\";; esac; done\n")
        browser.chmod(browser.stat().st_mode | stat.S_IXUSR)
        with mock.patch.object(report_export, "find_browser", return_value=(str(browser), None)):
            path = report_export.export(self.folder, "demo", "pdf")
        self.assertTrue(path.read_bytes().startswith(b"%PDF-"))

    def test_no_generator_saves_html_instead(self):
        with mock.patch.object(report_export.shutil, "which", return_value=None), \
                mock.patch.object(report_export, "_windows_temp", return_value=None):
            path = report_export.export(self.folder, "demo", "pdf")
        self.assertEqual(path.suffix, ".html")

    def test_lone_surrogate_from_a_skill_does_not_break_the_html(self):
        rows = [{"text": "目標 \ud800bad", "detail": ["\udcff"], "style": "", "tags": []}]
        with mock.patch("skillguard.tui.report_content", return_value=(LINES, rows)):
            path = report_export.export(self.folder, "demo", "html")
        self.assertIn("\\ud800", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
