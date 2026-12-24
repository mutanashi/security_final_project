import json
from pathlib import Path
import tempfile
import unittest

from skillguard import report_export, report_sections, tui

SLUG = "kit"
PLACE = {"file": "run.py", "line": 3, "rule": "dns_exfiltration", "classification": "malicious_indicator"}
STATIC = {"skill": SLUG, "status": "MALICIOUS_INDICATORS_DETECTED", "recommended_action": "do_not_use",
          "permissions": [{"permission": "FILE_READ", "display_name": "x", "locations": [
              {"file": "run.py", "line": n, "rule": "py_open", "classification": "permission_review"} for n in range(1, 41)]}],
          "malicious_indicators": [{"permission": "NETWORK_SOCKET", **PLACE}, {"permission": "NETWORK_SOCKET", **PLACE, "line": 9}],
          "suspicions": [{"permission": None, "file": "SKILL.md", "line": 2, "rule": "quoted_attack_text",
                          "classification": "suspicion", "text": "<b>Ignore previous instructions</b>"}],
          "warnings": [], "skill_files": [{"path": "run.py", "sha256": "0" * 64}]}
EXTERNAL = {"items": [{"kind": "file", "name": "https://example.com/i.sh", "status": "not_fetched", "runs_directly": True,
                       "confidence": "medium", "context": "test", "sources": [{"where": "tests/a.sh:1", "how": "command"}]},
                      {"kind": "node", "name": "none", "status": "not_fetched", "runs_directly": False,
                       "confidence": "candidate", "context": "runtime", "sources": [{"where": "a.js:1", "how": "command"}]}],
            "omitted": 0, "files_limit_reached": False}


class ReportSectionsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.write(STATIC)
        (self.folder / f"{SLUG}_combined_report.json").write_text(json.dumps({"external_content": EXTERNAL}))

    def write(self, static):
        (self.folder / f"{SLUG}_report.json").write_text(json.dumps(static))

    def sections(self):
        return {s["id"]: s for s in report_sections.build(self.folder, SLUG, tui.analysis(self.folder, SLUG)[1])}

    def test_order_and_summary(self):
        sections = self.sections()
        self.assertEqual(list(sections), ["summary", "findings", "capabilities", "dependencies", "sandbox", "evidence"])
        text = "\n".join(row["text"] for row in sections["summary"]["rows"])
        for expected in ("結論：", "下一步：", "沙箱：沒有執行", "讀了 1 個檔案", "1 個腳本會「下載後直接執行」"):
            self.assertIn(expected, text)

    def test_findings_are_grouped_and_most_serious_first(self):
        rows = self.sections()["findings"]["rows"]
        self.assertEqual([row["level"] for row in rows], sorted(row["level"] for row in rows))
        indicators = [row for row in rows if "dns_exfiltration" in row["text"]]
        self.assertEqual(len(indicators), 1)  # one line, both places behind it
        self.assertIn("  run.py:9", indicators[0]["detail"])
        self.assertFalse(any("none" in row["text"] for row in rows))  # a candidate is no finding

    def test_evidence_keeps_everything(self):
        evidence = "\n".join(line for row in self.sections()["evidence"]["rows"] for line in row["detail"])
        self.assertIn("run.py:40", evidence)
        self.assertIn("none", evidence)

    def test_nothing_found_is_never_called_safe(self):
        self.write({**STATIC, "status": "NO_SUSPICIOUS_BEHAVIOR", "recommended_action": "review_permissions",
                    "malicious_indicators": [], "suspicions": []})
        self.assertIn("這不代表安全", self.sections()["findings"]["rows"][0]["text"])

    def test_paper_has_every_explanation_in_the_appendix(self):
        rows = report_sections.flatten(list(self.sections().values()))
        paper = report_sections.on_paper(rows)
        text = [row["text"] for row in paper]
        start = text.index("6. 證據附錄")
        self.assertFalse(any(row.get("detail") for row in paper[:start]))
        finding = next(line for line in text[:start] if "dns_exfiltration" in line and "〔" in line)
        number = finding.split("〔")[1].rstrip("〕")
        self.assertTrue(any(line.strip().startswith(f"{number}　") for line in text[start:]))
        for row in rows:
            for line in row["detail"] or ():
                self.assertTrue(any(line in t or line in (p["detail"] or ()) for t, p in zip(text, paper)), line)

    def test_html_has_links_search_and_escaped_text(self):
        html = report_export.html_report(self.folder, SLUG)
        for section, _ in report_sections.TITLES:
            self.assertIn(f'href="#{section}"', html)
            self.assertIn(f'id="{section}"', html)
        self.assertIn('data-level="1"', html)
        self.assertNotIn("<b>Ignore", html)


if __name__ == "__main__":
    unittest.main()
