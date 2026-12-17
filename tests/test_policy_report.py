import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from skillguard import policy_adapter as adapter, permission_review as review
from skillguard.combined import build_combined_report, write_json_report
from skillguard.cli import main


def fixture(folder, codes, dynamic=None):
    slug = "synthetic-demo"
    p = adapter.paths(folder, slug)
    static = dict(schema_version="2.0", skill=slug, status="SUSPICIOUS",
                  recommended_action="review_permissions", malicious_indicators=[], warnings=[],
                  permissions=[dict(permission=k, locations=[dict(file="scripts/example.py", line=i+1)])
                               for i, k in enumerate(codes)])
    combined = build_combined_report(static, dynamic)
    for name, value in (("static", static), ("dynamic", dynamic), ("combined", combined)):
        if value is not None:
            write_json_report(p[name], value)
    adapter.finish_scan(folder, static, dynamic, combined)
    adapter.generate(folder, slug)
    return p


def observed():
    return dict(schema_version="1.2", skill="synthetic-demo", status="partial", warnings=[],
                coverage=dict(contexts_planned=2, contexts_executed=1),
                network=dict(post_execution=dict(observed=True, residual_processes=[{}], anomalies=[{}])),
                permissions=[dict(permission="NETWORK_HTTP", observations=[
                    dict(outcome="denied", evidence_id="context-001:4", phase="post", target="secret")]),
                    dict(permission="FILE_READ", observations=[
                        dict(outcome="success", evidence_id="context-001:1", phase="during"),
                        dict(outcome="denied", evidence_id="context-001:2", phase="during")])])


class PolicyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.slug = "synthetic-demo"

    def save(self, granted):
        view = review.load(self.root, self.slug)
        for item in view["normal"] + view["advanced"]:
            item["granted"] = item["permission"] in granted
        review.save_decisions(self.root, view)

    def test_all_ids(self):
        p = fixture(self.root, review.CATALOG)
        self.assertEqual(len(review.CATALOG), 25)
        self.assertEqual({k for k,v in review.CATALOG.items() if v["tier"] == "normal"},
                         {"FILE_READ", "FILE_WRITE", "NETWORK_HTTP"})
        self.assertEqual(adapter.read(p["policy"])["review_state"], "missing")
        for choice in (True, False):
            self.save(review.CATALOG if choice else [])
            data = adapter.read(p["policy"])
            self.assertFalse(data["executable"])
            self.assertEqual(len(data["permissions"]), 25)
            for item in data["permissions"]:
                with self.subTest(code=item["permission"], granted=choice):
                    self.assertEqual(item["decision"], "needs_scope" if choice else "not_granted")
                    self.assertFalse(item["authorized"] or item["overwrite"])
                    self.assertIsNone(item["scope"])
        self.assertIn("高風險", p["markdown"].read_text())

    def test_stale_and_revocation(self):
        p = fixture(self.root, ["ENV_WRITE"])
        self.save({"ENV_WRITE"})
        view = review.load(self.root, self.slug)
        self.assertTrue(view["advanced"][0]["granted"])
        fixture(self.root, ["ENV_WRITE"])
        with self.assertRaises(ValueError):
            review.save_decisions(self.root, view)
        self.assertFalse(review.load(self.root, self.slug)["advanced"][0]["granted"])
        self.assertEqual(adapter.read(p["policy"])["review_state"], "unverified")
        self.save([])
        self.assertFalse(review.load(self.root, self.slug)["advanced"][0]["granted"])
        p["binding"].unlink()
        self.assertEqual(adapter.adapt(self.root, self.slug)["review_state"], "unverified")

    def test_dynamic(self):
        p = fixture(self.root, ["FILE_READ", "ENV_WRITE"], observed())
        self.save({"FILE_READ", "ENV_WRITE"})
        items = {x["permission"]: x for x in adapter.read(p["policy"])["permissions"]}
        self.assertEqual(items["ENV_WRITE"]["dynamic"], "not_observed")
        self.assertFalse(items["NETWORK_HTTP"]["static"])
        self.assertEqual(items["NETWORK_HTTP"]["dynamic"], "denied_attempt")
        self.assertEqual(len(items["FILE_READ"]["observations"]), 2)
        text = p["markdown"].read_text()
        self.assertIn("主程序退出後", text)
        self.assertIn("context-001:4", text)
        fixture(self.root, ["FILE_READ"])
        self.assertTrue(p["dynamic"].exists())
        self.assertEqual(adapter.read(p["policy"])["dynamic"], "not_run")

    def test_diagnostics(self):
        p = fixture(self.root, ["FILE_READ"])
        original = adapter.read(p["static"])
        for change in (dict(skill="other"), dict(schema_version="9"), dict(status="changed"),
                       dict(permissions=original["permissions"]*2),
                       dict(permissions=[dict(permission="UNKNOWN", locations=[])])):
            write_json_report(p["static"], {**original, **change})
            with self.assertRaises(ValueError):
                adapter.generate(self.root, self.slug)
            self.assertFalse(p["markdown"].exists())
        write_json_report(p["static"], original)
        self.save([])
        raw = p["decisions"].read_text()
        for bad in ("{", '{"x":1,"x":2}', raw.replace("not_granted", "allow")):
            p["decisions"].write_text(bad)
            with self.assertRaises(ValueError):
                adapter.generate(self.root, self.slug)

    def test_safe_output(self):
        p = fixture(self.root, ["FILE_READ"])
        static = adapter.read(p["static"])
        static["permissions"][0]["locations"] = [dict(file=f, line=3) for f in
            ("../bad", "/home/person/key", "a\u202ex", "<script>", "[x](https://bad)", "token=abc")]
        write_json_report(p["static"], static)
        p["scan"].unlink()
        with patch("skillguard.cli.scan_skill", side_effect=AssertionError):
            main(["report", str(self.root)])
            first = p["markdown"].read_bytes()
            main(["report", str(self.root)])
            self.assertEqual(first, p["markdown"].read_bytes())
        for f in ("policy", "markdown"):
            self.assertNotRegex(p[f].read_text(), "bad|person|script|token|\u202e")
        with patch("skillguard.user_report.render", side_effect=OSError):
            with self.assertRaises(OSError):
                adapter.generate(self.root, self.slug)
        self.assertFalse(p["policy"].exists() or p["markdown"].exists())

    def test_unavailable(self):
        dyn = observed()
        dyn.update(status="unavailable", permissions=[], network={})
        p = fixture(self.root, ["ENV_READ"], dyn)
        self.assertIn("無法執行", p["markdown"].read_text())

    def test_tui_save_view_and_revoke(self):
        from unittest.mock import MagicMock
        from skillguard import tui
        p = fixture(self.root, ["FILE_READ", "ENV_WRITE"])
        screen = MagicMock()
        screen.getmaxyx.return_value = (35, 120)
        with patch.object(tui.curses, "has_colors", return_value=False), patch.object(tui, "pager") as pager:
            for mode in ("normal", "advanced"):
                screen.get_wch.side_effect = [" ", "w", "v", "q"]
                tui.review_screen(screen, self.root, review.load(self.root, self.slug), mode)
                self.assertEqual(adapter.read(p["decisions"])["permissions"]["FILE_READ"],
                                 "granted" if mode == "normal" else "not_granted")
            self.assertEqual(pager.call_count, 4)

    def test_mixed_sources_and_static_only_cli(self):
        p = fixture(self.root, ["FILE_READ"], observed())
        dynamic = adapter.read(p["dynamic"])
        dynamic["skill"] = "different"
        write_json_report(p["dynamic"], dynamic)
        with self.assertRaises(ValueError):
            adapter.generate(self.root, self.slug)
        sample = Path(__file__).parent / "fixtures/skills/benign"
        self.assertEqual(main(["scan", str(sample), "--static-only", "--format", "json",
                               "--output", str(self.root)]), 0)
        model = adapter.read(adapter.paths(self.root, "benign")["policy"])
        self.assertEqual(model["dynamic"], "not_run")
        self.assertEqual(model["review_state"], "missing")

    def test_risk_first_and_chart(self):
        from skillguard.user_report import ranked, chart, summary
        p = fixture(self.root, review.CATALOG)
        data = adapter.read(p["policy"])
        found = ranked(data)
        self.assertEqual(found[0]["risk"], "critical")
        self.assertEqual(found[-1]["risk"], "low")
        self.assertEqual(sum(line.count("█") for line in chart(found)), 25)
        self.assertTrue(all(x["impact"] and x["advice"] for x in found))
        for text in (p["markdown"].read_text(encoding="utf8"), "\n".join(summary(data))):
            self.assertNotRegex(text, "普通|進階|證據索引")
            self.assertLess(text.index(found[0]["label"]), text.index(found[-1]["label"]))

    def test_report_cross_references(self):
        p = fixture(self.root, ["FILE_READ", "SHELL_EXEC"], observed())
        html = p["html"].read_text(encoding="utf8")
        self.assertEqual(html.count("<table"), 4)
        for ref in ("R01", "R02", "R03"):
            self.assertEqual(html.count(f'href="#{ref}"'), 1)
            self.assertEqual(html.count(f'id="{ref}"'), 1)
        self.assertLess(html.index("context-001:4"), html.index("context-001:1"))
        self.assertNotRegex(html, "普通|進階|<script|https://")
        with patch("skillguard.html_report.html_report", side_effect=OSError):
            with self.assertRaises(OSError):
                adapter.generate(self.root, self.slug)
        self.assertFalse(p["html"].exists())

    def test_overall_recommendation(self):
        from skillguard.user_report import ranked, verdict
        p = fixture(self.root, ["FILE_READ"], observed())
        data = adapter.read(p["policy"])
        self.assertEqual(verdict(data, ranked(data))[0], "medium")
        data.update(static="NO_SUSPICIOUS_BEHAVIOR", dynamic="observed",
                    coverage=dict(contexts_executed=1, contexts_planned=1),
                    post=dict(anomalies=0, residual_processes=0, persistence_artifacts=0))
        self.assertEqual(verdict(data, [])[0], "low")
        self.assertEqual(verdict(data, [{"risk":"critical"}])[0], "critical")
        self.assertEqual(verdict(data, [{"risk":"high"}]*2)[0], "critical")
        data["dynamic"] = "unavailable"
        self.assertEqual(verdict(data, [])[0], "medium")
