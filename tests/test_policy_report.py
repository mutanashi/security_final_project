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
                permissions=[dict(permission="NETWORK_SOCKET", observations=[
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

    def test_all_ids(self):
        p = fixture(self.root, review.CATALOG)
        data = adapter.read(p["policy"])
        self.assertEqual(len(data["permissions"]), 25)
        self.assertEqual({x["permission"] for x in data["permissions"]}, set(review.CATALOG))
        for item in data["permissions"]:
            self.assertFalse({"decision", "authorized", "scope", "overwrite"} & item.keys())
        self.assertIn("高風險", p["markdown"].read_text(encoding="utf8"))

    def test_old_choices_cannot_change_assessment(self):
        p = fixture(self.root, ["ENV_WRITE"])
        before = p["policy"].read_bytes()
        for key in ("_permission_decisions.json", "_review_binding.json"):
            (self.root / (self.slug + key)).write_text("invalid old authorization")
        adapter.generate(self.root, self.slug)
        self.assertEqual(before, p["policy"].read_bytes())
        self.assertNotIn("我的權限選擇", p["html"].read_text(encoding="utf8"))

    def test_result_explanations_are_bound_to_recorded_errors(self):
        from skillguard.user_report import summary, FOOTER
        dyn = observed()
        dyn["permissions"][1]["observations"] += [
            dict(outcome="error", phase="during", errno="ENOENT", target="/etc/localtime"),
            dict(outcome="error", phase="during", errno="ENOENT", target="/usr/lib/python3.12/secret.pyc"),
            dict(outcome="error", phase="during", errno="private-string", target="/private/secret"),
            dict(outcome="denied", phase="during", errno="EACCES")]
        p = fixture(self.root, [], dyn)
        data = adapter.read(p["policy"])
        self.assertNotRegex(json.dumps(data), "private-string|secret")
        for text in [p["html"].read_text(encoding="utf8"), p["markdown"].read_text(encoding="utf8"),
                     " ".join(summary(data))]:
            for note in ("僅在沙箱實測中觀察到", "找不到系統時區檔 1 次", "找不到 Python 快取檔 1 次",
                         "存取權限不足 1 次", "原因未記錄或無法辨識 1 次", FOOTER):
                self.assertIn(note, text)
            self.assertNotIn("未找到對應程式碼", text)

    def test_dynamic(self):
        p = fixture(self.root, ["FILE_READ", "ENV_WRITE"], observed())
        items = {x["permission"]: x for x in adapter.read(p["policy"])["permissions"]}
        self.assertEqual(items["ENV_WRITE"]["dynamic"], "not_observed")
        self.assertFalse(items["NETWORK_SOCKET"]["static"])
        self.assertEqual(items["NETWORK_SOCKET"]["dynamic"], "denied_attempt")
        self.assertEqual(len(items["FILE_READ"]["observations"]), 2)
        text = p["markdown"].read_text(encoding="utf8")
        self.assertIn("主程序退出後", text)
        self.assertNotIn("context-001:4", text)
        self.assertIn("主程序退出後受阻 1 次", text)
        self.assertIn("成功 1 次、受阻 1 次", text)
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
        for bad in ("{", '{"x":1,"x":2}'):
            p["static"].write_text(bad)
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
        self.assertIn("無法執行", p["markdown"].read_text(encoding="utf8"))

    def test_library_includes_bound_scans_and_separate_examples(self):
        from skillguard import tui
        output = self.root / "out"
        folder = output / "sample"
        folder.mkdir(parents=True)
        p = fixture(folder, ["FILE_READ"], observed())
        with patch.object(tui.workspace, "output_dir", return_value=output):
            entries = tui.report_library(folder)
            self.assertEqual(sum(x[0] == "我的掃描" for x in entries), 1)
            self.assertEqual(entries[0][2], adapter.read(p["policy"]))
            self.assertEqual([x[1] for x in entries if x[0] == "範例"],
                             ["unit-converter", "benign", "demo-config"])
            p["scan"].write_text("{}")
            self.assertIsNone(tui.report_library(output)[0][2])

    def test_download_destinations(self):
        from unittest.mock import MagicMock
        from skillguard import tui
        state = tui.State(tui.settings_module.Settings())
        saved = self.root / "history"
        saved.mkdir()
        fixture(saved, ["FILE_READ"], observed())
        custom = self.root / "manual"
        screen = MagicMock()
        screen.getmaxyx.return_value = (30, 100)
        with patch.object(tui, "init_screen"), patch.object(tui.curses, "has_colors", return_value=False), \
                patch.object(tui.workspace, "output_dir", return_value=self.root):
            state.set_target("another-skill")
            screen.get_wch.side_effect = ["d", "h", "q", "q"]
            tui.browse_reports(screen, state)
            self.assertTrue((saved / "synthetic-demo_user_report-2.html").exists())
            screen.get_wch.side_effect = ["j", "d", "h", "q", "q"]
            tui.browse_reports(screen, state)
            self.assertTrue((self.root / "unit-converter/unit-converter_user_report.html").exists())
            state.set_output(str(custom))
            screen.get_wch.side_effect = ["j", "\n", "d", "h", "e", "h", "q", "q", "q"]
            with patch.object(tui, "edit_line", return_value=str(self.root / "other")):
                tui.browse_reports(screen, state)
            for folder in (custom, self.root / "other"):
                self.assertTrue((folder / "unit-converter_user_report.html").exists())
            self.assertEqual(state.output, str(custom))

    def test_export_does_not_overwrite_or_use_stale_html(self):
        from skillguard.report_export import export_report
        p = fixture(self.root, ["FILE_READ"], observed())
        data = adapter.read(p["policy"])
        p["html"].write_text("previous")
        result = export_report(data, "html", self.root)
        self.assertEqual(p["html"].read_text(), "previous")
        html = result.read_text(encoding="utf8")
        self.assertIn(data["assessment"]["label"], html)
        self.assertNotIn("context-001:", html)
        self.assertNotEqual(export_report(data, "html", self.root), result)
        with self.assertRaises(ValueError):
            export_report(data, "zip", self.root)

    def test_export_failure_leaves_no_pdf(self):
        from skillguard.report_export import export_report
        data = adapter.read(fixture(self.root, ["FILE_READ"])["policy"])
        with patch("skillguard.report_export.pdf_bytes", side_effect=ValueError):
            with self.assertRaises(ValueError):
                export_report(data, "pdf", self.root)
        self.assertFalse(list(self.root.glob("*.pdf")))

    def test_tui_report_only(self):
        from unittest.mock import MagicMock
        from skillguard import tui
        p = fixture(self.root, ["FILE_READ", "ENV_WRITE"])
        state = MagicMock(output=self.root)
        with patch.object(tui, "init_screen"), patch.object(tui, "report_view") as view:
            self.assertIsNone(tui.open_report(MagicMock(), state, self.slug))
            self.assertEqual(view.call_count, 1)
            self.assertEqual(view.call_args.args[2], self.root)
            self.assertEqual(adapter.read(p["policy"]), view.call_args.args[1])
        self.assertFalse((self.root / (self.slug + "_permission_decisions.json")).exists())

    def test_report_tabs_wrap_and_navigation(self):
        from unittest.mock import MagicMock
        from skillguard import tui
        data = adapter.read(fixture(self.root, review.CATALOG, observed())["policy"])
        for width in (36, 78, 104):
            tabs = [tui.report_rows(data, i, width) for i in range(3)]
            for rows in tabs:
                for row in rows:
                    self.assertLessEqual(sum(tui.width_of(part[0]) for part in row), width)
            texts = ["".join(part[0] for row in rows for part in row) for rows in tabs]
            self.assertIn("建議做法", texts[0])
            self.assertIn("沙箱實測", texts[1])
            self.assertNotIn("context-001", texts[1])
            self.assertIn("保留主機環境變數", texts[2])
        screen = MagicMock()
        screen.getmaxyx.return_value = (24, 80)
        screen.get_wch.side_effect = ["2", tui.curses.KEY_NPAGE, "3", tui.curses.KEY_LEFT, "1", "q"]
        with patch.object(tui.curses, "has_colors", return_value=False):
            tui.report_view(screen, data, self.root)
        self.assertEqual(screen.refresh.call_count, 6)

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
        self.assertNotIn("review_state", model)

    def test_offline_demo_rejects_changes(self):
        from skillguard.demo_vm import copy_fixture
        sample = Path(__file__).parent / "fixtures/skills/unit-converter"
        source = self.root / "unit-converter"
        copy_fixture(sample, sample.name, source)
        (source / "run.py").write_text("print(42)")
        with self.assertRaises(ValueError):
            copy_fixture(source, sample.name, self.root / "modified")
        with self.assertRaises(ValueError):
            copy_fixture(source, "unknown", self.root / "unknown")

    def test_vm_rejects_missing_or_extra_receipts(self):
        from skillguard.demo_vm import receive
        for record in (b"SG_END", b"SG_FILE ../invalid AA=="):
            with self.assertRaises(ValueError):
                receive(record, self.root, "benign")

    def test_static_only_skips_vm_and_reports(self):
        from skillguard import cli
        sample = Path(__file__).parent / "fixtures/skills/benign"
        with patch.dict(cli.os.environ, SKILLGUARD_DEMO_VM="/missing"), patch(
                "skillguard.demo_vm.run_demo") as run:
            main(["scan", str(sample), "--static-only", "--output", str(self.root)])
            run.assert_not_called()
        files = adapter.paths(self.root, "benign")
        self.assertFalse(files["dynamic"].exists())
        for kind in ("html", "markdown"):
            self.assertIn("僅完成靜態掃描", files[kind].read_text(encoding="utf8"))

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
        self.assertEqual(html.count("<table"), 1)
        self.assertEqual(html.count('<div class="finding '), 3)
        self.assertNotIn("<details", html)
        self.assertNotIn("本次檢測完成情形", html)
        for ref in ("R01", "R02", "R03"):
            self.assertEqual(html.count(f'href="#{ref}"'), 1)
            self.assertEqual(html.count(f'id="{ref}"'), 1)
        from skillguard.user_report import summary
        data = adapter.read(p["policy"])
        ids = [o["evidence"] for item in data["permissions"] for o in item["observations"]]
        self.assertCountEqual(ids, ["context-001:1", "context-001:2", "context-001:4"])
        for text in (html, p["markdown"].read_text(encoding="utf8"), " ".join(summary(data))):
            self.assertNotRegex(text, "事件編號|context-001:")
            self.assertIn("成功 1 次、受阻 1 次", text)
        self.assertNotRegex(html, "普通|進階|<script|https://")
        with patch("skillguard.html_report.html_report", side_effect=OSError):
            with self.assertRaises(OSError):
                adapter.generate(self.root, self.slug)
        self.assertFalse(p["html"].exists())

    def test_overall_recommendation(self):
        from skillguard.user_report import ranked
        from skillguard.policy_adapter import verdict
        p = fixture(self.root, ["FILE_READ"], observed())
        data = adapter.read(p["policy"])
        self.assertEqual(verdict(data, ranked(data))[0], "medium")
        data.update(uncertain=False, static="NO_SUSPICIOUS_BEHAVIOR", dynamic="observed",
                    coverage=dict(contexts_executed=1, contexts_planned=1),
                    post=dict(anomalies=0, residual_processes=0, persistence_artifacts=0))
        self.assertEqual(verdict(data, [])[0], "low")
        self.assertEqual(verdict(data, [{"risk":"critical"}])[0], "critical")
        self.assertEqual(verdict(data, [{"risk":"high"}]*2)[0], "critical")
        data["dynamic"] = "unavailable"
        self.assertEqual(verdict(data, [])[0], "medium")

    def test_model_warning_does_not_override_two_medium_categories(self):
        from skillguard.user_report import summary
        dyn = observed()
        dyn.update(status="observed", permissions=[], contexts=[dict(status="executed", exit_code=0)],
                   coverage=dict(contexts_planned=1, contexts_executed=1),
                   network=dict(post_execution=dict(observed=True)), sandbox_grants=[])
        p = fixture(self.root, ["FILE_READ", "FILE_WRITE"], dyn)
        static = adapter.read(p["static"])
        static.update(status="MALICIOUS_INDICATORS_DETECTED", recommended_action="do_not_use",
                      warnings=["review"])
        for indicators, expected in (([], "medium"), ([dict(file="scripts/example.py", line=3)], "critical")):
            static["malicious_indicators"] = indicators
            combined = build_combined_report(static, dyn)
            write_json_report(p["static"], static)
            write_json_report(p["combined"], combined)
            adapter.finish_scan(self.root, static, dyn, combined)
            adapter.generate(self.root, self.slug)
            data = adapter.read(p["policy"])
            self.assertEqual(data["assessment"]["counts"]["medium"], 2)
            self.assertEqual(data["assessment"]["level"], expected)
            for report in (p["html"].read_text(encoding="utf8"), p["markdown"].read_text(encoding="utf8"), " ".join(summary(data))):
                self.assertEqual(data["recommendation"], "do_not_use")
                self.assertNotRegex(report, "靜態模型|使用建議依操作種類|綜合風險 ·|MALICIOUS_INDICATORS_DETECTED|狀態")
                self.assertIn("已執行 1 / 1 個測試程式", report)
                self.assertIn("程式碼檢查", report)
                self.assertIn("沙箱實測", report)
                self.assertEqual(report.count("未開放"), 4)
            self.assertNotIn('<details id="technical"', p["html"].read_text(encoding="utf8"))

    def test_sandbox_settings_distinguish_absent_empty_and_mixed(self):
        from skillguard.user_report import sandbox_settings
        for grants, states in ((None, ["未記錄"] * 4), ([], ["未開放"] * 4),
                               (["network", "host_env"], ["已開放", "未開放", "未開放", "已開放"])):
            dyn = observed()
            if grants is not None:
                dyn["sandbox_grants"] = grants
            p = fixture(self.root, [], dyn)
            data = adapter.read(p["policy"])
            self.assertEqual([state for _, state in sandbox_settings(data)], states)
            for label, state in sandbox_settings(data):
                self.assertIn(f"{label}<span>{state}</span>", p["html"].read_text(encoding="utf8"))

    def test_real_contract_dynamic_changes_verdict(self):
        dyn = observed()
        dyn.update(status="observed", permissions=[], contexts=[dict(status="executed", exit_code=0)],
                   coverage=dict(contexts_planned=1, contexts_executed=1),
                   network=dict(post_execution=dict(observed=True)),
                   sandbox_grants=["network", "skill_write", "workspace_exec", "host_env"])
        p = fixture(self.root, [], dyn)
        static = adapter.read(p["static"])
        static["status"] = "NO_SUSPICIOUS_BEHAVIOR"
        write_json_report(p["static"], static)

        def run():
            combined = build_combined_report(static, dyn)
            write_json_report(p["dynamic"], dyn)
            write_json_report(p["combined"], combined)
            adapter.finish_scan(self.root, static, dyn, combined)
            return adapter.adapt(self.root, self.slug)

        clean = run()
        self.assertEqual(clean["assessment"]["level"], "low")
        self.assertEqual(clean["assessment"]["label"], "可安心使用")
        self.assertFalse(any(i["detected"] for i in clean["permissions"]))
        dyn["network"]["post_execution"]["anomalies"] = [{}]
        self.assertEqual(run()["assessment"]["level"], "medium")
        dyn["permissions"] = [dict(permission=k, observations=[dict(
            evidence_id="context-001:1", outcome="denied", phase="post")])
            for k in ("NETWORK_SOCKET", "NETWORK_INTERNAL")]
        # The same denied connection has two labels, but is only one attempt.
        self.assertEqual(run()["assessment"]["level"], "medium")
        for item in dyn["permissions"]:
            item["observations"][0]["outcome"] = "success"
        self.assertEqual(run()["assessment"]["level"], "critical")
        dyn["permissions"] = [dict(permission="SENSITIVE_FILE_WRITE", observations=[
            dict(evidence_id="context-001:2", outcome="success", phase="during")])]
        assessment = run()["assessment"]
        self.assertEqual(assessment["level"], "critical")
        self.assertIn("成功", assessment["reason"])

    def test_entrypoint_read_scope(self):
        d = dict(status="observed", contexts=[dict(id="c", entrypoint="run.py")],
                 snapshot=dict(files=[dict(path="run.py")]))
        event = dict(context_id="c", phase="during", target="/skill/run.py", outcome="success")
        tz = dict(event, target="/etc/localtime", outcome="error", errno="ENOENT")
        self.assertTrue(adapter.entrypoint_reads_only([event, tz], d))
        for extra in (dict(event, target="/skill/other.py"), dict(event, phase="post"),
                      dict(event, context_id="unknown"), dict(event, outcome="denied"),
                      dict(tz, errno="EACCES"), dict(tz, outcome="success")):
            self.assertFalse(adapter.entrypoint_reads_only([event, extra], d))
        self.assertFalse(adapter.entrypoint_reads_only([tz], d))
        d["snapshot"]["files"] = []
        self.assertFalse(adapter.entrypoint_reads_only([event], d))

    def test_unbound_main_reports(self):
        p = fixture(self.root, ["ENV_WRITE"], observed())
        p["scan"].unlink()
        original = {key: p[key].read_bytes() for key in ("static", "dynamic", "combined")}
        adapter.generate(self.root, self.slug)
        self.assertIsNone(adapter.read(p["policy"])["source"]["scan"])
        self.assertEqual(original, {k: p[k].read_bytes() for k in original})
        for k in ("html", "markdown", "policy"):
            self.assertNotRegex(p[k].read_text(), "我的權限選擇|needs_scope|authorized|review_state")
