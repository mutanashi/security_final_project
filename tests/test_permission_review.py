"""Permission statistics, tiers and review decisions used by the terminal menu."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard import permission_review as review  # noqa: E402
from skillguard.static.scanner import RISK  # noqa: E402


def static_report(permissions, action="review_permissions", indicators=()):
    return {"schema_version": "2.0", "skill": "demo", "status": "SUSPICIOUS",
            "recommended_action": action,
            "permissions": [{"permission": code, "display_name": code,
                             "locations": [{"file": "run.py", "line": 1, "rule": "r",
                                            "classification": "permission_review"}]}
                            for code in permissions],
            "malicious_indicators": list(indicators), "warnings": []}


class CatalogTest(unittest.TestCase):
    def test_covers_every_scanner_permission(self):
        self.assertEqual(set(review.CATALOG), set(RISK))

    def test_benign_total_is_the_sum_of_both_benign_groups(self):
        for code, item in review.CATALOG.items():
            stb, msb, total = item["counts"][2], item["counts"][3], item["counts"][4]
            self.assertEqual(total, (stb[0] + msb[0], stb[1] + msb[1]), code)

    def test_normal_tier_is_common_and_scopable(self):
        normal = {code for code, item in review.CATALOG.items() if item["tier"] == "normal"}
        self.assertEqual(normal, {"FILE_READ", "FILE_WRITE", "NETWORK_HTTP"})
        for code in normal:
            self.assertGreaterEqual(review.ratio(review.CATALOG[code]["counts"][4]),
                                    review.COMMON_THRESHOLD)


class ReviewTest(unittest.TestCase):
    def test_splits_tiers_and_merges_dynamic_only_permissions(self):
        dynamic = {"status": "observed", "permissions": [
            {"permission": "FILE_READ", "observations": [{"outcome": "success", "target": "/skill/a"}]},
            {"permission": "NETWORK_INTERNAL", "observations": [{"outcome": "denied", "target": "127.0.0.1:1"}]},
        ]}
        result = review.build_review(static_report(["FILE_WRITE", "SHELL_EXEC", "FILE_READ"]), dynamic)
        self.assertEqual([i["permission"] for i in result["normal"]], ["FILE_READ", "FILE_WRITE"])
        self.assertEqual([i["permission"] for i in result["advanced"]], ["SHELL_EXEC", "NETWORK_INTERNAL"])
        status = {i["permission"]: i["dynamic_status"] for i in result["normal"] + result["advanced"]}
        self.assertEqual(status, {"FILE_READ": "observed", "FILE_WRITE": "not_observed",
                                  "SHELL_EXEC": "not_observed", "NETWORK_INTERNAL": "denied_attempt"})
        self.assertFalse(any(i["granted"] for i in result["normal"] + result["advanced"]))

    def test_unknown_permission_is_advanced(self):
        result = review.build_review(static_report(["NEW_THING"]))
        self.assertEqual(result["advanced"][0]["tier"], "advanced")
        self.assertEqual(result["advanced"][0]["dynamic_status"], "not_run")
        self.assertIn("沒有此權限的統計", "\n".join(review.detail_lines(result["advanced"][0])))

    def test_decisions_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "demo_report.json").write_text(
                json.dumps(static_report(["FILE_READ", "ENV_READ"])), encoding="utf-8")
            first = review.load(folder, "demo")
            first["normal"][0]["granted"] = True
            path = review.save_decisions(folder, first)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["permissions"], {"FILE_READ": "granted", "ENV_READ": "not_granted"})
            self.assertEqual(saved["tiers"], {"FILE_READ": "normal", "ENV_READ": "advanced"})
            again = review.load(folder, "demo")
            self.assertTrue(again["normal"][0]["granted"])
            self.assertFalse(again["advanced"][0]["granted"])
            self.assertEqual(review.find_skills(folder), ["demo"])

    def test_untrusted_text_is_escaped_for_display(self):
        self.assertEqual(review.safe("a‮b\nc密"), "a\\u202eb\\u000ac密")
        report = static_report(["FILE_READ"])
        report["permissions"][0]["locations"][0]["file"] = "evil‮txt.exe"
        text = "\n".join(review.detail_lines(review.build_review(report)["normal"][0]))
        self.assertNotIn("‮", text)


if __name__ == "__main__":
    unittest.main()
