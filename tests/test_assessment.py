"""Static source, dynamic evidence state, overreach verdicts and OWASP ASI mapping."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard import assessment as a  # noqa: E402
from skillguard.static.scanner import RISK  # noqa: E402

DONE = {"status": "observed"}
PARTIAL = {"status": "partial"}
AUTH_READ = {"authorized": ["FILE_READ"]}
NOTHING = {"authorized": []}


def obs(target, outcome="success"):
    return {"target": target, "outcome": outcome}


class AssessmentTest(unittest.TestCase):
    def test_every_permission_has_an_owasp_risk(self):
        self.assertEqual(set(a.PERMISSION_ASI), set(RISK))
        for ids in a.PERMISSION_ASI.values():
            self.assertTrue(set(ids) <= set(a.OWASP_ASI))
        for ids in a.RULE_ASI.values():
            self.assertTrue(set(ids) <= set(a.OWASP_ASI))

    def test_static_source(self):
        self.assertEqual(a.static_source([{"file": "SKILL.md"}]), "declared")
        self.assertEqual(a.static_source([{"file": "run.py"}]), "inferred")
        self.assertEqual(a.static_source([{"file": "SKILL.md"}, {"file": "x.sh"}]), "both")
        self.assertEqual(a.static_source([]), "none")

    def test_dynamic_state(self):
        self.assertEqual(a.dynamic_state([], None), "not_run")
        self.assertEqual(a.dynamic_state([], DONE), "not_observed")
        self.assertEqual(a.dynamic_state([], PARTIAL), "undetermined")
        self.assertEqual(a.dynamic_state([obs("x", "denied")], DONE), "denied_attempt")
        self.assertEqual(a.dynamic_state([obs("x", "denied"), obs("y")], DONE), "observed")

    def test_verdicts(self):
        cases = [
            ("FILE_WRITE", [obs("/workspace/a")], None, "undetermined"),
            ("FILE_READ", [obs("/workspace/in.csv")], AUTH_READ, "within_authorization"),
            ("FILE_READ", [], AUTH_READ, "authorized_not_observed"),
            ("FILE_WRITE", [obs("/workspace/a")], AUTH_READ, "overreach_succeeded"),
            ("SENSITIVE_FILE_READ", [obs("/root/.ssh/id_rsa", "denied")], NOTHING, "overreach_blocked"),
            ("NETWORK_SOCKET", [obs("AF_INET", "error")], NOTHING, "overreach_failed"),
            ("FILE_READ", [obs("/skill/run.py"), obs("/usr/lib/python3/x.pyc")], NOTHING, "runtime_only"),
            ("FILE_READ", [obs("/skill/../etc/passwd")], NOTHING, "overreach_succeeded"),
            ("NETWORK_HTTP", [], NOTHING, "not_observed"),
        ]
        for code, observations, authorization, expected in cases:
            with self.subTest(code=code, expected=expected):
                self.assertEqual(a.verdict(code, observations, DONE, authorization), expected)

    def test_assess_marks_dynamic_additions_and_overreach_risk(self):
        static = {"permissions": [{"permission": "FILE_READ", "locations": [{"file": "SKILL.md",
                                                                             "rule": "file_access"}]}]}
        dynamic = {"status": "observed", "permissions": [
            {"permission": "ENV_READ", "observations": [obs("HOME")]}]}
        entries = {e["permission"]: e for e in a.assess(static, dynamic, NOTHING)}
        self.assertTrue(entries["ENV_READ"]["dynamic_only"])
        self.assertEqual(entries["ENV_READ"]["authorization"], "overreach_succeeded")
        self.assertEqual(entries["ENV_READ"]["owasp"], ["ASI02", "ASI03"])
        self.assertEqual(entries["FILE_READ"]["static_source"], "declared")
        self.assertEqual(entries["FILE_READ"]["dynamic"], "not_observed")
        self.assertEqual(a.new_authorization("s", ["NONE"])["authorized"], [])


if __name__ == "__main__":
    unittest.main()
