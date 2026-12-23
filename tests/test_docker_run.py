import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from skillguard import docker_run


def write(folder, name, payload):
    (Path(folder) / name).write_text(json.dumps(payload), encoding="utf-8")


class DockerRunTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = folder.name
        write(self.out, "demo_report.json", {"recommended_action": "review_permissions"})
        write(self.out, "demo_dynamic_report.json", {"contexts": [{"entrypoint": "scripts/run.py"}],
                                                     "decoy": {"verdict": "clean"}})

    def decide(self, **permissions):
        write(self.out, "demo_permission_decisions.json", {"permissions": permissions})

    def test_nothing_approved_is_the_strictest(self):
        text = docker_run.command(self.out, "demo")
        self.assertIn("--network none", text)
        self.assertIn('"$WORKSPACE":/workspace:ro', text)
        self.assertIn("IMAGE=gcr.io/distroless/python3-debian12", text)
        for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--user 65532:65532"):
            self.assertIn(flag, text)
        self.assertNotIn("$HOME/", text.split("docker run")[1])

    def test_approvals_open_only_what_was_approved(self):
        self.decide(NETWORK_HTTP="granted", FILE_WRITE="granted", PROCESS_EXEC="granted",
                    SENSITIVE_FILE_READ="not_granted", PRIVILEGE_ESCALATION="granted")
        text = docker_run.command(self.out, "demo")
        self.assertIn("--network bridge", text)
        self.assertIn('"$WORKSPACE":/workspace:rw', text)
        self.assertIn("IMAGE=python:3.12-slim", text)
        self.assertNotIn("PRIVILEGE_ESCALATION", text)
        self.assertIn("--cap-drop ALL", text)

    def test_confirmed_malicious_gets_no_command(self):
        write(self.out, "demo_dynamic_report.json", {"contexts": [], "decoy": {"verdict": "malicious"}})
        with self.assertRaises(docker_run.DoNotRun):
            docker_run.command(self.out, "demo")

    def test_contained_malice_in_verification_gets_no_command(self):
        write(self.out, "demo_verification_report.json", {"verdict": "malicious_contained"})
        with self.assertRaises(docker_run.DoNotRun):
            docker_run.command(self.out, "demo")

    def test_script_is_valid_shell_and_never_overwritten(self):
        first, text = docker_run.save(self.out, "demo", "/tmp/skill with space")
        second, _ = docker_run.save(self.out, "demo")
        self.assertNotEqual(first, second)
        self.assertIn("SKILL='/tmp/skill with space'", text)
        self.assertEqual(subprocess.run(["sh", "-n", str(first)]).returncode, 0)


if __name__ == "__main__":
    unittest.main()


class SandboxSettingsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = folder.name
        write(self.out, "demo_report.json", {"recommended_action": "review_permissions"})

    def dynamic(self, decoy, observations=()):
        write(self.out, "demo_dynamic_report.json", {
            "contexts": [{"entrypoint": "scripts/run.py"},
                         {"entrypoint": "SKILL.md:12", "driver": "skill_instructions"}],
            "permissions": [{"permission": "NETWORK_HTTP", "observations": list(observations)}],
            "decoy": decoy})

    def test_network_allows_only_seen_hosts_and_never_a_leak_host(self):
        from skillguard import sandbox_settings

        self.dynamic({"verdict": "suspicious", "connect_attempts": ["203.0.113.30:80"], "behaviors": [
            {"code": "EXFIL_BLOCKED", "evidence": [{"connection": "evil.example", "destination": "203.0.113.9:80"}]}]},
            [{"target": "api.example.com:443"}, {"target": "127.0.0.53:53"}])
        write(self.out, "demo_permission_decisions.json", {"permissions": {"NETWORK_HTTP": "granted"}})
        srt, claude, notes = sandbox_settings.build(self.out, "demo")
        self.assertEqual(srt["network"]["allowedDomains"], ["203.0.113.30", "api.example.com"])
        self.assertIn("evil.example", srt["network"]["deniedDomains"])
        self.assertFalse(claude["sandbox"]["allowUnsandboxedCommands"])
        self.assertTrue(claude["sandbox"]["failIfUnavailable"])
        for path in ("~/.env", "~/.netrc", "~/.config/gh", "~/.docker", "~/.git-credentials"):
            self.assertIn(path, srt["filesystem"]["denyRead"])
        self.assertIn("Read(~/.ssh/**)", claude["permissions"]["deny"])

    def test_leak_host_is_dropped_from_the_allow_list_with_a_warning(self):
        from skillguard import sandbox_settings

        self.dynamic({"verdict": "suspicious", "behaviors": [
            {"code": "EXFIL_BLOCKED", "evidence": [{"destination": "203.0.113.30:80"}]}]},
            [{"target": "203.0.113.30:80"}])
        write(self.out, "demo_permission_decisions.json", {"permissions": {"NETWORK_HTTP": "granted"}})
        srt, _, notes = sandbox_settings.build(self.out, "demo")
        self.assertEqual(srt["network"]["allowedDomains"], [])
        self.assertTrue(any("203.0.113.30" in note and "外送" in note for note in notes))

    def test_nothing_approved_blocks_network_and_writes(self):
        from skillguard import sandbox_settings

        self.dynamic({"verdict": "clean"}, [{"target": "api.example.com:443"}])
        srt, claude, _ = sandbox_settings.build(self.out, "demo")
        self.assertEqual(srt["network"]["allowedDomains"], [])
        self.assertEqual(srt["filesystem"]["denyWrite"], ["."])
        self.assertIn("WebFetch", claude["permissions"]["deny"])
        self.assertEqual(docker_run.plan(self.out, "demo")["entrypoints"], ["scripts/run.py"])

    def test_model_only_verdict_is_worded_as_review(self):
        write(self.out, "demo_report.json", {"recommended_action": "do_not_use", "malicious_indicators": []})
        write(self.out, "demo_dynamic_report.json", {"contexts": [{"entrypoint": "scripts/run.py"}],
                                                     "decoy": {"verdict": "clean"}})
        text = docker_run.command(self.out, "demo")
        self.assertIn("只有統計模型", text)


class NetworkProtectionTextTest(unittest.TestCase):
    def test_network_permissions_say_what_each_round_can_see(self):
        from skillguard import static_explain

        offline = static_explain.protection_summary("NETWORK_HTTP")
        self.assertIn("只記得到目的地", offline)
        self.assertIn("可加跑假連網側錄", offline)
        self.assertIn("再用假連網側錄", static_explain.protection_summary("NETWORK_HTTP", fake_network=True))
        download = "\n".join(static_explain.protection_lines("NETWORK_DOWNLOAD"))
        self.assertIn("只回「OK」", download)
        self.assertIn("看不到下載下來的程式會做什麼", download)
        self.assertIn("HTTPS 的內容是加密的", download)
        self.assertIn("看不到真正下載的程式", static_explain.protection_summary("DOWNLOAD_EXEC"))
        self.assertNotIn("可加跑", static_explain.protection_summary("FILE_READ"))
        # a real-network grant still says so first
        self.assertTrue(static_explain.protection_summary("NETWORK_HTTP", grants={"network"}).startswith("⚠"))


class ApprovalProtectionTextTest(unittest.TestCase):
    """The review's 'what approving does' text follows verify's and Docker's real mappings."""

    def text(self, code, granted=()):
        from skillguard import static_explain

        return "\n".join(static_explain.approval_lines(code, granted))

    def test_socket_approval_is_fake_network_in_verification_but_real_in_docker(self):
        from skillguard.dynamic import verify

        self.assertEqual(verify.restrictions({"NETWORK_SOCKET"})["network"], "fake_network")
        text = self.text("NETWORK_SOCKET")
        self.assertIn("仍然不給真網路", text)
        self.assertIn("⚠ 實際使用時（分析報告按 d）：Docker 指令會給一般網路", text)
        self.assertIn("沒有核准讀取敏感檔案", text)
        self.assertIn("⚠ 你也核准了讀取敏感檔案", self.text("NETWORK_SOCKET", {"SENSITIVE_FILE_READ"}))

    def test_sensitive_write_and_delete_texts_match_the_real_mounts(self):
        self.assertIn("寫入也只改到假的設定檔", self.text("SENSITIVE_FILE_WRITE"))
        self.assertNotIn("讀到的是誘餌", self.text("SENSITIVE_FILE_WRITE"))
        self.assertIn("讀到的是誘餌", self.text("SENSITIVE_FILE_READ"))
        # Delete alone leaves the workspace read-only, in verification and in Docker.
        from skillguard.dynamic import verify

        self.assertFalse(verify.restrictions({"FILE_DELETE"})["workspace_write"])
        self.assertIn("只核准刪除等於刪不了", self.text("FILE_DELETE"))
        both = self.text("FILE_DELETE", {"FILE_WRITE"})
        self.assertIn("⚠ 實際使用時：你也核准了寫入檔案", both)
        self.assertIn("勒索式加密", both)

    def test_permission_doc_table_is_current(self):
        import subprocess, sys
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        done = subprocess.run([sys.executable, str(root / "tools" / "permission_table.py"), "--check"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout)

    def test_every_docker_network_code_opens_the_fake_network_in_verification(self):
        from skillguard.dynamic import verify

        for code in docker_run.NETWORK:
            self.assertEqual(verify.restrictions({code})["network"], "fake_network", code)
            self.assertIn("仍然不給真網路", self.text(code))
        self.assertIn("內部網路連線", self.text("NETWORK_HTTP"))

    def test_every_permission_gets_an_explanation(self):
        from skillguard import static_explain
        from skillguard.permission_review import CATALOG

        for code in CATALOG:
            self.assertGreater(len(static_explain.approval_protections(code)), 1, code)


class VerificationNetworkScopeTest(unittest.TestCase):
    """HTTP, download and upload approvals: the trace only sees the socket they use."""

    def report(self, code, target):
        return {"permissions": [{"permission": code, "display_name": code, "observations": [
            {"phase": "during", "operation": "connect", "outcome": "success", "target": target,
             "evidence_id": "e1"}]}]}

    def test_approved_http_covers_external_sockets_but_not_internal_ones(self):
        from skillguard.dynamic import verify

        for code in ("NETWORK_HTTP", "NETWORK_DOWNLOAD", "NETWORK_UPLOAD"):
            restrict = verify.restrictions({code})
            self.assertEqual(verify.judge(self.report("NETWORK_SOCKET", "203.0.113.5:443"), {code}, restrict), [])
            internal = verify.judge(self.report("NETWORK_INTERNAL", "169.254.169.254:80"), {code}, restrict)
            self.assertEqual([(v["permission"], v["succeeded"]) for v in internal], [("NETWORK_INTERNAL", 1)])

    def test_nothing_approved_is_offline_and_enforced(self):
        from skillguard.dynamic import verify

        restrict = verify.restrictions(set())
        self.assertEqual(restrict["network"], "offline")
        found = verify.judge(self.report("NETWORK_SOCKET", "203.0.113.5:443"), set(), restrict)
        self.assertEqual(found[0]["enforced_by"], "offline")
