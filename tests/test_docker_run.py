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
