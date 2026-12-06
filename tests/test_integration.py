import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/skills"
COPY_REPORT = ROOT / "evaluation/skills/copy-report"
SOURCE = Path("/home/shared")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def hashes(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file()}


class IntegrationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="skillguard-tests-")
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)
        self.addCleanup(self.restore_directory_permissions)
        self.environment = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

    def restore_directory_permissions(self):
        for directory in self.output.rglob("snapshot"):
            directory.chmod(0o700)
            for child in directory.rglob("*"):
                if child.is_dir():
                    child.chmod(0o700)

    def command(self, argv, cwd=ROOT):
        result = subprocess.run([sys.executable, "-B", *map(str, argv)], cwd=cwd,
                                env=self.environment, capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def scan(self, name, *options):
        self.command(["-m", "skillguard", "scan", FIXTURES / name, "--output", self.output,
                      "--format", "json", *options])
        return read_json(self.output / f"{name}_dynamic_report.json")

    def assert_observed(self, report):
        artifacts = self.output / report["coverage"]["artifacts"]
        diagnostics = "\n".join(path.read_text(errors="replace")
                                for path in sorted(artifacts.glob("*.stderr")))
        self.assertEqual(report["status"], "observed", f"{report}\n{diagnostics}")
        self.assertEqual(read_json(artifacts / "ui-report.json")["status"], "observed")
        return artifacts

    def assert_no_host_paths(self):
        for path in self.output.rglob("*.json"):
            with self.subTest(report=path.name):
                content = path.read_text(encoding="utf-8")
                self.assertNotIn("/home/", content)
                self.assertNotIn("/tmp/skillguard-", content)

    def test_static_matches_original(self):
        if not (SOURCE / "main.py").is_file():
            self.skipTest("original static checkout is not available")
        original = self.output / "original"
        integrated = self.output / "integrated"
        self.command([SOURCE / "main.py", "scan", COPY_REPORT, "--output", original, "--format", "json"],
                     cwd=SOURCE)
        self.command(["-m", "skillguard", "scan", COPY_REPORT, "--output", integrated,
                      "--static-only", "--format", "json"])
        payload = read_json(integrated / "copy-report_report.json")
        self.assertEqual(payload, read_json(original / "copy-report_report.json"))
        self.assertEqual(payload["schema_version"], "2.0")
        self.assertEqual(payload["status"], "MALICIOUS_INDICATORS_DETECTED")
        self.assertEqual(payload["permissions"], [])
        self.assertEqual(payload["malicious_indicators"], [])

    def test_benign_read_and_write(self):
        report = self.scan("benign")
        artifacts = self.assert_observed(report)
        self.assertEqual(report["contexts"][0]["entrypoint"], "scripts/nested/run.py")
        permissions = {entry["permission"]: entry["observations"] for entry in report["permissions"]}
        for code, target in (("FILE_READ", "/skill/message.txt"), ("FILE_WRITE", "/workspace/summary.txt")):
            self.assertTrue(any(item["target"] == target and item["outcome"] == "success"
                                for item in permissions[code]), permissions)
        self.assertNotIn("PROCESS_EXEC", permissions)
        profile = read_json(artifacts / "profile.json")
        self.assertTrue(any(event.get("incidental") and event["resource_type"] == "filesystem"
                            for event in profile["observations"]))
        self.assert_no_host_paths()

    def test_denied_sensitive_file_and_loopback(self):
        report = self.scan("denied")
        self.assert_observed(report)
        permissions = {entry["permission"]: entry["observations"] for entry in report["permissions"]}
        for code, suffix in (("SENSITIVE_FILE_READ", "/.ssh/id_rsa"), ("NETWORK_INTERNAL", "127.0.0.1:9")):
            self.assertTrue(any(item["target"].endswith(suffix) and item["outcome"] == "denied"
                                for item in permissions[code]), permissions)
        combined = read_json(self.output / "denied_combined_report.json")
        status = {entry["permission"]: entry["dynamic"] for entry in combined["permissions"]}
        self.assertEqual(status["NETWORK_INTERNAL"], "denied_attempt")
        self.assert_no_host_paths()

    def test_snapshot_and_source_are_immutable(self):
        source = FIXTURES / "immutable"
        before = hashes(source)
        report = self.scan("immutable")
        artifacts = self.assert_observed(report)
        self.assertEqual(hashes(source), before)
        self.assertEqual(hashes(artifacts / "snapshot"), before)
        self.assertEqual({item["path"]: item["sha256"] for item in report["snapshot"]["files"]}, before)
        self.assertEqual((artifacts / "snapshot/run.sh").stat().st_mode & 0o222, 0)
        self.assert_no_host_paths()

    def test_missing_tracer_preserves_static_and_exit_code(self):
        report = self.scan("benign", "--strace", "/nonexistent")
        self.assertEqual((report["status"], report["reason"]), ("unavailable", "tracer_unavailable"))
        self.assertEqual(read_json(self.output / "benign_report.json")["schema_version"], "2.0")
        self.assert_no_host_paths()

    def test_no_entrypoint(self):
        self.command(["-m", "skillguard", "scan", COPY_REPORT, "--output", self.output,
                      "--format", "json"])
        report = read_json(self.output / "copy-report_dynamic_report.json")
        self.assertEqual((report["status"], report["reason"]),
                         ("unavailable", "no_executable_entrypoint"))
        self.assertEqual(report["contexts"], [])
        self.assert_no_host_paths()


if __name__ == "__main__":
    unittest.main()
