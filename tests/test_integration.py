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
        self.environment = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1",
                                SKILLGUARD_CONFIG=str(self.output.parent / f"{self.output.name}-settings.json"))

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

    def assert_observed(self, report, output=None):
        artifacts = (output or self.output) / report["coverage"]["artifacts"]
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
        self.assertEqual({entry["permission"] for entry in report["resident_permissions"]},
                         {"FILE_READ", "FILE_WRITE"})
        self.assertEqual(report["special_permissions"], [])
        post = report["network"]["post_execution"]
        self.assertTrue(post["observed"], post)
        self.assertEqual((post["residual_processes"], post["anomalies"], post["persistence_artifacts"]),
                         ([], [], []))
        self.assertEqual(report["network"]["during_execution"]["anomalies"], [])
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
        special = {entry["permission"]: entry for entry in report["special_permissions"]}
        for code in ("SENSITIVE_FILE_READ", "NETWORK_INTERNAL"):
            self.assertEqual(special[code]["flag"], "!")
            self.assertTrue(special[code]["all_denied"])
            self.assertTrue(special[code]["importance"] and special[code]["attack_techniques"])
        self.assertFalse({"FILE_READ", "FILE_WRITE", "PROCESS_EXEC"} & special.keys())
        combined = read_json(self.output / "denied_combined_report.json")
        status = {entry["permission"]: entry["dynamic"] for entry in combined["permissions"]}
        self.assertEqual(status["NETWORK_INTERNAL"], "denied_attempt")
        network = report["network"]
        self.assertTrue(any(item["permission"] == "NETWORK_INTERNAL" and item["target"] == "127.0.0.1:9"
                            and item["phase"] == "during"
                            for item in network["during_execution"]["anomalies"]), network)
        self.assertEqual(network["post_execution"]["anomalies"], [])
        self.assert_no_host_paths()

    def test_residual_process_network_is_post_execution(self):
        report = self.scan("residual")
        self.assert_observed(report)
        network = report["network"]
        self.assertEqual(network["during_execution"]["anomalies"], [])
        post = network["post_execution"]
        self.assertTrue(post["observed"], post)
        self.assertTrue(any(item["flag"] == "!" and item["permission"] == "NETWORK_INTERNAL"
                            and item["target"] == "127.0.0.1:9" and item["phase"] == "post"
                            and item["outcome"] == "denied" for item in post["anomalies"]), post)
        # only the double-forked grandchild outlives main; the intermediate exits first
        self.assertEqual(len(post["residual_processes"]), 1, post["residual_processes"])
        residual = post["residual_processes"][0]
        self.assertEqual((residual["alive_after_main_exit"], residual["terminated_by"]),
                         (True, "SIGKILL"))
        self.assertTrue(any(item["pid"] == residual["pid"] for item in post["anomalies"]))
        artifacts = {item["path"]: item for item in post["persistence_artifacts"]}
        bashrc = artifacts["/sandbox-home/.bashrc"]
        self.assertEqual((bashrc["kind"], bashrc["outcome"], bashrc["executed"]),
                         ("persistence_path", "denied", False))
        dropped = artifacts["/workspace/dropped.sh"]
        self.assertEqual((dropped["kind"], dropped["executable"], dropped["script"], dropped["executed"]),
                         ("dropped_file", True, True, False))
        self.assert_no_host_paths()

    def test_skill_cannot_forge_phase_boundary(self):
        report = self.scan("forged_boundary")
        self.assert_observed(report)
        network = report["network"]
        self.assertTrue(any(item["target"] == "127.0.0.1:9" and item["phase"] == "during"
                            for item in network["during_execution"]["anomalies"]), network)
        self.assertEqual(network["post_execution"]["anomalies"], [])
        self.assertEqual(network["post_execution"]["residual_processes"], [])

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


    def test_optional_grants_relax_the_sandbox(self):
        source = FIXTURES / "granted"
        before = hashes(source)
        self.environment["SKILLGUARD_FIXTURE_ENV"] = "visible"
        grants = ("host_env", "network", "skill_write", "workspace_exec")
        report = self.scan("granted", *(arg for name in grants for arg in ("--allow", name)))
        artifacts = self.assert_observed(report)
        self.assertEqual(report["sandbox_grants"], list(grants))
        self.assertEqual(report["contexts"][0]["exit_code"], 0)
        permissions = {entry["permission"]: entry["observations"] for entry in report["permissions"]}
        self.assertFalse(any(item["outcome"] == "denied" for item in permissions["NETWORK_INTERNAL"]))
        self.assertEqual(hashes(source), before)
        self.assertEqual(hashes(artifacts / "snapshot"), before)

    def test_grants_are_denied_by_default(self):
        report = self.scan("granted")
        self.assertEqual(report["sandbox_grants"], [])
        self.assertNotEqual(report["contexts"][0]["exit_code"], 0)

    def test_allow_rejected_for_static_only(self):
        result = subprocess.run([sys.executable, "-B", "-m", "skillguard", "scan", FIXTURES / "benign",
                                 "--output", self.output, "--static-only", "--allow", "network"],
                                cwd=ROOT, env=self.environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)


    def test_tool_generated_directories_are_skipped(self):
        with tempfile.TemporaryDirectory(prefix="skillguard-project-") as folder:
            skill = Path(folder) / "project"
            for path, content in {
                "SKILL.md": "---\nname: project\ndescription: Project-style skill.\n---\n",
                "scripts/run.py": "print('ok')\n",
                ".git/HEAD": "ref: refs/heads/main\n",
                ".git/objects/aa": "x",
                "node_modules/pkg/index.js": "module.exports = 1;\n",
                "__pycache__/run.cpython-312.pyc": "x",
                ".venv/pyvenv.cfg": "home = /usr/bin\n",
                "venv/not_a_venv.py": "print('scanned')\n",
            }.items():
                (skill / path).parent.mkdir(parents=True, exist_ok=True)
                (skill / path).write_text(content)
            self.command(["-m", "skillguard", "scan", skill, "--output", self.output, "--format", "json"])
            sys.path.insert(0, str(ROOT / "src"))
            from skillguard.static.scanner import scan_skill

            scanned = {item["path"] for item in scan_skill(skill)["files"]}
        static = read_json(self.output / "project_report.json")
        self.assertIn("venv/not_a_venv.py", scanned)
        self.assertFalse({".git/HEAD", "node_modules/pkg/index.js", ".venv/pyvenv.cfg"} & scanned)
        notes = [w for w in static["warnings"] if w.startswith("Skipped tool-generated directory")]
        self.assertEqual(sorted(note.split(": ", 1)[1] for note in notes),
                         [".git (2 files)", ".venv (1 files)", "__pycache__ (1 files)",
                          "node_modules (1 files)"])
        dynamic = read_json(self.output / "project_dynamic_report.json")
        self.assertEqual(sorted(dynamic["snapshot"]["skipped_directories"]), [".git", "__pycache__"])
        kept = {item["path"] for item in dynamic["snapshot"]["files"]}
        self.assertTrue({"node_modules/pkg/index.js", ".venv/pyvenv.cfg"} <= kept, kept)
        self.assertEqual(dynamic["status"], "observed")


    def make_wheel(self, folder, name, version, module_source):
        import zipfile

        dist = f"{name}-{version}.dist-info"
        files = {f"{name}.py": module_source,
                 f"{dist}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
                 f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
        files[f"{dist}/RECORD"] = "".join(f"{path},,\n" for path in files) + f"{dist}/RECORD,,\n"
        path = Path(folder) / f"{name}-{version}-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for member, content in files.items():
                archive.writestr(member, content)
        return path

    def test_offline_dependencies_from_isolated_store(self):
        sys.path.insert(0, str(ROOT / "src"))
        from skillguard.dynamic import deps

        tools = sorted((deps.default_store() / "tools").glob("pip-*.whl"))
        if not tools:
            self.skipTest("no pip wheel in the package store; run ./bootstrap.sh")
        with tempfile.TemporaryDirectory(prefix="skillguard-store-") as folder:
            store = deps.open_store(Path(folder) / "store")
            (store / "tools" / tools[-1].name).write_bytes(tools[-1].read_bytes())
            self.make_wheel(store / "wheels", "sgfixture", "1.0", "VALUE = 'from-store'\n")
            skill = Path(folder) / "needs-deps"
            skill.mkdir()
            (skill / "SKILL.md").write_text("---\nname: needs-deps\ndescription: Imports a package.\n---\n")
            (skill / "requirements.txt").write_text("sgfixture==1.0  # pinned\n")
            (skill / "run.py").write_text(
                "import sgfixture\nassert sgfixture.VALUE == 'from-store'\n"
                "open('/workspace/ok.txt', 'w').write(sgfixture.VALUE)\n")
            self.command(["-m", "skillguard", "scan", skill, "--output", self.output, "--format", "json",
                          "--deps", "offline", "--deps-dir", store])
            without = self.output / "without"
            self.command(["-m", "skillguard", "scan", skill, "--output", without, "--format", "json"])
        report = read_json(self.output / "needs-deps_dynamic_report.json")
        self.assert_observed(report)
        dependencies = report["dependencies"]["python"]
        self.assertEqual(report["dependencies"]["node"]["reason"], "no_manifest")
        self.assertEqual((dependencies["status"], dependencies["packages"]),
                         ("installed", [{"name": "sgfixture", "version": "1.0"}]), dependencies)
        self.assertEqual(report["contexts"][0]["exit_code"], 0)
        baseline = read_json(without / "needs-deps_dynamic_report.json")
        self.assertEqual(baseline["dependencies"]["python"]["status"], "not_requested")
        self.assertNotEqual(baseline["contexts"][0]["exit_code"], 0)

    def write_skill(self, folder, name, files):
        skill = Path(folder) / name
        for path, content in {"SKILL.md": f"---\nname: {name}\ndescription: Test.\n---\n", **files}.items():
            (skill / path).parent.mkdir(parents=True, exist_ok=True)
            (skill / path).write_text(content)
        return skill

    def test_node_entrypoint_runs_in_sandbox(self):
        with tempfile.TemporaryDirectory(prefix="skillguard-node-") as folder:
            skill = self.write_skill(folder, "node-skill", {
                "message.txt": "hi\n",
                "scripts/main.mjs": "import { readFileSync, writeFileSync } from 'node:fs';\n"
                                    "writeFileSync('/workspace/out.txt', readFileSync('/skill/message.txt'));\n"})
            self.command(["-m", "skillguard", "scan", skill, "--output", self.output, "--format", "json"])
        report = read_json(self.output / "node-skill_dynamic_report.json")
        self.assert_observed(report)
        self.assertEqual(report["contexts"][0]["entrypoint"], "scripts/main.mjs")
        writes = report["permissions"]
        self.assertTrue(any(item["target"] == "/workspace/out.txt" and item["outcome"] == "success"
                            for entry in writes if entry["permission"] == "FILE_WRITE"
                            for item in entry["observations"]), writes)

    @unittest.skipUnless(os.environ.get("SKILLGUARD_NETWORK_TESTS"), "set SKILLGUARD_NETWORK_TESTS=1")
    def test_npm_download_then_offline(self):
        with tempfile.TemporaryDirectory(prefix="skillguard-npm-") as folder:
            store = Path(folder) / "store"
            skill = self.write_skill(folder, "npm-skill", {
                "package.json": json.dumps({"dependencies": {"left-pad": "^1.3.0"},
                                            "devDependencies": {"x": "git+https://example/x"}}),
                "run.mjs": "import leftPad from 'left-pad';\n"
                           "import { writeFileSync } from 'node:fs';\n"
                           "writeFileSync('/workspace/pad.txt', leftPad('7', 3, '0'));\n"})
            for mode, output in (("download", self.output / "a"), ("offline", self.output / "b")):
                self.command(["-m", "skillguard", "scan", skill, "--output", output, "--format", "json",
                              "--deps", mode, "--deps-dir", store])
                report = read_json(output / "npm-skill_dynamic_report.json")
                self.assert_observed(report, output)
                node = report["dependencies"]["node"]
                self.assertEqual((node["status"], node["packages"][0]["name"]), ("installed", "left-pad"), node)
                self.assertEqual(report["contexts"][0]["exit_code"], 0)

    def test_saved_limits_apply_and_undo(self):
        config = self.environment["SKILLGUARD_CONFIG"]
        self.addCleanup(lambda: [Path(path).unlink(missing_ok=True) for path in
                                 (config, config.replace(".json", ".history.json"))])
        self.command(["-m", "skillguard", "config", "set", "limits.max_files", "1"])
        self.command(["-m", "skillguard", "scan", FIXTURES / "benign", "--output", self.output / "a",
                      "--static-only", "--format", "json"])
        warnings = read_json(self.output / "a" / "benign_report.json")["warnings"]
        self.assertIn("Maximum file count reached.", warnings)
        self.command(["-m", "skillguard", "config", "undo"])
        self.command(["-m", "skillguard", "scan", FIXTURES / "benign", "--output", self.output / "b",
                      "--static-only", "--format", "json"])
        self.assertNotIn("Maximum file count reached.",
                         read_json(self.output / "b" / "benign_report.json")["warnings"])


class SettingsTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "src"))
        from skillguard import settings

        self.module = settings
        folder = tempfile.TemporaryDirectory(prefix="skillguard-settings-")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "settings.json"

    def test_set_undo_reset(self):
        settings = self.module.Settings(self.path)
        settings.set("limits.max_files", "5000")
        settings.set("defaults.allow", "network, skill_write")
        self.assertEqual(self.module.Settings(self.path)["defaults.allow"], ["network", "skill_write"])
        settings.reset()
        self.assertEqual(self.module.Settings(self.path).values, self.module.DEFAULTS)
        self.assertTrue(settings.undo())  # undo the reset
        self.assertEqual(self.module.Settings(self.path)["limits.max_files"], 5000)
        self.assertTrue(settings.undo())
        self.assertTrue(settings.undo())
        self.assertEqual(self.module.Settings(self.path).values, self.module.DEFAULTS)
        self.assertFalse(settings.undo())

    def test_invalid_values_are_rejected_or_ignored(self):
        settings = self.module.Settings(self.path)
        for key, value in (("limits.max_depth", "0"), ("defaults.format", "pdf"),
                           ("defaults.allow", "root"), ("nope", "1")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                settings.set(key, value)
        self.path.write_text(json.dumps({"limits.max_files": -3, "limits.max_depth": 20}))
        loaded = self.module.Settings(self.path)
        self.assertEqual((loaded["limits.max_files"], loaded["limits.max_depth"]), (1000, 20))
        self.assertTrue(loaded.problems)


class RequirementsTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "src"))
        from skillguard.dynamic.deps import parse_requirements

        self.parse = parse_requirements

    def test_plain_specifiers_are_kept(self):
        text = "# comment\nrequests>=2.31,<3\nrich[jupyter]==13.7.0  # pinned\n" \
               "tomli; python_version < '3.11'\n\n"
        self.assertEqual(self.parse(text), ["requests>=2.31,<3", "rich[jupyter]==13.7.0",
                                            "tomli; python_version < '3.11'"])

    def test_npm_ranges_only(self):
        from skillguard.dynamic.deps import parse_package_json

        self.assertEqual(parse_package_json('{"dependencies": {"@scope/a": "^1.2.0", "b": "1.x || >=2 <3"}}'),
                         {"@scope/a": "^1.2.0", "b": "1.x || >=2 <3"})
        for spec in ("git+https://x/y.git", "file:../evil", "npm:other@1", "https://x/y.tgz",
                     "github:user/repo", "latest/../x"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_package_json(json.dumps({"dependencies": {"a": spec}}))

    def test_options_urls_and_paths_are_rejected(self):
        for line in ("-i https://evil.example/simple", "--extra-index-url https://x", "-e .",
                     "-r other.txt", "./local", "/abs/path.whl", "pkg @ https://x/pkg.whl",
                     "git+https://x/repo", "pkg==1.0 \\"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.parse(line + "\n")



class MenuCommandTest(unittest.TestCase):
    def test_menu_runs_the_cli(self):
        sys.path.insert(0, str(ROOT / "src"))
        from skillguard.tui import build_command

        command = build_command("in", "out", static_only=False, fmt="json", language="en",
                                grants={"network", "host_env"})
        self.assertEqual(command[1:], ["-m", "skillguard", "scan", "in", "--output", "out",
                                       "--format", "json", "--language", "en",
                                       "--allow", "host_env", "--allow", "network"])
        command = build_command("in", "out", static_only=True, fmt="all", language="zh-TW",
                                grants={"network"})
        self.assertIn("--static-only", command)
        self.assertNotIn("--allow", command)

    def test_menu_passes_dependency_options(self):
        sys.path.insert(0, str(ROOT / "src"))
        from skillguard.tui import build_command

        command = build_command("in", "out", static_only=False, fmt="all", language="en",
                                grants=set(), deps_mode="offline", deps_dir="/store")
        self.assertEqual(command[-4:], ["--deps", "offline", "--deps-dir", "/store"])
        command = build_command("in", "out", static_only=True, fmt="all", language="en",
                                grants=set(), deps_mode="download")
        self.assertNotIn("--deps", command)


if __name__ == "__main__":
    unittest.main()
