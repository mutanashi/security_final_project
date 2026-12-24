"""AI connection: status, sign-in and where a typed API key can go. No model is called."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from skillguard import settings as settings_module, tui
from skillguard.llm import connect
from skillguard.llm.backends import make_backend

KEY = "sk-ant-test-not-a-real-key"


class StatusTest(unittest.TestCase):
    def status(self, name, answer):
        with mock.patch.object(connect.shutil, "which", return_value="/bin/x"), \
                mock.patch.object(connect, "_ask", return_value=answer):
            return connect.status(name)

    def test_claude(self):
        signed_in = {"loggedIn": True, "authMethod": "claude.ai", "email": "someone@example.com"}
        found = self.status("claude", (0, json.dumps(signed_in)))
        self.assertTrue(found.ready)
        self.assertNotIn("someone", found.text)
        self.assertIn("不是訂閱", self.status("claude", (0, json.dumps(
            {"loggedIn": True, "authMethod": "api_key"}))).text)
        for answer in ((1, '{"loggedIn": false}'), (0, "not json"), (0, "[]"), None):
            self.assertEqual(self.status("claude", answer).need, "login")

    def test_codex(self):
        self.assertIn("訂閱", self.status("codex", (0, "Logged in using ChatGPT")).text)
        found = self.status("codex", (0, "Logged in using an API key - sk-abc***xyz"))
        self.assertTrue(found.ready)
        self.assertNotIn("sk-", found.text)
        self.assertEqual(self.status("codex", (1, "Not logged in")).need, "login")

    def test_missing_command(self):
        with mock.patch.object(connect.shutil, "which", return_value=None):
            self.assertEqual(connect.status("claude").need, "install")


class KeyTest(unittest.TestCase):
    def test_scan_takes_the_key_out_of_its_environment(self):
        code = ("import os\nfrom skillguard import cli\n"
                "try: cli.main(['config', 'show'])\nexcept SystemExit: pass\n"
                f"assert '{connect.KEY_VARIABLE}' not in os.environ\n")
        with tempfile.TemporaryDirectory() as folder:
            environment = connect.scan_environment(KEY, dict(
                os.environ, SKILLGUARD_CONFIG=str(Path(folder, "s.json"))))
            self.assertEqual(environment[connect.KEY_VARIABLE], KEY)
            done = subprocess.run([sys.executable, "-c", code], env=environment, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(KEY.encode(), done.stdout + done.stderr)

    def test_no_key_means_no_variable(self):
        self.assertNotIn(connect.KEY_VARIABLE, connect.scan_environment("", {connect.KEY_VARIABLE: "old"}))

    def test_key_reaches_only_the_api_backend(self):
        self.assertEqual(make_backend("api", api_key=KEY)._api_key, KEY)
        self.assertNotIn(KEY, str(vars(make_backend("claude", api_key=KEY))))

    def test_pasted_key_is_checked(self):
        self.assertEqual(connect.clean_key(f" {KEY}\n"), KEY)
        for bad in ("", "  ", "a b", "金鑰", "a\nb"):
            with self.assertRaises(ValueError):
                connect.clean_key(bad)

    def test_over_ssh_the_device_code_comes_first(self):
        self.assertEqual(connect.logins("codex", {})[0][1], ("codex", "login"))
        remote = connect.logins("codex", {"SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22"})
        self.assertEqual(remote[0][1], ("codex", "login", "--device-auth"))
        self.assertEqual(set(remote), set(connect.LOGINS["codex"]))

    def test_login_key_goes_in_on_stdin(self):
        with mock.patch.object(connect.subprocess, "run") as run:
            run.return_value.returncode = 0
            connect.login(("codex", "login", "--with-api-key"), KEY)
        self.assertNotIn(KEY, str(run.call_args.args))
        self.assertEqual(run.call_args.kwargs["input"], KEY.encode() + b"\n")


class MenuTest(unittest.TestCase):
    def test_menu_shows_the_connection_and_never_the_key(self):
        with tempfile.TemporaryDirectory() as folder:
            state = tui.State(settings_module.Settings(Path(folder, "settings.json")))
            state.api_key, state.target, state.output = KEY, "in", "out"
            state.settings.set("llm.backend", "api")
            self.assertIn("ai", [name for name, _, _ in state.items()])
            self.assertNotIn(KEY, str(state.items()) + str(state.command()))
            for path in Path(folder).iterdir():
                self.assertNotIn(KEY, path.read_text())


if __name__ == "__main__":
    unittest.main()
