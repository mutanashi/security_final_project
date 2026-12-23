import os
import unittest
from unittest import mock

from skillguard.dynamic import fakenet


class FakeHost(unittest.TestCase):
    """sudo and the installed check, faked; the mode preference set per class."""

    preference = "auto"

    def setUp(self):
        env = mock.patch.dict(os.environ, {fakenet.PREFERENCE: self.preference})
        env.start()
        self.addCleanup(env.stop)
        self.calls = []
        self.state = {"on": False}
        run = mock.patch.object(fakenet.subprocess, "run", side_effect=self.fake_run)
        check = mock.patch.object(fakenet, "check", side_effect=lambda fresh=False:
                                  (True, None) if self.state["on"] else (False, "off"))
        for patcher in (run, check):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.messages = []

    def fake_run(self, command, **_):
        self.calls.append(command[-1])
        self.state["on"] = command[-1] == "install"
        return mock.Mock(returncode=0)

    def session(self, answer):
        return fakenet.temporarily_enabled(lambda lines: answer, self.messages.append)


class RootModeTest(FakeHost):
    """Root mode, asked for: enabled with sudo for one scan, removed afterwards."""

    preference = "root"

    def test_declined_runs_nothing(self):
        with self.session(False) as (available, reason):
            self.assertFalse(available)
        self.assertEqual(self.calls, [])

    def test_accepted_enables_then_removes(self):
        with self.session(True) as (available, _):
            self.assertTrue(available)
            self.assertEqual(self.calls, ["install"])
        self.assertEqual(self.calls, ["install", "remove"])
        self.assertFalse(self.state["on"])

    def test_removed_even_when_the_scan_fails(self):
        with self.assertRaises(RuntimeError):
            with self.session(True):
                raise RuntimeError("scan failed")
        self.assertEqual(self.calls, ["install", "remove"])

    def test_already_enabled_is_left_alone(self):
        self.state["on"] = True
        with self.session(False) as (available, _):
            self.assertTrue(available)
        self.assertEqual(self.calls, [])
        self.assertTrue(self.messages)  # tells the user it stays on
        with mock.patch.dict(os.environ, {fakenet.MANAGED: "1"}):
            self.messages.clear()
            with self.session(False):
                pass
            self.assertEqual(self.messages, [])

    def test_root_mode_when_asked(self):
        self.assertEqual(fakenet.mode(), "root")
        self.assertFalse(fakenet.usable())  # not installed: it would have to ask

    def test_commands_use_the_checkout_script(self):
        self.assertEqual(fakenet.sudo_command("remove")[0], "sudo")
        self.assertTrue(fakenet.SCRIPT.is_file())


class AutoModeTest(FakeHost):
    """auto (the default): never sudo; root mode only when it is already installed."""

    def test_without_install_uses_user_mode_and_never_sudo(self):
        with self.session(True) as (available, reason):
            self.assertTrue(available)
            self.assertIsNone(reason)
        self.assertEqual(self.calls, [])
        self.assertIn("免 root", self.messages[0])
        self.assertEqual(fakenet.mode(), "user")
        self.assertTrue(fakenet.usable())

    def test_prefers_an_installed_root_mode(self):
        self.state["on"] = True
        with self.session(False) as (available, _):
            self.assertTrue(available)
        self.assertEqual(self.calls, [])
        self.assertEqual(fakenet.mode(), "root")

    def test_unknown_preference_falls_back_to_auto(self):
        with mock.patch.dict(os.environ, {fakenet.PREFERENCE: "bogus"}):
            self.assertEqual(fakenet.preference(), "auto")


class UserModeTest(FakeHost):
    preference = "user"

    def test_user_mode_even_when_root_is_installed(self):
        self.state["on"] = True
        with self.session(True) as (available, _):
            self.assertTrue(available)
        self.assertEqual(self.calls, [])
        self.assertEqual(fakenet.mode(), "user")


if __name__ == "__main__":
    unittest.main()
