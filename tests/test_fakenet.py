import os
import unittest
from unittest import mock

from skillguard.dynamic import fakenet


class TemporarilyEnabledTest(unittest.TestCase):
    def setUp(self):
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

    def test_commands_use_the_checkout_script(self):
        self.assertEqual(fakenet.sudo_command("remove")[0], "sudo")
        self.assertTrue(fakenet.SCRIPT.is_file())


if __name__ == "__main__":
    unittest.main()
