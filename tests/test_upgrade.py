import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skillguard import upgrade  # noqa: E402


def sh(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def commit(root, name, text, message):
    (root / name).write_text(text, encoding="utf-8")
    sh(root, "add", name)
    sh(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", message)


class UpgradeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.remote, self.upstream, self.local = base / "remote.git", base / "upstream", base / "local"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.remote)], check=True)
        subprocess.run(["git", "clone", "-q", str(self.remote), str(self.upstream)], check=True,
                       capture_output=True)
        sh(self.upstream, "checkout", "-qb", "main")
        commit(self.upstream, "a.txt", "1", "first")
        sh(self.upstream, "push", "-q", "-u", "origin", "main")
        subprocess.run(["git", "clone", "-q", str(self.remote), str(self.local)], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def publish(self, name="a.txt", text="2", message="second"):
        commit(self.upstream, name, text, message)
        sh(self.upstream, "push", "-q")

    def test_up_to_date(self):
        lines, possible = upgrade.describe(upgrade.status(self.local))
        self.assertFalse(possible)
        self.assertIn("已經是最新版本。", lines)

    def test_fast_forward_and_reinstall_note(self):
        self.publish("pyproject.toml", "[project]\n", "change packaging")
        info = upgrade.status(self.local)
        lines, possible = upgrade.describe(info)
        self.assertTrue(possible)
        self.assertEqual(info["behind"], 1)
        self.assertTrue(info["reinstall"])
        self.assertTrue(any("change packaging" in line for line in lines))
        notes = upgrade.apply(info, self.local)
        self.assertTrue(notes[0].startswith("已更新到"))
        self.assertTrue((self.local / "pyproject.toml").exists())

    def test_local_edits_block_update(self):
        self.publish()
        (self.local / "a.txt").write_text("mine", encoding="utf-8")
        lines, possible = upgrade.describe(upgrade.status(self.local))
        self.assertFalse(possible)
        self.assertEqual((self.local / "a.txt").read_text(encoding="utf-8"), "mine")

    def test_untracked_files_do_not_block(self):
        self.publish()
        (self.local / "notes.md").write_text("x", encoding="utf-8")
        self.assertTrue(upgrade.describe(upgrade.status(self.local))[1])

    def test_diverged_is_not_merged(self):
        self.publish()
        commit(self.local, "b.txt", "local", "local work")
        info = upgrade.status(self.local)
        lines, possible = upgrade.describe(info)
        self.assertFalse(possible)
        self.assertEqual((info["ahead"], info["behind"]), (1, 1))

    def test_no_upstream(self):
        sh(self.local, "checkout", "-qb", "orphan-branch")
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.status(self.local)


if __name__ == "__main__":
    unittest.main()
