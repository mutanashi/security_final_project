"""input/ and output/ folders, git fetch commands and the menu's automatic output path."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard import settings as settings_module  # noqa: E402
from skillguard import workspace  # noqa: E402
from skillguard.tui import State  # noqa: E402


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.home = Path(self.folder.name)
        patcher = mock.patch.dict(os.environ, {"SKILLGUARD_HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.folder.cleanup)

    def test_default_folders_and_output(self):
        self.assertEqual(workspace.input_dir(), self.home / "input")
        self.assertEqual(workspace.default_output(self.home / "input" / "my skill"),
                         self.home / "output" / "my-skill")

    def test_url_rules(self):
        for url in ("https://github.com/owner/repo", "https://github.com/owner/repo.git",
                    "git@github.com:owner/repo.git"):
            self.assertEqual(workspace.check_url(url), url)
        for url in ("http://github.com/o/r", "file:///etc", "ext::sh -c id", "--upload-pack=x",
                    "https://user:pw@github.com/o/r", "https://github.com/o/../r", "/local/repo"):
            with self.subTest(url), self.assertRaises(ValueError):
                workspace.check_url(url)

    def test_destination_never_reuses_a_folder(self):
        url = "https://github.com/owner/My.Repo.git"
        self.assertEqual(workspace.fetch_destination(url), self.home / "input" / "My.Repo")
        (self.home / "input" / "My.Repo").mkdir(parents=True)
        self.assertEqual(workspace.fetch_destination(url), self.home / "input" / "My.Repo-2")
        with self.assertRaises(ValueError):
            workspace.fetch_destination(url, "../escape")

    def test_clone_runs_nothing_from_the_repo(self):
        command = workspace.clone_command("https://github.com/o/r", "/x")
        for option in ("core.hooksPath=/dev/null", "protocol.allow=never", "--no-recurse-submodules",
                       "--depth"):
            self.assertIn(option, command)
        self.assertEqual(command[-3:], ["--", "https://github.com/o/r", "/x"])
        self.assertEqual(workspace.clone_env()["GIT_LFS_SKIP_SMUDGE"], "1")

    def test_finds_bundled_skills(self):
        repo = self.home / "input" / "repo"
        for path in ("skills/a", "skills/b", ".git/x", "deep/1/2/3/4"):
            (repo / path).mkdir(parents=True)
            (repo / path / "SKILL.md").write_text("---\nname: x\n---\n")
        self.assertEqual(workspace.find_skills(repo), [repo / "skills" / "a", repo / "skills" / "b"])

    def test_menu_output_follows_the_skill_until_chosen(self):
        state = State(settings_module.Settings(self.home / "settings.json"))
        state.set_target(str(self.home / "input" / "alpha"))
        self.assertEqual(state.output, str(self.home / "output" / "alpha"))
        state.set_output("/elsewhere")
        state.set_target(str(self.home / "input" / "beta"))
        self.assertEqual(state.output, "/elsewhere")
        state.set_output("")
        self.assertEqual(state.output, str(self.home / "output" / "beta"))


if __name__ == "__main__":
    unittest.main()
