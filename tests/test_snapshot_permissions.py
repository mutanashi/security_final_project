"""Exercise deletion as the scan owner, without permission repair."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from skillguard.dynamic.snapshot import snapshot_skill


class SnapshotPermissions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.source = self.base / "input"
        (self.source / "nested").mkdir(parents=True)
        (self.source / "nested/data").write_text("original")
        self.out = self.base / "output"
        self.out.mkdir(mode=0o700)

    def remove(self, path):
        subprocess.run(["rm", "-rf", "--", path], check=True)
        self.assertFalse(path.exists())

    def test_independent_snapshots(self):
        first, second = self.out / "first", self.out / "second"
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda dest: snapshot_skill(self.source, dest), [first, second]))
        self.remove(first)
        for folder in (second, second / "nested"):
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        data = second / "nested/data"
        self.assertEqual(stat.S_IMODE(data.stat().st_mode), 0o400)
        self.assertEqual(data.read_text(), "original")
        self.remove(self.out)

    def test_worker_timeout_and_failure(self):
        from skillguard.dynamic.skill_profile import profile_skill

        for reason, code in (("timeout", "import time; time.sleep(30)"),
                             ("skill_failed", "raise SystemExit(1)")):
            with self.subTest(reason=reason):
                (self.source / "run.py").write_text(code)
                artifacts = self.out / reason
                profile = profile_skill(self.source, artifacts, "sample", [],
                                        limits={"timeout_seconds": 2}, untraced=False)
                self.assertEqual(profile["contexts"][0]["reason"], reason)
                self.remove(artifacts)

    def test_partial_copy(self):
        for error in (KeyboardInterrupt, TimeoutError, OSError):
            with self.subTest(error=error):
                dest = self.out / "snapshot"
                with patch("skillguard.dynamic.snapshot.hashlib.sha256", side_effect=error):
                    with self.assertRaises(error):
                        snapshot_skill(self.source, dest)
                self.assertTrue((dest / "nested/data").exists())
                self.remove(dest)

    def test_destination_substitution(self):
        outside = self.base / "outside"
        outside.write_text("keep")
        before = outside.stat().st_mode
        original_open = os.open

        def open_with_collision(name, flags, *args, **kwargs):
            if name == "data" and flags & os.O_CREAT:
                os.symlink(outside, name, dir_fd=kwargs["dir_fd"])
            return original_open(name, flags, *args, **kwargs)

        with patch("os.open", open_with_collision):
            with self.assertRaises(FileExistsError):
                snapshot_skill(self.source, self.out / "snapshot")
        self.remove(self.out)
        self.assertEqual(outside.read_text(), "keep")
        self.assertEqual(outside.stat().st_mode, before)
