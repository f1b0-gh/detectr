"""Exercise the private dependency setup without credentials or network access."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "prepare_private", Path(__file__).with_name("prepare-private.py")
)


class PrivateInputs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.setup = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(self.setup)
        self.setup.PARENT = Path(directory.name).resolve()
        self.setup.TARGET = self.setup.PARENT / "inputs"
        self.repo = self.setup.PARENT / "lo-next" / "example"
        self.repo.mkdir(parents=True)
        git = self.setup.git
        git(self.repo, "init", "--quiet")
        git(self.repo, "config", "user.name", "Fixture")
        git(self.repo, "config", "user.email", "fixture@example.invalid")
        (self.repo / "source").write_text("committed")
        git(self.repo, "add", "source")
        git(self.repo, "commit", "--quiet", "--no-gpg-sign", "-m", "Fixture")
        self.setup.PINS = {"lo-next/example": git(self.repo, "rev-parse", "HEAD")}

    def test_reads_pinned_objects_and_preserves_a_dirty_installation(self):
        (self.repo / "source").write_text("pending")
        self.setup.prepare(from_siblings=True)
        self.setup.prepare(from_siblings=True)
        installed = self.setup.TARGET / "lo-next/example/source"
        self.assertEqual(installed.read_text(), "committed")
        self.assertEqual((self.repo / "source").read_text(), "pending")
        installed.write_text("changed")
        with self.assertRaises(ValueError):
            self.setup.prepare(from_siblings=True)
        self.assertEqual(installed.read_text(), "changed")

    def test_wrong_revision_and_extra_files_are_refused(self):
        self.setup.prepare(from_siblings=True)
        extra = self.setup.TARGET / "lo-next/example/extra"
        extra.touch()
        with self.assertRaises(ValueError):
            self.setup.verify(self.setup.TARGET)
        extra.unlink()
        self.setup.PINS["lo-next/example"] = "0" * 40
        with self.assertRaises(ValueError):
            self.setup.verify(self.setup.TARGET)
