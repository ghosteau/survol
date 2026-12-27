"""Shared by the tests: makes Survol's scripts importable and builds throwaway projects."""

import random
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from memory_limit import limit_tests

limit_tests()

ROOT = Path(__file__).resolve().parents[1]
RECORDED = ROOT / "tests" / "recorded"
for skill in ("recommend", "explain"):
    sys.path.insert(0, str(ROOT / "skills" / skill / "scripts"))


def fake_key() -> str:
    """A realistic but worthless GitHub key, new each time so none is stored in this repo."""
    return "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))


class ProjectTest(unittest.TestCase):
    """A test with an empty project folder in self.project."""

    folder_name = "project"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temporary.cleanup)
        self.outside = Path(temporary.name).resolve()
        self.project = self.outside / self.folder_name
        self.project.mkdir()

    def write(self, path: str, text: str) -> Path:
        target = self.project / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
        return target

    def git(self, *args: str) -> str:
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
        done = subprocess.run(
            ["git", *identity, *args], cwd=self.project, check=True, capture_output=True, text=True
        )
        return done.stdout

    def commit_all(self) -> None:
        if not (self.project / ".git").exists():
            self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "test")
