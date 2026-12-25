"""Scans the practice projects with the real scanners. Needs them installed, and the internet.

    SURVOL_REAL_SCANNERS=1 python -m unittest discover -s tests -p test_practice.py
"""

import contextlib
import io
import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor

import support
import practice
import scan


@unittest.skipUnless(os.environ.get("SURVOL_REAL_SCANNERS"), "set SURVOL_REAL_SCANNERS=1 to run it")
class PracticeTest(support.ProjectTest):
    folder_name = "projets d'été"

    def test_finds_every_planted_problem(self):
        key = practice.make_ml_project(self.project / "ml")
        old_key = practice.make_web_project(self.project / "web")
        practice.make_clean_project(self.project / "clean")
        names = ["ml", "web", "clean"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), ThreadPoolExecutor() as pool:
            codes = list(pool.map(lambda name: scan.main(["scan", str(self.project / name)]), names))
        self.assertEqual(codes, [0, 0, 0])

        everything = output.getvalue()
        found = {}
        for name in names:
            for file in (self.project / name / ".survol").iterdir():
                everything += file.read_text(encoding="utf-8")
            saved = json.loads((self.project / name / ".survol/findings.json").read_text(encoding="utf-8"))
            found[name] = {(f["kind"], f["path"], f["package"] or f["line"]): f for f in saved["findings"]}
            self.assertEqual([line for line in saved["not_checked"] if not line.startswith("GitHub")], [])

        planted = {
            "ml": {("secret", "config.py", 1), ("dependency", "requirements.txt", "requests"), ("code", "app.py", 11),
                   ("code", "train.py", 4), ("code", "train.py", 5), ("code", "explore.ipynb", 2)},
            "web": {("secret", "deploy.js", 1), ("dependency", "package-lock.json", "lodash"),
                    ("code", "server.js", 6), ("hygiene", ".env", 1)},
        }
        for name, problems in planted.items():
            self.assertLessEqual(problems, set(found[name]), name)
        self.assertFalse(found["web"]["secret", "deploy.js", 1]["in_files"])
        self.assertEqual([f for f in found["clean"].values() if f["tier"] == "urgent"], [])
        for secret in (key, old_key):
            self.assertNotIn(secret, everything)


if __name__ == "__main__":
    unittest.main()
