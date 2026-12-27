import os
import unittest

import support
from suppressions import find_suppressions


class FindSuppressionsTest(support.ProjectTest):
    folder_name = "projet été"

    def test_files_that_still_hide_code_are_not_checked(self):
        for name in (".semgrepignore", "api/.SemgrepIgnore"):
            with self.subTest(name=name):
                file = self.write(name, "app.py\n")
                [line] = find_suppressions(self.project).not_checked
                self.assertIn(name, line)
                file.unlink()

    def test_what_survol_overrules_is_a_fact(self):
        self.write("été.py", "eval(x)  # nosemgrep\n")
        self.write("b.py", "KEY = 'x'  # betterleaks:allow\n")
        self.write("api/OSV-Scanner.toml", "")
        found = find_suppressions(self.project)
        self.assertEqual(found.not_checked, [])
        [fact] = found.facts
        for name in ("été.py", "b.py", "api/OSV-Scanner.toml"):
            self.assertIn(name, fact)

    def test_a_marker_file_alone_doesnt_hide_a_folder(self):
        self.write("src/pyvenv.cfg", "")
        self.write("src/app.py", "eval(x)  # nosemgrep\n")
        self.assertIn("src/app.py", find_suppressions(self.project).facts[0])

    def test_committed_environment_is_not_checked(self):
        self.write("src/pyvenv.cfg", "")
        self.write("src/Lib/site-packages/x.py", "")
        self.write(".venv/pyvenv.cfg", "")
        self.write(".venv/lib/python3.12/site-packages/x.py", "")
        self.write(".gitignore", ".venv/\n")
        self.commit_all()
        [line] = find_suppressions(self.project).not_checked
        self.assertIn("src", line)
        self.assertNotIn(".venv", line)

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs a folder that really can't be opened")
    def test_folder_that_cant_be_opened_is_not_checked(self):
        self.write("data/x.py", "x = 1\n")
        self.write("app.py", "eval(x)  # nosemgrep\n")
        folder = self.project / "data"
        folder.chmod(0)
        self.addCleanup(folder.chmod, 0o700)
        found = find_suppressions(self.project)
        [line] = found.not_checked
        self.assertIn("data", line)
        self.assertIn("app.py", found.facts[0])

    def test_ordinary_project_has_none(self):
        self.write("app.py", "x = 1\n")
        found = find_suppressions(self.project)
        self.assertEqual((found.not_checked, found.facts), ([], []))


if __name__ == "__main__":
    unittest.main()
