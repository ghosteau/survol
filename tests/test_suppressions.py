import unittest

import support
from suppressions import find_suppressions


class FindSuppressionsTest(support.ProjectTest):
    folder_name = "projet été"

    def test_project_ignore_files_are_named(self):
        self.write(".semgrepignore", "app.py\n")
        self.write("api/osv-scanner.toml", "")
        self.write(".betterleaksignore", "abc\n")
        [line] = find_suppressions(self.project)
        for name in (".semgrepignore", "api/osv-scanner.toml", ".betterleaksignore"):
            self.assertIn(name, line)

    def test_ignore_comments_are_named(self):
        self.write("été.py", "eval(x)  # nosemgrep\n")
        self.write("b.py", "KEY = 'x'  # betterleaks:allow\n")
        [line] = find_suppressions(self.project)
        self.assertIn("été.py", line)
        self.assertIn("b.py", line)

    def test_ordinary_project_has_none(self):
        self.write("app.py", "x = 1\n")
        self.assertEqual(find_suppressions(self.project), [])


if __name__ == "__main__":
    unittest.main()
