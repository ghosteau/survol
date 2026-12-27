import unittest
from unittest import mock

import support
import files


class ReadTextTest(support.ProjectTest):
    def test_huge_file_is_never_loaded(self):
        file = self.write("data.txt", "x" * 11)
        with mock.patch.object(files, "LARGEST_TEXT", 11):
            self.assertEqual(files.read_text(file), "x" * 11)
        with mock.patch.object(files, "LARGEST_TEXT", 10):
            self.assertEqual(files.read_text(file), "")

    def test_missing_file_has_no_text(self):
        self.assertEqual(files.read_text(self.project / "gone.txt"), "")


if __name__ == "__main__":
    unittest.main()
