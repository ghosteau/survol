import os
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


class ProjectFilesTest(support.ProjectTest):
    def listed(self, *more):
        return sorted(files.relative(file, self.project) for file in files.project_files(self.project, *more))

    @unittest.skipIf(os.name == "nt", "Windows has no such files")
    def test_only_regular_files_are_listed(self):
        """Opening a pipe waits for ever, and a socket can't be opened at all."""
        self.write("a.txt", "x")
        os.mkfifo(self.project / "pipe")
        self.assertEqual(self.listed(), ["a.txt"])

    def test_links_are_not_followed_but_are_named(self):
        self.write("folder/a.txt", "x")
        try:
            (self.project / "b.txt").symlink_to(self.project / "folder" / "a.txt")
            (self.project / "again").symlink_to(self.project / "folder", target_is_directory=True)
        except OSError:
            self.skipTest("this computer doesn't allow links")
        links = []
        self.assertEqual(self.listed(None, links), ["folder/a.txt"])
        self.assertEqual(sorted(link.name for link in links), ["again", "b.txt"])


class ReplaceTest(support.ProjectTest):
    def test_nothing_is_left_behind(self):
        file = self.write("a.txt", "old")
        files.replace(file, b"new")
        self.assertEqual(file.read_bytes(), b"new")
        self.assertEqual([each.name for each in self.project.iterdir()], ["a.txt"])


if __name__ == "__main__":
    unittest.main()
