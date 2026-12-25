"""Tests for scripts/check_skills.py. Each one builds a tiny repo and checks it."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_skills  # noqa: E402

GOOD_DESCRIPTION = "Explains a finding in plain language. Use when a warning is confusing."


class CheckSkillsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write_manifests()
        self.write("README.md", "# Survol\n")

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def write_manifests(self, plugin="0.0.1", marketplace="0.0.1"):
        self.write(
            ".claude-plugin/plugin.json",
            json.dumps({"name": "survol", "version": plugin}),
        )
        self.write(
            ".claude-plugin/marketplace.json",
            json.dumps({"plugins": [{"name": "survol", "version": marketplace}]}),
        )

    def add_skill(self, folder="vulgarize", name=None, description=GOOD_DESCRIPTION, body="Do it.\n"):
        name = folder if name is None else name
        self.write(
            f"skills/{folder}/SKILL.md",
            f"---\nname: {name}\ndescription: {description}\n---\n\n{body}",
        )
        self.write("README.md", f"[{folder}](skills/{folder}/SKILL.md)\n")

    def problems(self):
        return check_skills.find_problems(self.root)

    def assert_one_problem(self, *words):
        problems = self.problems()
        self.assertEqual(len(problems), 1, problems)
        for word in words:
            self.assertIn(word, problems[0])

    def test_good_repo_has_no_problems(self):
        self.add_skill()
        self.assertEqual(self.problems(), [])

    def test_repo_without_skills_is_fine(self):
        self.assertEqual(self.problems(), [])

    def test_quoted_description_may_contain_a_colon(self):
        self.add_skill(description='"Explains one thing: a finding."')
        self.assertEqual(self.problems(), [])

    def test_windows_line_endings_are_fine(self):
        self.add_skill()
        skill = self.root / "skills/vulgarize/SKILL.md"
        skill.write_bytes(skill.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual(self.problems(), [])

    def test_name_must_match_folder(self):
        self.add_skill(name="explain")
        self.assert_one_problem("skills/vulgarize/SKILL.md", "folder")

    def test_name_must_be_lowercase_with_hyphens(self):
        for name in ("Bad_Name", "-bad", "bad-", "bad--name", "a" * 65):
            with self.subTest(name=name):
                self.assertFalse(check_skills.is_valid_name(name))
        for name in ("patch", "server-audit", "a" * 64):
            with self.subTest(name=name):
                self.assertTrue(check_skills.is_valid_name(name))

    def test_invalid_name_is_reported(self):
        self.add_skill(folder="bad--name")
        self.assert_one_problem("bad--name", "lowercase")

    def test_description_is_required_and_at_most_1024_characters(self):
        self.add_skill(description="")
        self.assert_one_problem("description")
        self.add_skill(description="a" * 1025)
        self.assert_one_problem("1024")
        self.add_skill(description="a" * 1024)
        self.assertEqual(self.problems(), [])

    def test_unquoted_colon_in_description_is_reported(self):
        self.add_skill(description="Explains one thing: a finding.")
        self.assert_one_problem("quote")

    def test_missing_frontmatter_is_reported(self):
        self.add_skill()
        self.write("skills/vulgarize/SKILL.md", "Just text.\n")
        self.assert_one_problem("frontmatter")

    def test_skill_folder_without_skill_file_is_reported(self):
        self.write("skills/patch/notes.md", "Not finished.\n")
        self.assert_one_problem("skills/patch", "SKILL.md")

    def test_skill_file_must_stay_under_500_lines(self):
        self.add_skill(body="line\n" * 500)
        self.assert_one_problem("500")

    def test_skill_must_be_linked_from_readme(self):
        self.add_skill()
        self.write("README.md", "# Survol\n")
        self.assert_one_problem("README.md")

    def test_versions_in_both_manifests_must_match(self):
        self.write_manifests(plugin="0.1.0", marketplace="0.0.1")
        self.assert_one_problem("0.1.0", "0.0.1")


if __name__ == "__main__":
    unittest.main()
