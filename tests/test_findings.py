import json
import os
import unittest
from unittest import mock

import support
import findings
from tools import ToolResult
from findings import (
    Finding,
    ResultsFolderError,
    finding_id,
    load,
    merge,
    save,
    starting_tier,
)


def code(**changes):
    values = dict(kind="code", title="Shell command", tool="semgrep", rule="shell-true",
                  key="call(cmd, shell=True)#1", severity="ERROR", path="src/run.py", line=9)
    return Finding(**{**values, **changes})


def package(name="requests", ids=("CVE-2018-18074",), severity="7.5", **changes):
    hole = {"ids": list(ids), "summary": "Leaks a password", "severity": severity, "fixed_version": "2.20.0"}
    values = dict(kind="dependency", title=name, tool="osv-scanner", rule="vulnerable-package", key=name,
                  severity=severity, path="requirements.txt", package=name, version="2.19.1",
                  fixed_version="2.20.0", vulnerabilities=[hole])
    return Finding(**{**values, **changes})


def secret(**changes):
    values = dict(kind="secret", title="Leaked secret", tool="betterleaks", rule="github-pat",
                  key="fingerprint-1", severity="high", path="config.py", line=1)
    return Finding(**{**values, **changes})


class FindingIdTest(unittest.TestCase):
    def test_id_has_the_documented_shape(self):
        self.assertRegex(finding_id(code()), r"^SV-[0-9a-f]{6}$")

    def test_id_ignores_line_number(self):
        self.assertEqual(finding_id(code(line=9)), finding_id(code(line=42)))

    def test_id_is_the_same_for_backslash_and_slash_paths(self):
        self.assertEqual(finding_id(code(path="src\\run.py")), finding_id(code(path="src/run.py")))

    def test_different_problems_get_different_ids(self):
        ids = {finding_id(f) for f in (code(), code(rule="eval"), code(path="b.py"), code(key="x#1"))}
        self.assertEqual(len(ids), 4)

    def test_a_moved_secret_keeps_its_id(self):
        self.assertEqual(finding_id(secret()), finding_id(secret(path="settings.py", line=7, rule="generic")))


class StartingTierTest(unittest.TestCase):
    def test_starting_tiers(self):
        cases = {
            "urgent": ["CRITICAL", "high", "ERROR", "7.0", "9.8", "malicious"],
            "mild": ["medium", "MODERATE", "WARNING", "4.0", "6.9", "", "something new"],
            "low": ["low", "INFO", "3.9", "0.0"],
        }
        for tier, severities in cases.items():
            for severity in severities:
                with self.subTest(severity=severity):
                    self.assertEqual(starting_tier("code", severity), tier)

    def test_a_secret_is_always_urgent(self):
        self.assertEqual(starting_tier("secret", "low"), "urgent")

    def test_hygiene_is_always_low(self):
        self.assertEqual(starting_tier("hygiene", "high"), "low")


class MergeTest(unittest.TestCase):
    def test_fills_in_id_and_tiers(self):
        [finding] = merge([code()])
        self.assertEqual((finding.start_tier, finding.tier), ("urgent", "urgent"))
        self.assertTrue(finding.id)

    def test_joins_the_same_package_from_two_tools(self):
        osv = package(ids=["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"], severity="6.1")
        github = package(name="Requests", ids=["GHSA-x84v-xcm2-53pg"], severity="high", tool="GitHub")
        [finding] = merge([osv, github])
        self.assertEqual(len(finding.vulnerabilities), 1)
        self.assertEqual(finding.vulnerabilities[0]["ids"], ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"])
        self.assertEqual(finding.tool, "osv-scanner, GitHub")
        self.assertEqual(finding.start_tier, "urgent")

    def test_joining_keeps_every_vulnerability(self):
        [finding] = merge([package(ids=["CVE-1"]), package(ids=["CVE-2"], tool="GitHub")])
        self.assertEqual([v["ids"] for v in finding.vulnerabilities], [["CVE-1"], ["CVE-2"]])

    def test_joining_keeps_the_version_that_fixes_everything(self):
        [finding] = merge([package(ids=["CVE-1"], fixed_version="2.9.0"),
                           package(ids=["CVE-2"], fixed_version="2.10.0")])
        self.assertEqual(finding.fixed_version, "2.10.0")

    def test_every_version_of_a_package_is_shown(self):
        [finding] = merge([package(version="3.10.1"), package(version="4.17.20"), package(version="3.10.1")])
        self.assertEqual(finding.version, "3.10.1, 4.17.20")

    def test_findings_with_the_same_short_id_are_both_kept(self):
        seen = {}
        for number in range(200_000):
            finding = Finding(
                kind="code", title="t", tool="semgrep", rule="r", key=str(number), severity="ERROR", path="a.py")
            identifier = finding_id(finding)
            if identifier in seen:
                break
            seen[identifier] = finding
        else:
            self.fail("no clash found")
        found = merge([seen[identifier], finding])
        self.assertEqual(len({f.id for f in found}), 2)

    def test_title_without_a_known_version(self):
        [finding] = merge([package(version="")])
        self.assertEqual(finding.title, "requests has 1 known vulnerability")

    def test_keeps_packages_and_files_apart(self):
        findings = merge([package(), package(name="flask"), package(path="api/requirements.txt")])
        self.assertEqual(len(findings), 3)

    def test_same_secret_in_file_and_history_is_one_finding(self):
        [finding] = merge([secret(path="old.py", in_history=True, in_files=False), secret()])
        self.assertTrue(finding.in_history)
        self.assertTrue(finding.in_files)
        self.assertNotEqual(finding.path, "old.py")
        self.assertEqual(finding.path, "config.py")
        self.assertEqual(finding.other_places, ["old.py"])

    def test_most_urgent_comes_first(self):
        tiers = [f.tier for f in merge([code(severity="INFO"), secret(), code(rule="b", severity="WARNING")])]
        self.assertEqual(tiers, ["urgent", "mild", "low"])


class SavingTest(support.ProjectTest):
    folder_name = "mon projet été"

    def test_results_survive_saving(self):
        before = merge([code(path="données/modèle v2.py"), package()])
        save(self.project, before, ["risky code: semgrep isn't installed"])
        after, not_checked = load(self.project)
        self.assertEqual([f.path for f in after], [f.path for f in before])
        self.assertEqual(after[0].vulnerabilities, before[0].vulnerabilities)
        self.assertEqual(not_checked, ["risky code: semgrep isn't installed"])

    def test_nothing_saved_yet(self):
        self.assertIsNone(load(self.project))

    def test_damaged_results_count_as_none(self):
        self.write(".survol/findings.json", "{ not json")
        self.assertIsNone(load(self.project))

    def test_results_with_an_unknown_tier_count_as_none(self):
        findings = merge([code()])
        findings[0].tier = "banana"
        save(self.project, findings, [])
        self.assertIsNone(load(self.project))

    def test_key_is_never_saved(self):
        save(self.project, merge([secret(key="do-not-save-me")]), [])
        saved = "".join(p.read_text(encoding="utf-8") for p in (self.project / ".survol").iterdir())
        self.assertNotIn("do-not-save-me", saved)
        self.assertNotIn("key", json.loads((self.project / ".survol/findings.json").read_text("utf-8"))["findings"][0])

    def test_results_folder_is_ignored_by_git(self):
        self.write("a.txt", "a")
        self.commit_all()
        save(self.project, merge([code()]), [])
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_results_committed_to_the_project_are_not_trusted(self):
        planted = merge([code()])
        planted[0].tier, planted[0].tier_set_by = "low", "you"
        save(self.project, planted, [])
        (self.project / ".survol/.gitignore").unlink()
        self.commit_all()
        self.assertIsNone(load(self.project))

    def test_committed_results_are_spotted_whatever_their_capitals(self):
        self.write("a.py", "x")
        self.commit_all()
        blob = self.git("hash-object", "-w", "a.py").strip()
        self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},.Survol/choices.json")
        save(self.project, [], [])
        self.assertIsNone(load(self.project))

    def test_results_are_not_trusted_when_git_cant_answer(self):
        self.write("a.py", "x")
        self.commit_all()
        save(self.project, [], [])
        self.assertIsNotNone(load(self.project))
        for answer in (ToolResult("missing"), ToolResult("ok", 128, "", "fatal: detected dubious ownership")):
            with self.subTest(answer=answer), mock.patch.object(findings, "run_tool", return_value=answer):
                self.assertIsNone(load(self.project))

    def test_refuses_a_results_folder_that_leads_elsewhere(self):
        elsewhere = self.outside / "elsewhere"
        elsewhere.mkdir()
        try:
            os.symlink(elsewhere, self.project / ".survol", target_is_directory=True)
        except OSError:
            self.skipTest("this computer doesn't allow symbolic links")
        with self.assertRaises(ResultsFolderError):
            save(self.project, merge([code()]), [])
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_linked_results_file_is_replaced_not_followed(self):
        victim = self.outside / "important.txt"
        victim.write_text("keep me", encoding="utf-8")
        (self.project / ".survol").mkdir()
        try:
            os.symlink(victim, self.project / ".survol/findings.json")
        except OSError:
            self.skipTest("this computer doesn't allow symbolic links")
        save(self.project, merge([code()]), [])
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep me")


if __name__ == "__main__":
    unittest.main()
