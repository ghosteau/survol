import hashlib
import itertools
import json
import os
import tracemalloc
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
    possible_values,
    rank_secrets,
    repeats_a_secret,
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
        old = {"path": "old.py", "line": 1, "commit": "abc1234", "date": "2026-01-02"}
        [finding] = merge([secret(path="old.py", in_history=True, in_files=False, history=[old]), secret()])
        self.assertTrue(finding.in_history)
        self.assertTrue(finding.in_files)
        self.assertEqual((finding.path, finding.other_places), ("config.py", []))
        self.assertEqual(finding.history, [old])

    def test_joined_secret_keeps_the_more_exact_rule(self):
        for pair in ([secret(rule="generic-api-key", title="Generic"), secret()],
                     [secret(), secret(rule="generic-api-key", title="Generic")]):
            [finding] = merge(pair)
            self.assertEqual((finding.rule, finding.title), ("github-pat", "Leaked secret"))

    def test_most_urgent_comes_first(self):
        tiers = [f.tier for f in merge([code(severity="INFO"), secret(), code(rule="b", severity="WARNING")])]
        self.assertEqual(tiers, ["urgent", "mild", "low"])

    def test_secret_that_is_still_used_comes_first(self):
        used = secret(key="2", path="z.yml", in_files=False, in_history=True, ignored_places=[".env:6"])
        self.assertEqual([f.path for f in merge([secret(path="a.py"), code(), used])][0], "z.yml")


class RankSecretsTest(unittest.TestCase):
    """Secrets are ranked by where they are, so that nobody has to read one to judge it."""

    old = {"path": "app.yml", "line": 1, "commit": "abc1234", "date": "2026-01-02"}

    def ranked(self, **changes):
        [finding] = merge([secret(**{"rule": "generic-password", **changes})])
        rank_secrets([finding])
        self.assertEqual((finding.start_tier, finding.tier_set_by), ("urgent", "scanner"))
        self.assertTrue(finding.reason)
        return finding

    def test_password_that_only_tests_hold_is_low(self):
        for path in ("src/test/java/com/x/UserService.java", "app/UserServiceTest.java", "app/HTTPTest.java",
                     "tests/test_login.py", "web/login.spec.ts", "scripts/smoke-test.sh",
                     ".github/workflows/e2e.yml", "fixtures/users.json", "tests/README.md"):
            with self.subTest(path=path):
                self.assertEqual(self.ranked(path=path).tier, "low")

    def test_password_in_an_example_or_documentation_is_mild(self):
        for path in (".env.example", "config.sample.yml", "README.md", "README", "docs/postman/api.json", "examples/app.py"):
            with self.subTest(path=path):
                self.assertEqual(self.ranked(path=path).tier, "mild")
        self.assertEqual(self.ranked(path="tests/a.py", other_places=["README.md"]).tier, "mild")

    def test_password_anywhere_else_is_urgent(self):
        for path in ("src/main/resources/application.properties", "config.py", "latest.py", "contest/app.py",
                     "docker-compose.yml", "src/attestation.py", "prod.env"):
            with self.subTest(path=path):
                self.assertEqual(self.ranked(path=path).tier, "urgent")

    def test_one_real_place_is_enough(self):
        self.assertEqual(self.ranked(path="README.md", other_places=["app.yml"]).tier, "urgent")
        self.assertEqual(self.ranked(path="README.md", in_history=True, history=[self.old]).tier, "urgent")

    def test_password_that_an_ignored_file_still_uses_is_urgent(self):
        finding = self.ranked(path="README.md", ignored_places=[".env:6"])
        self.assertEqual(finding.tier, "urgent")
        self.assertIn(".env:6 still uses it", finding.reason)
        self.assertIn("still in use", finding.plain_title)

    def test_long_list_of_files_that_use_it_is_cut(self):
        reason = self.ranked(path="a.py", ignored_places=[f"{n}.log:1" for n in range(500)]).reason
        self.assertIn("0.log:1, 1.log:1, 2.log:1 and 497 more still uses it", reason)

    def test_file_that_uses_it_on_many_lines_is_named_once(self):
        """A log can hold a key in a million lines."""
        found = [secret(key="1", path="a.py", in_files=False, in_history=True)]
        found += [secret(key="1", path="b.log", in_files=False, ignored_places=[f"b.log:{n}"]) for n in range(5, 9)]
        found.append(secret(key="1", path="c.log", in_files=False, ignored_places=["c.log:2"]))
        self.assertEqual(merge(found)[0].ignored_places, ["b.log:5", "c.log:2"])

    def test_key_with_a_providers_format_is_urgent(self):
        for rule in ("github-pat", "aws-access-token"):
            finding = self.ranked(path="tests/test_login.py", rule=rule)
            self.assertEqual(finding.tier, "urgent")
            self.assertIn(rule, finding.plain_title)

    def test_reason_says_when_git_keeps_it(self):
        self.assertIn("keeps every version", self.ranked(path="app.yml", in_history=True, history=[self.old]).reason)
        self.assertNotIn("keeps every version", self.ranked(path="app.yml").reason)

    def test_what_github_calls_it_is_kept(self):
        finding = self.ranked(rule="secret-scanning", tool="GitHub secret scanning", title="Leaked secret (Stripe)")
        self.assertEqual((finding.tier, finding.plain_title), ("urgent", ""))

    def test_other_kinds_are_not_touched(self):
        [finding] = merge([code(path="tests/a.py")])
        rank_secrets([finding])
        self.assertEqual((finding.tier, finding.reason), ("urgent", ""))


class RepeatedSecretTest(unittest.TestCase):
    def test_finds_a_secret_whatever_is_around_it(self):
        value = "Zk9x_Qw3r!Ty7uP"
        [leak] = merge([secret(key=hashlib.sha256(value.encode()).hexdigest())])
        for text in (value, f"password is {value}.", f'"{value}"', f"PASSWORD={value}", f"(`{value}`)",
                     f"user:{value}@host", f"it says '{value}', twice"):
            with self.subTest(text=text):
                self.assertTrue(repeats_a_secret(text, [code(), leak]))
        for text in ("app.py:4 holds it", value[:-1], "", "PASSWORD="):
            with self.subTest(text=text):
                self.assertFalse(repeats_a_secret(text, [code(), leak]))


class PossibleValuesTest(unittest.TestCase):
    def test_value_inside_escaped_quotes(self):
        self.assertIn("abc123", possible_values(r'"source": ["key = \"abc123\""]'))

    def test_value_in_the_middle_of_an_address(self):
        self.assertIn("abc123", possible_values("jdbc:x://db/shop?user=me&password=abc123&ssl=true"))

    def test_long_line_gives_few_wrong_candidates(self):
        """An ID is short, so among a million candidates one would fit by chance."""
        line = ",".join(f'"{n}"' for n in range(1000, 1400))
        self.assertLess(sum(1 for _ in itertools.islice(possible_values(line), 20_000)), 20_000)
        self.assertTrue(any(value == "1399" for value in itertools.islice(possible_values(line), 20_000)))

    def test_candidates_are_made_one_at_a_time(self):
        """All together they once took more memory than a computer has."""
        word = ",".join(map(chr, range(0x4E00, 0x4E00 + 250)))  # 250 different characters
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        self.assertGreater(sum(1 for _ in possible_values(word)), 30_000)
        self.assertLess(tracemalloc.get_traced_memory()[1], 1_000_000)

    def test_long_line_isnt_cut_into_a_list_of_words(self):
        for line in ("abcd " * 200_000, "'abcd" * 200_000):
            tracemalloc.start()
            self.assertEqual(next(value for value in possible_values(line) if len(value) < 5), "abcd")
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertLess(peak, 3_000_000)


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
