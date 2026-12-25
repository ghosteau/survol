import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

import support
import scan
import tools
from findings import CheckResult, Finding, brought_in_by


def risky(line="eval(x)", rule="x.eval", path="app.py", severity="ERROR", **more):
    return Finding(kind="code", title="Risky thing", tool="semgrep", rule=rule, key=f"{line}#1",
                   severity=severity, path=path, line=1, **more)


def package(holes=("CVE-1",), path="requirements.txt"):
    return Finding(kind="dependency", title="", tool="osv-scanner", rule="vulnerable-package", key="requests",
                   severity="9.8", path=path, package="requests", version="2.0",
                   vulnerabilities=[{"ids": [i], "summary": "", "severity": "9.8", "fixed_version": "3"} for i in holes])


def leak(in_history=False):
    return Finding(kind="secret", title="Leaked secret (github-pat)", tool="betterleaks", rule="github-pat",
                   key="f1", severity="high", path="config.py", line=1, in_history=in_history,
                   in_files=not in_history)


class ScanTest(support.ProjectTest):
    folder_name = "projet été"

    def run_scan(self, *arguments, code=(), dependencies=(), secrets=(), github=(), **results):
        """Run the command with stand-in checks that find the given things."""
        def stand_in(found, name):
            return lambda project: results.get(name) or CheckResult(findings=[Finding(**vars(f)) for f in found])

        checks = {"osv-scanner": ("Dependencies", stand_in(dependencies, "dependencies_result")),
                  "betterleaks": ("Secrets", stand_in(secrets, "secrets_result")),
                  "semgrep": ("Risky code", stand_in(code, "code_result")),
                  "GitHub": ("GitHub alerts", stand_in(github, "github_result"))}
        output = io.StringIO()
        with mock.patch.dict(scan.CHECKS, checks), contextlib.redirect_stdout(output):
            exit_code = scan.main([arguments[0], str(self.project), *arguments[1:]])
        return exit_code, output.getvalue()

    def saved(self):
        content = json.loads((self.project / ".survol/findings.json").read_text(encoding="utf-8"))
        return {f["id"]: f for f in content["findings"]}

    def only_id(self):
        [identifier] = self.saved()
        return identifier

    def rank(self, *entries, **found):
        file = self.write(".survol/ranking.json", json.dumps(list(entries)))
        return self.run_scan("rank", str(file), **found)

    # scan

    def test_missing_scanner_appears_in_not_checked(self):
        self.write("app.py", "x = 1\n")
        self.write("requirements.txt", "requests==2.0\n")
        output = io.StringIO()
        with mock.patch.object(tools, "find_tool", return_value=None), contextlib.redirect_stdout(output):
            exit_code = scan.main(["scan", str(self.project)])
        self.assertEqual(exit_code, 2)
        for name in ("osv-scanner", "betterleaks", "semgrep", "gh"):
            self.assertIn(f"{name} isn't installed", output.getvalue())

    def test_scan_prints_every_finding(self):
        exit_code, output = self.run_scan("scan", code=[risky()], secrets=[leak()], dependencies=[package()])
        self.assertEqual(exit_code, 0)
        self.assertEqual(len(self.saved()), 3)
        self.assertTrue(all(identifier in output for identifier in self.saved()))

    def test_check_that_breaks_is_not_checked_and_keeps_its_message_private(self):
        def broken(project):
            raise ValueError("token ghp_secret")

        output = io.StringIO()
        with mock.patch.dict(scan.CHECKS, {name: (name, broken) for name in scan.CHECKS}), \
                contextlib.redirect_stdout(output):
            self.assertEqual(scan.main(["scan", str(self.project)]), 2)
        self.assertNotIn("ghp_secret", output.getvalue())
        self.assertIn("ValueError", output.getvalue())

    def test_scan_from_a_subfolder_covers_the_whole_repository(self):
        self.write("api/app.py", "x = 1\n")
        self.commit_all()
        root, self.project = self.project, self.project / "api"
        self.run_scan("scan", code=[risky()])
        self.assertTrue((root / ".survol/findings.json").is_file())
        self.assertFalse((root / "api/.survol").exists())

    def test_facts_are_shown(self):
        _, output = self.run_scan("scan", github_result=CheckResult(facts=["The GitHub repository is public"]))
        self.assertIn("The GitHub repository is public", output)

    def test_project_folder_with_space_and_accent(self):
        environment = {**os.environ, "PATH": "", "PYTHONIOENCODING": "", "PYTHONUTF8": "0"}
        self.write("modèle.py", "x = 1\n")
        script = support.ROOT / "skills/recommend/scripts/scan.py"
        done = subprocess.run([sys.executable, str(script), "scan", str(self.project)],
                              capture_output=True, env=environment)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("projet été", done.stdout.decode("utf-8"))

    def test_folder_that_does_not_exist_is_refused(self):
        self.project = self.project / "nowhere"
        self.assertEqual(self.run_scan("scan")[0], 2)

    def test_scan_says_where_the_ranking_goes(self):
        self.write("api/app.py", "x = 1\n")
        self.commit_all()
        root, self.project = self.project, self.project / "api"
        _, output = self.run_scan("scan", code=[risky()])
        self.assertIn(str(root / ".survol" / "ranking.json"), output)

    def test_results_committed_to_git_are_explained_right_away(self):
        self.write(".survol/findings.json", "{}")
        self.commit_all()
        _, output = self.run_scan("scan", code=[risky()])
        self.assertIn("can't be ranked", output)
        self.assertIn("committed to git", output)
        self.assertIn("committed to git", self.rank()[1])

    def test_git_settings_cant_move_the_scan(self):
        self.write("app.py", "x = 1\n")
        self.commit_all()
        elsewhere = self.outside / "elsewhere"
        elsewhere.mkdir()
        self.git("config", "core.worktree", str(elsewhere))
        self.run_scan("scan", code=[risky()])
        self.assertTrue((self.project / ".survol/findings.json").is_file())
        self.assertFalse((elsewhere / ".survol").exists())

    def test_names_that_arent_valid_text_dont_stop_the_scan(self):
        odd = "caf\udce9.py"
        result = CheckResult(findings=[risky(path=odd)], not_checked=[f"Risky code in {odd}: broken"])
        self.assertEqual(self.run_scan("scan", code_result=result)[0], 0)
        self.assertEqual(self.rank({"id": self.only_id(), "tier": "low", "reason": "r"})[0], 0)

    def test_fix_that_leaves_a_hole_open_is_not_called_a_fix(self):
        found = package(["CVE-1", "CVE-2"])
        found.fixed_version = "3"
        _, output = self.run_scan("scan", dependencies=[found])
        self.assertIn('"fixed_in": "3"', output)
        found.vulnerabilities[1]["fixed_version"] = ""
        _, output = self.run_scan("scan", dependencies=[found])
        self.assertNotIn('"fixed_in"', output)
        self.assertIn('"partly_fixed_in": "3"', output)

    # rank

    def test_rank_refuses_lower_tier_without_reason(self):
        self.run_scan("scan", code=[risky()])
        exit_code, output = self.rank({"id": self.only_id(), "tier": "low", "reason": " "})
        self.assertEqual(exit_code, 2)
        self.assertIn("reason", output)
        self.assertEqual(self.saved()[self.only_id()]["tier"], "urgent")

    def test_rank_refuses_what_it_does_not_know(self):
        self.run_scan("scan", code=[risky()])
        for entry in ({"id": "SV-000000", "tier": "low", "reason": "r"},
                      {"id": self.only_id(), "tier": "fine", "reason": "r"}, {"tier": "low"}, "low"):
            with self.subTest(entry=entry):
                self.assertEqual(self.rank(entry)[0], 2)
        self.write("broken.json", "[")
        self.assertEqual(self.run_scan("rank", str(self.project / "broken.json"))[0], 2)

    def test_rank_cannot_lose_a_finding(self):
        self.run_scan("scan", code=[risky()], secrets=[leak()])
        code = next(i for i, f in self.saved().items() if f["kind"] == "code")
        exit_code, output = self.rank({"id": code, "tier": "low", "reason": "Test code"})
        self.assertEqual(exit_code, 0)
        self.assertEqual(len(self.saved()), 2)
        self.assertTrue(all(identifier in output for identifier in self.saved()))
        self.assertIn("1 finding wasn't ranked", output)

    def test_plain_title_is_shown_and_the_scanners_title_is_kept(self):
        self.run_scan("scan", code=[risky()])
        exit_code, output = self.rank(
            {"id": self.only_id(), "tier": "urgent", "reason": "No login", "title": "Visitors can run code | here"})
        self.assertEqual(exit_code, 0)
        self.assertIn("Visitors can run code \\| here, in app.py:1", output)
        self.assertNotIn("Risky thing", output)
        report = (self.project / ".survol/report.md").read_text(encoding="utf-8")
        self.assertIn("Visitors can run code", report)
        self.assertIn("Risky thing", report)

    def test_rank_keeps_the_order_it_is_given_within_a_tier(self):
        self.run_scan("scan", code=[risky(path="a.py"), risky(path="b.py"), risky(path="c.py"), risky(path="d.py")])
        ids = {f["path"]: i for i, f in self.saved().items()}
        self.rank({"id": ids["c.py"], "tier": "low", "reason": "r"}, {"id": ids["d.py"], "tier": "urgent", "reason": "r"},
                  {"id": ids["b.py"], "tier": "urgent", "reason": "r"})
        self.assertEqual([f["path"] for f in self.saved().values()], ["d.py", "b.py", "a.py", "c.py"])
        self.run_scan("set-tier", ids["a.py"], "low", "r")
        self.assertEqual([f["path"] for f in self.saved().values()], ["d.py", "b.py", "a.py", "c.py"])

    def test_rank_refuses_a_title_that_isnt_text(self):
        self.run_scan("scan", code=[risky()])
        self.assertEqual(self.rank({"id": self.only_id(), "tier": "low", "reason": "r", "title": 3})[0], 2)

    def test_rank_keeps_the_not_checked_lines(self):
        result = CheckResult(findings=[risky()], not_checked=["Java: no rules"])
        self.run_scan("scan", code_result=result)
        self.assertIn("Java: no rules", self.rank({"id": self.only_id(), "tier": "low", "reason": "r"})[1])

    def test_rank_without_a_scan_is_refused(self):
        exit_code, output = self.rank()
        self.assertEqual(exit_code, 2)
        self.assertIn("Run a scan first", output)

    # your own tiers

    def test_your_tier_survives_a_new_scan(self):
        self.run_scan("scan", code=[risky()])
        identifier = self.only_id()
        self.assertEqual(self.run_scan("set-tier", identifier.upper(), "mild", "We checked it")[0], 0)
        self.run_scan("scan", code=[risky()])
        self.assertEqual(self.saved()[identifier]["tier"], "mild")
        _, output = self.rank({"id": identifier, "tier": "low", "reason": "r"})
        self.assertEqual(self.saved()[identifier]["tier"], "mild")
        self.assertIn("your own tier", output)

    def test_your_tier_survives_a_scan_where_the_scanner_was_missing(self):
        self.run_scan("scan", code=[risky()])
        identifier = self.only_id()
        self.run_scan("set-tier", identifier, "low", "We checked it")
        self.run_scan("scan", code_result=CheckResult(complete=False, not_checked=["semgrep isn't installed"]))
        self.run_scan("scan", code=[risky()])
        self.assertEqual(self.saved()[identifier]["tier"], "low")

    def test_newer_vulnerabilities_are_flagged_beside_your_tier(self):
        self.run_scan("scan", dependencies=[package()])
        self.run_scan("set-tier", self.only_id(), "low", "We don't use that part")
        self.run_scan("scan", dependencies=[package()])
        self.assertNotIn("newer", self.saved()[self.only_id()]["reason"])
        self.run_scan("scan", dependencies=[package(["CVE-1", "CVE-2"])])
        self.assertIn("1 newer vulnerability", self.saved()[self.only_id()]["reason"])

    def test_set_tier_refuses_what_it_does_not_know(self):
        self.run_scan("scan", code=[risky()])
        self.assertEqual(self.run_scan("set-tier", "SV-000000", "low", "r")[0], 2)
        self.assertEqual(self.run_scan("set-tier", self.only_id(), "low", " ")[0], 2)

    # recheck

    def test_recheck_says_gone_or_still_there(self):
        self.run_scan("scan", code=[risky()])
        identifier = self.only_id()
        self.assertEqual(self.run_scan("recheck", identifier, code=[risky()])[0], 1)
        exit_code, output = self.run_scan("recheck", identifier, code_result=CheckResult(checked={"app.py"}))
        self.assertEqual(exit_code, 0)
        self.assertIn("gone", output.lower())
        self.assertEqual(self.saved(), {})

    def test_recheck_runs_only_the_check_behind_the_finding(self):
        self.run_scan("scan", code=[risky()])

        def must_not_run(project):
            raise AssertionError

        checks = {name: (name, must_not_run) for name in scan.CHECKS}
        checks["semgrep"] = ("Risky code", lambda project: CheckResult(findings=[risky()]))
        with mock.patch.dict(scan.CHECKS, checks), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scan.main(["recheck", str(self.project), self.only_id()]), 1)

    def test_recheck_with_missing_scanner_is_not_gone(self):
        self.run_scan("scan", code=[risky()])
        identifier = self.only_id()
        self.write("app.py", "eval(x)")
        for result in (CheckResult(complete=False, not_checked=["Risky code: semgrep isn't installed"]),
                       CheckResult(checked={"other.py"}, not_checked=["Risky code in app.py: broken"]),
                       CheckResult()):
            with self.subTest(result=result):
                exit_code, output = self.run_scan("recheck", identifier, code_result=result)
                self.assertEqual(exit_code, 2)
                self.assertNotIn("gone", output.lower())
                self.assertIn(identifier, self.saved())

    def test_changed_line_with_the_same_problem_is_not_gone(self):
        self.run_scan("scan", code=[risky()])
        exit_code, output = self.run_scan("recheck", self.only_id(), code=[risky("eval(y)")])
        self.assertEqual(exit_code, 1)
        self.assertIn("app.py", output)

    def test_same_weakness_under_another_rule_is_not_gone(self):
        self.run_scan("scan", code=[risky(weakness="CWE-95")])
        changed = risky("eval(y)", rule="x.other-eval", weakness="CWE-95")
        self.assertEqual(self.run_scan("recheck", self.only_id(), code=[changed])[0], 1)

    def test_known_finding_elsewhere_does_not_block_gone(self):
        other = risky("eval(z)", path="b.py")
        self.run_scan("scan", code=[risky(), other])
        first = next(i for i, f in self.saved().items() if f["path"] == "app.py")
        result = CheckResult(findings=[other], checked={"app.py", "b.py"})
        self.assertEqual(self.run_scan("recheck", first, code_result=result)[0], 0)

    def test_other_new_problems_are_mentioned(self):
        self.run_scan("scan", dependencies=[package()])
        new = Finding(**{**vars(package()), "package": "urllib3"})
        result = CheckResult(findings=[new], checked={"requirements.txt"}, not_checked=["Dependencies in b.txt: loose"])
        exit_code, output = self.run_scan("recheck", self.only_id(), dependencies_result=result)
        self.assertEqual(exit_code, 0)
        self.assertIn("urllib3", output)
        self.assertIn("b.txt", output, "what this check skipped belongs beside the word gone")

    def test_file_that_was_deleted_is_not_gone(self):
        self.run_scan("scan", code=[risky()])
        exit_code, output = self.run_scan("recheck", self.only_id(), code_result=CheckResult(checked={"b.py"}))
        self.assertEqual(exit_code, 2)
        self.assertIn("app.py isn't there any more", output)

    def test_package_still_installed_is_not_gone(self):
        self.write(".venv/Lib/site-packages/requests-2.0.dist-info/METADATA",
                   "Metadata-Version: 2.1\nName: requests\nVersion: 2.0\n")
        found = package()
        found.environment = ".venv/Lib/site-packages"
        self.run_scan("scan", dependencies=[found])
        result = CheckResult(checked={"requirements.txt"})
        exit_code, output = self.run_scan("recheck", self.only_id(), dependencies_result=result)
        self.assertEqual(exit_code, 1)
        self.assertIn("still installed", output)

    def test_package_brought_in_by_another_needs_its_own_proof(self):
        found = package()
        found.indirect = True
        self.run_scan("scan", dependencies=[found])
        result = CheckResult(checked={"requirements.txt"})
        self.assertEqual(self.run_scan("recheck", self.only_id(), dependencies_result=result)[0], 2)
        result.checked.add(brought_in_by("requirements.txt"))
        self.assertEqual(self.run_scan("recheck", self.only_id(), dependencies_result=result)[0], 0)

    def test_leaked_secret_that_moved_out_of_an_ignored_file_is_not_gone(self):
        kept = Finding(kind="hygiene", title="Secret in .env, a file that git ignores", tool="betterleaks",
                       rule="secret-in-ignored-file", key="f1", severity="high", path=".env", line=1)
        self.run_scan("scan", secrets=[kept])
        now = leak()
        now.path = ".env"
        result = CheckResult(findings=[now], checked={"betterleaks"})
        self.assertEqual(self.run_scan("recheck", self.only_id(), secrets_result=result)[0], 1)

    def test_closed_github_alert_is_gone_even_if_other_alerts_are_off(self):
        alert = package()
        alert.tool = "GitHub Dependabot"
        self.run_scan("scan", github=[alert])
        off = CheckResult(complete=False, not_checked=["GitHub code scanning alerts: off or not available"])
        self.assertEqual(self.run_scan("recheck", self.only_id(), github_result=off)[0], 2)
        off.checked.add("GitHub Dependabot")
        exit_code, output = self.run_scan("recheck", self.only_id(), github_result=off)
        self.assertEqual(exit_code, 0)
        self.assertIn("dismissed", output)

    def test_secret_left_in_git_history_is_not_gone(self):
        self.run_scan("scan", secrets=[leak(), leak(in_history=True)])
        exit_code, output = self.run_scan("recheck", self.only_id(), secrets=[leak(in_history=True)])
        self.assertEqual(exit_code, 1)
        self.assertIn("git history", output)

    def test_recheck_of_an_unknown_id_could_not_check(self):
        self.run_scan("scan", code=[risky()])
        self.assertEqual(self.run_scan("recheck", "SV-000000")[0], 2)


if __name__ == "__main__":
    unittest.main()
