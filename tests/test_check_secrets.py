import json
import unittest
from unittest import mock

import support
import check_secrets
import tools
from findings import Finding, merge, save
from tools import ToolResult


def sighting(path, fingerprint="f1", line=1, value="REDACTED", rule="github-pat",
             commit="0123456789abcdef0123456789abcdef01234567", date="2026-01-02"):
    """One entry the way betterleaks 2.0.3 writes it."""
    return {
        "rule_id": rule,
        "description": "Uncovered a GitHub Personal Access Token.",
        "confidence": "high",
        "match": {"full": value, "value": value, "entropy": 4.7, "fingerprint": fingerprint},
        "attributes": {"git.author_email": "someone@example.com", "git.message": f"add {value}",
                       "git.sha": commit, "git.date": f"{date}T10:00:00Z"},
        "location": {"path": path, "start_line": line, "end_line": line, "start_column": 1, "end_column": 40},
    }


class CheckSecretsTest(support.ProjectTest):
    folder_name = "projet été"

    def setUp(self):
        super().setUp()
        self.write("config.py", "x")
        self.write(".gitignore", ".env\n")
        self.write(".env", "x")
        self.commit_all()

    def check(self, files=(), history=(), state="complete", code=None, status="ok", stderr=""):
        self.commands = []

        def run(args, project, timeout=300):
            if args[0] != "betterleaks":
                return tools.run_tool(args, project, timeout)
            self.commands.append(args)
            entries = list(files if args[1] == "fs" else history)
            report = {"schema_version": "1", "findings": entries, "scan": {"state": state}}
            exit_code = code if code is not None else (1 if entries else 0)
            return ToolResult(status, exit_code, json.dumps(report), stderr)

        with mock.patch.object(check_secrets, "run_tool", run):
            result = check_secrets.check_secrets(self.project)
        result.findings = merge(result.findings)
        return result

    def test_secret_in_file_and_history_is_one_finding(self):
        [finding] = self.check(files=[sighting("./config.py", line=3)], history=[sighting("config.py")]).findings
        self.assertEqual((finding.kind, finding.tier, finding.path, finding.line), ("secret", "urgent", "config.py", 3))
        self.assertTrue(finding.in_history)

    def test_secret_only_in_history(self):
        [finding] = self.check(history=[sighting("old.py")]).findings
        self.assertEqual((finding.tier, finding.path, finding.in_history), ("urgent", "old.py", True))

    def test_secret_only_in_a_file(self):
        [finding] = self.check(files=[sighting("./config.py")]).findings
        self.assertFalse(finding.in_history)

    def test_ignored_env_file_is_low(self):
        [finding] = self.check(files=[sighting("./.env")]).findings
        self.assertEqual((finding.kind, finding.tier, finding.path), ("hygiene", "low", ".env"))

    def test_ignored_env_file_that_was_once_committed_is_urgent(self):
        [finding] = self.check(files=[sighting("./.env")], history=[sighting(".env")]).findings
        self.assertEqual((finding.kind, finding.tier), ("secret", "urgent"))
        self.assertEqual((finding.in_files, finding.ignored_places), (False, [".env:1"]))

    def test_same_key_in_ignored_and_tracked_file_is_urgent(self):
        [finding] = self.check(files=[sighting("./.env", line=6), sighting("./config.py")]).findings
        self.assertEqual((finding.tier, finding.path, finding.other_places), ("urgent", "config.py", []))
        self.assertEqual(finding.ignored_places, [".env:6"])

    def test_committed_secret_that_an_ignored_file_still_uses_is_placed_in_the_history(self):
        old = sighting("src/app.properties", line=4, commit="1a2b3c4" + "0" * 33)
        [finding] = self.check(files=[sighting("./.env", line=6)], history=[old]).findings
        self.assertEqual((finding.path, finding.line, finding.in_files), ("src/app.properties", 4, False))
        self.assertEqual(finding.history,
                         [{"path": "src/app.properties", "line": 4, "commit": "1a2b3c4", "date": "2026-01-02"}])
        self.assertEqual(finding.ignored_places, [".env:6"])

    def test_copy_in_an_ignored_folder_is_neither_the_place_nor_a_use(self):
        self.write(".gitignore", ".env\nbuild/\n")
        self.write("build/copy/config.py", "x")
        [finding] = self.check(files=[sighting("./build/copy/config.py", line=9), sighting("./config.py")]).findings
        self.assertEqual((finding.path, finding.line), ("config.py", 1))
        self.assertEqual((finding.other_places, finding.ignored_places), ([], []))

    def test_history_shows_the_oldest_commit_of_each_file(self):
        history = [sighting("old.py", commit="b" * 40, date="2026-07-01"),
                   sighting("old.py", commit="a" * 40, date="2026-06-01"), sighting("older.py", date="2026-05-01")]
        [finding] = self.check(history=history).findings
        self.assertEqual([(h["path"], h["date"]) for h in finding.history],
                         [("older.py", "2026-05-01"), ("old.py", "2026-06-01")])

    def test_shown_place_is_the_one_that_matters_most(self):
        files = [sighting("./docs/setup.md"), sighting("./src/settings.py"), sighting("./tests/test_login.py")]
        [finding] = self.check(files=files).findings
        self.assertEqual(finding.path, "src/settings.py")
        self.assertEqual(finding.other_places, ["docs/setup.md", "tests/test_login.py"])

    def test_secrets_in_one_ignored_file_are_one_finding(self):
        self.write(".gitignore", ".env\nlogs/\ntarget/\n")
        log = [sighting("./logs/app.log", f"id-{n}", line=n + 1) for n in range(500)]
        jar = [sighting(f"./target/app.jar!lib/{n}.jar!a.properties", f"jar-{n}") for n in range(3)]
        findings = {f.path: f for f in self.check(files=[*log, *log[:9], *jar, sighting("./.env")]).findings}
        self.assertEqual(set(findings), {"logs/app.log", "target/app.jar", ".env"})
        self.assertEqual({f.kind for f in findings.values()}, {"hygiene"})
        self.assertIn("500 possible secrets in logs/app.log", findings["logs/app.log"].title)
        self.assertIn("3 possible secrets", findings["target/app.jar"].title)
        self.assertIn("committed", findings[".env"].reason)

    def test_unread_history_proves_nothing_about_an_ignored_file(self):
        [finding] = self.check(files=[sighting("./.env")], state="incomplete", code=2).findings
        self.assertEqual((finding.kind, finding.reason), ("hygiene", ""))

    def test_git_storage_and_installed_packages_are_left_out(self):
        paths = ["./.git/objects/34/88", "./web/node_modules/a/test.js", "./.survol/report.md"]
        self.assertEqual(self.check(files=[sighting(p, p) for p in paths]).findings, [])

    def test_incomplete_scan_is_not_checked_but_keeps_findings(self):
        result = self.check(files=[sighting("./config.py")], state="incomplete", code=2)
        self.assertEqual(len(result.findings), 1)
        self.assertFalse(result.complete)
        self.assertTrue(result.not_checked)

    def test_missing_scanner_is_one_line(self):
        result = self.check(status="missing")
        self.assertEqual(result.not_checked, ["Secrets: betterleaks isn't installed"])
        self.assertFalse(result.complete)

    def test_live_key_checks_are_switched_off(self):
        self.check()
        self.assertEqual(len(self.commands), 2)
        for command in self.commands:
            self.assertLessEqual({"--redact", "--analyze=false", "--validate=false"}, set(command))

    def test_allow_comments_are_not_obeyed(self):
        self.check()
        self.assertTrue(all("--no-allow-signatures" in command for command in self.commands))

    def test_only_a_full_scan_proves_that_a_secret_is_gone(self):
        self.assertEqual(self.check().checked, {"betterleaks"})
        self.assertEqual(self.check(state="incomplete", code=2).checked, set())

    def test_repository_that_git_cant_read_is_not_checked(self):
        def run(args, project, timeout=300):
            if args[0] == "git":
                return ToolResult("ok", 128, "", "fatal: detected dubious ownership")
            return ToolResult("ok", 0, json.dumps({"findings": [], "scan": {"state": "complete"}}), "")

        with mock.patch.object(check_secrets, "run_tool", run):
            result = check_secrets.check_secrets(self.project)
        self.assertEqual((result.complete, result.checked), (False, set()))
        self.assertIn("git couldn't read", result.not_checked[0])

    def test_secret_value_is_in_no_output(self):
        value = support.fake_key()
        result = self.check(files=[sighting("./config.py", value=value)], state="incomplete", code=2,
                            stderr=f"could not read {value}")
        save(self.project, result.findings, result.not_checked)
        saved = (self.project / ".survol/findings.json").read_text(encoding="utf-8")
        self.assertNotIn(value, saved + repr(result))
        self.assertNotIn("someone@example.com", saved)

    def test_shallow_copy_says_older_history_is_missing(self):
        self.write("config.py", "y")
        self.commit_all()
        original = self.project
        self.project = self.outside / "shallow copy"
        self.project.mkdir()
        self.git("clone", "-q", "--depth", "1", original.as_uri(), ".")
        result = self.check()
        self.assertIn("older git history", result.not_checked[0])
        self.assertEqual(result.checked, set(), "the secret could still be in the older history")

    def test_one_path_that_git_refuses_doesnt_hide_the_others(self):
        """git gives no answer at all for a list with one file of another repository in it."""
        self.write("sub/x.js", "x")
        self.git("init", "-q", "sub")
        self.git("-C", "sub", "add", "-A")
        self.git("-C", "sub", "commit", "-q", "-m", "test")
        self.git("add", "sub")
        paths = ["sub/x.js", "config.py", ".env", "a.py", "b.py"]
        self.assertEqual(check_secrets.ignored_paths(self.project, paths), {".env"})

    def places_now(self, wanted, entries, state="complete", status="ok"):
        def run(args, project, timeout=300):
            self.assertEqual(args[:2], ["betterleaks", "fs"], "the history doesn't matter here")
            report = {"findings": entries, "scan": {"state": state}}
            return ToolResult(status, 1 if entries else 0, json.dumps(report), "")

        with mock.patch.object(check_secrets, "run_tool", run):
            return check_secrets.places_in_files(self.project, wanted)

    def test_places_of_one_secret_now(self):
        [wanted] = merge([Finding(kind="secret", title="t", tool="betterleaks", rule="r", key="f1", severity="high")])
        entries = [sighting("app.jar!a.properties", line=5), sighting(".env", line=2), sighting(".env", line=2),
                   sighting("other.py", "f2"), sighting(".survol/undo/a.py")]
        self.assertEqual(self.places_now(wanted, entries), ([".env:2", "app.jar!a.properties:5"], None))
        self.assertEqual(self.places_now(wanted, []), ([], None))

    def test_places_when_the_scanner_couldnt_look(self):
        [wanted] = merge([Finding(kind="secret", title="t", tool="betterleaks", rule="r", key="f1", severity="high")])
        self.assertIn("isn't installed", self.places_now(wanted, [], status="missing")[1])
        self.assertIn("couldn't finish", self.places_now(wanted, [], state="partial")[1])


class WithoutGitTest(support.ProjectTest):
    def test_folder_without_git_reports_history_not_checked(self):
        calls = []

        def run(args, project, timeout=300):
            calls.append(args[:2])
            if args[0] != "betterleaks":
                return tools.run_tool(args, project, timeout)
            return ToolResult("ok", 0, json.dumps({"findings": [], "scan": {"state": "complete"}}), "")

        with mock.patch.object(check_secrets, "run_tool", run):
            result = check_secrets.check_secrets(self.project)
        self.assertEqual(result.not_checked, ["Secrets in git history: this folder isn't a git repository"])
        self.assertNotIn(["betterleaks", "git"], calls)


if __name__ == "__main__":
    unittest.main()
