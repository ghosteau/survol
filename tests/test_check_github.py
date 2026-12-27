import json
import unittest
from unittest import mock

import support
import check_github
from findings import Finding, merge
from tools import ToolResult


class CheckGithubTest(support.ProjectTest):
    def check(self, answers=None, link=None, visibility="PRIVATE"):
        """`answers` maps an alert type to its alerts, or to an exit code when GitHub refuses."""
        self.commands = []
        answers = answers or {}

        def gh(args, project, timeout=300):
            self.commands.append(args)
            if args[1] == "repo":
                return link or ToolResult("ok", 0, json.dumps(
                    {"nameWithOwner": "someone/project", "visibility": visibility}), "")
            kind = next(k for k in ("dependabot", "code-scanning", "secret-scanning") if k in args[2])
            answer = answers.get(kind, [])
            if isinstance(answer, int):
                return ToolResult("ok", answer, '{"message": "disabled"}', "gh: disabled (HTTP 403)")
            return ToolResult("ok", 0, "".join(json.dumps(alert) + "\n" for alert in answer), "")

        with mock.patch.object(check_github, "run_tool", gh):
            return check_github.check_github(self.project)

    def recorded(self, kind):
        return json.loads((support.RECORDED / "github.json").read_text(encoding="utf-8"))[kind]

    def test_reads_dependabot_alerts(self):
        findings = {f.package: f for f in merge(self.check({"dependabot": self.recorded("dependabot")}).findings)}
        self.assertEqual(set(findings), {"django", "ansible"})
        django = findings["django"]
        self.assertEqual((django.path, django.fixed_version, django.start_tier),
                         ("path/to/requirements.txt", "2.0.2", "urgent"))
        self.assertEqual(django.vulnerabilities[0]["ids"], ["CVE-2018-6188", "GHSA-rf4j-j272-fj86"])

    def test_dependabot_alert_joins_osv_finding(self):
        hole = {"ids": ["GHSA-rf4j-j272-fj86"], "summary": "", "severity": "6.0", "fixed_version": "2.0.2"}
        osv = Finding(kind="dependency", title="", tool="osv-scanner", rule="vulnerable-package", key="Django",
                      severity="6.0", path="path/to/requirements.txt", package="Django", version="2.0.0",
                      fixed_version="2.0.2", vulnerabilities=[hole])
        findings = merge([osv, *self.check({"dependabot": self.recorded("dependabot")}).findings])
        [django] = [f for f in findings if f.package == "Django"]
        self.assertEqual((django.version, len(django.vulnerabilities)), ("2.0.0", 1))

    def test_an_alert_without_a_fix(self):
        alert = self.recorded("dependabot")[0]
        alert["security_vulnerability"]["first_patched_version"] = None
        alert["security_advisory"]["cve_id"] = None
        [finding] = merge(self.check({"dependabot": [alert]}).findings)
        self.assertEqual((finding.fixed_version, finding.vulnerabilities[0]["ids"]), ("", ["GHSA-rf4j-j272-fj86"]))

    def test_reads_code_scanning_alerts(self):
        first = merge(self.check({"code-scanning": self.recorded("code-scanning")[:1]}).findings)[0]
        self.assertEqual((first.kind, first.path, first.line, first.start_tier),
                         ("code", "spec-main/api-session-spec.ts", 917, "urgent"))

    def test_secret_value_never_enters(self):
        self.check()
        [command] = [c for c in self.commands if "secret-scanning" in c[2]]
        wanted = command[command.index("--jq") + 1]
        self.assertNotIn(".secret,", wanted.replace(" ", ""))
        self.assertNotIn(".secret}", wanted.replace(" ", ""))
        self.assertTrue(wanted.startswith(".[] | {"), "every field must be named, so a new one can't slip in")

    def test_reads_secret_alerts(self):
        [finding] = merge(self.check(
            {"secret-scanning": [{"number": 2, "type": "Adafruit IO Key", "path": "a.py"}]}).findings)
        self.assertEqual((finding.kind, finding.tier, finding.path), ("secret", "urgent", "a.py"))

    def test_alerts_off_is_not_checked(self):
        result = self.check({"dependabot": 1, "secret-scanning": 1})
        self.assertEqual(result.not_checked, ["GitHub Dependabot alerts: off or not available",
                                              "GitHub secret scanning alerts: off or not available"])
        self.assertEqual(result.checked, {"GitHub code scanning"})

    def test_each_finding_names_its_kind_of_alert(self):
        [first, *_] = self.check({"code-scanning": self.recorded("code-scanning")}).findings
        self.assertEqual(first.tool, "GitHub code scanning")

    def test_signed_out_missing_or_unlinked_is_one_line(self):
        cases = {"isn't signed in": ToolResult("ok", 4), "isn't installed": ToolResult("missing"),
                 "isn't linked to GitHub": ToolResult("ok", 1, "", "no git remotes found")}
        for words, link in cases.items():
            with self.subTest(words=words):
                result = self.check(link=link)
                self.assertEqual(len(result.not_checked), 1)
                self.assertIn(words, result.not_checked[0])
                self.assertFalse(result.complete)

    def test_says_whether_strangers_can_read_the_code(self):
        self.assertIn("public", self.check(visibility="PUBLIC").facts[0])
        self.assertIn("private", self.check(visibility="PRIVATE").facts[0])


if __name__ == "__main__":
    unittest.main()
