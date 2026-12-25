import json
import unittest
from pathlib import Path
from unittest import mock

import support
import check_dependencies
from check_dependencies import installed_versions, is_fixed, read_osv
from findings import merge
from tools import ToolResult
from versions import smallest_fix


class IsFixedTest(unittest.TestCase):
    def test_exact_versions_are_fixed(self):
        for line in ("requests==2.19.1", "requests[socks]==2.19.1", "a.b_c == 1.0", "x===1.0",
                     'tomli==2.0.1 ; python_version < "3.11"', "x==1.0 --hash=sha256:abc"):
            with self.subTest(line=line):
                self.assertTrue(is_fixed([line]))

    def test_anything_else_is_loose(self):
        for line in ("requests", "requests>=2.19.1", "requests==2.*", "requests~=2.19", "x==1.0,<2",
                     "x @ https://example.com/x.zip", "./local-package"):
            with self.subTest(line=line):
                self.assertFalse(is_fixed([line]))

    def test_mixed_requirements_are_loose(self):
        self.assertFalse(is_fixed(["requests==2.19.1", "flask"]))


class SmallestFixTest(unittest.TestCase):
    def test_picks_the_fix_for_the_installed_branch(self):
        events = [{"introduced": "2.0.0"}, {"fixed": "2.0.6"}, {"introduced": "0"}, {"fixed": "1.26.17"}]
        self.assertEqual(smallest_fix("1.23", events), "1.26.17")
        self.assertEqual(smallest_fix("2.0.1", events), "2.0.6")

    def test_compares_numbers_not_text(self):
        self.assertEqual(smallest_fix("1.9.0", [{"introduced": "0"}, {"fixed": "1.10.0"}]), "1.10.0")

    def test_no_fix_yet(self):
        self.assertEqual(smallest_fix("1.0", [{"introduced": "0"}]), "")


class ReadOsvTest(support.ProjectTest):
    def setUp(self):
        super().setUp()
        text = (support.RECORDED / "osv.json").read_text(encoding="utf-8")
        report = json.loads(text.replace("@PROJECT@", self.project.as_posix()))
        self.findings = {f.package: f for f in merge(read_osv(report, self.project))}

    def test_reads_recorded_report(self):
        self.assertEqual(set(self.findings), {"requests", "idna", "lodash"})
        requests = self.findings["requests"]
        self.assertEqual((requests.path, requests.version), ("ml/requirements.txt", "2.19.1"))
        self.assertEqual(len(requests.vulnerabilities), 5)
        self.assertIn("CVE-2018-18074", requests.vulnerabilities[0]["ids"])
        self.assertEqual(self.findings["lodash"].path, "web/package-lock.json")

    def test_the_fixed_version_solves_every_vulnerability(self):
        self.assertEqual(self.findings["requests"].fixed_version, "2.33.0")
        self.assertEqual(self.findings["lodash"].fixed_version, "4.18.0")

    def test_the_worst_vulnerability_sets_the_tier(self):
        self.assertEqual(self.findings["requests"].start_tier, "urgent")

    def test_each_vulnerability_can_be_judged(self):
        hole = self.findings["lodash"].vulnerabilities[0]
        self.assertTrue(hole["summary"] and hole["severity"] and hole["fixed_version"])

    def test_indirect_packages_are_marked(self):
        self.assertIn("brought in by another package", self.findings["idna"].title)
        self.assertNotIn("brought in", self.findings["requests"].title)


class CheckDependenciesTest(support.ProjectTest):
    folder_name = "projet été"

    def check(self, code=0, scanned=(), report=None, status="ok"):
        """Run the check with a stand-in osv-scanner, and remember what it was asked to read."""
        self.read = {}

        def osv_scanner(args, project, timeout=300):
            for argument in args:
                if argument.startswith("requirements.txt:"):
                    file = Path(argument.split(":", 1)[1])
                    self.read[file] = file.read_text(encoding="utf-8").split()
            log = "".join(f"Scanned {self.project / name} file and found 1 package\n" for name in scanned)
            return ToolResult(status, code, json.dumps(report) if report else "", log)

        with mock.patch.object(check_dependencies, "run_tool", osv_scanner):
            return check_dependencies.check_dependencies(self.project)

    def test_missing_scanner(self):
        result = self.check(status="missing")
        self.assertFalse(result.complete)
        self.assertIn("osv-scanner isn't installed", result.not_checked[0])

    def test_crash_is_not_checked(self):
        result = self.check(code=127)
        self.assertFalse(result.complete)
        self.assertIn("osv-scanner", result.not_checked[0])

    def test_slow_scanner_is_not_checked(self):
        self.assertFalse(self.check(status="timed_out").complete)

    def test_project_without_dependencies_is_complete(self):
        result = self.check(code=128)
        self.assertEqual((result.complete, result.not_checked, result.findings), (True, [], []))

    def test_unreadable_lockfile_is_not_checked(self):
        self.write("web/package-lock.json", "{ broken")
        self.write("api/package-lock.json", "{}")
        result = self.check(scanned=["api/package-lock.json"])
        self.assertEqual(result.unchecked_paths, {"web/package-lock.json"})
        self.assertIn("web/package-lock.json", result.not_checked[0])

    def test_fixed_requirements_in_a_requirements_folder_are_scanned(self):
        file = self.write("requirements/base.txt", "requests==2.19.1\n")
        result = self.check(scanned=["requirements/base.txt"])
        self.assertIn(file, self.read)
        self.assertEqual(result.not_checked, [])

    def test_loose_requirements_use_installed_versions(self):
        self.write("requirements.txt", "requests\n")
        self.write(".venv/pyvenv.cfg", "")
        self.write(".venv/Lib/site-packages/requests-2.19.1.dist-info/METADATA",
                   "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.1\n")
        result = self.check(scanned=["requirements.txt"])
        self.assertIn(["requests==2.19.1"], self.read.values())
        self.assertEqual((result.not_checked, result.findings), ([], []))

    def test_installed_packages_are_reported_under_the_requirements_file(self):
        self.write("requirements.txt", "requests\n")
        self.write(".venv/lib/python3.12/site-packages/requests-2.19.1.dist-info/METADATA",
                   "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.1\n")
        hole = {"id": "CVE-1", "summary": "Bad", "affected": []}
        entry = {"package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
                 "groups": [{"ids": ["CVE-1"], "aliases": ["CVE-1"], "max_severity": "7.5"}],
                 "vulnerabilities": [hole]}
        report = {"results": [{"source": {"path": "C:/elsewhere/requirements.txt", "type": "lockfile"},
                               "packages": [entry]}]}
        [finding] = self.check(code=1, scanned=["requirements.txt"], report=report).findings
        self.assertEqual(finding.path, "requirements.txt")

    def test_loose_requirements_without_environment_are_not_checked(self):
        self.write("requirements.txt", "requests>=2.0\n")
        guess = {"results": [{"source": {"path": str(self.project / "requirements.txt"), "type": "lockfile"},
                              "packages": [{"package": {"name": "requests", "version": "2.0"},
                                            "groups": [], "vulnerabilities": []}]}]}
        result = self.check(code=1, scanned=["requirements.txt"], report=guess)
        self.assertEqual(result.unchecked_paths, {"requirements.txt"})
        self.assertIn("requirements.txt", result.not_checked[0])
        [finding] = merge(result.findings)
        self.assertEqual((finding.kind, finding.tier, finding.path), ("hygiene", "low", "requirements.txt"))

    def test_included_requirements_count(self):
        self.write("requirements.txt", "-r base.txt\nrequests==2.19.1\n")
        self.write("base.txt", "flask\n")
        self.assertEqual(self.check(scanned=["requirements.txt"]).unchecked_paths, {"requirements.txt"})

    def test_requirements_that_include_each_other_dont_hang(self):
        self.write("requirements.txt", "-r other-requirements.txt\nrequests==2.19.1\n")
        self.write("other-requirements.txt", "-r requirements.txt\n")
        result = self.check(scanned=["requirements.txt", "other-requirements.txt"])
        self.assertEqual(result.unchecked_paths, set())

    def test_package_json_without_lockfile_is_not_checked(self):
        self.write("web/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        self.assertEqual(self.check(code=128).unchecked_paths, {"web/package.json"})

    def test_package_json_uses_the_lockfile_of_a_parent_folder(self):
        self.write("package-lock.json", "{}")
        self.write("packages/one/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        self.assertEqual(self.check(scanned=["package-lock.json"]).unchecked_paths, set())

    def test_package_json_without_dependencies_is_fine(self):
        self.write("package.json", '{"name": "x", "dependencies": {}}')
        self.assertEqual(self.check(code=128).unchecked_paths, set())

    def test_installed_dependencies_are_not_mistaken_for_the_project(self):
        self.write("node_modules/lodash/package.json", '{"dependencies": {"a": "1"}}')
        self.write(".venv/pyvenv.cfg", "")
        self.write(".venv/share/requirements.txt", "requests\n")
        self.assertEqual(self.check(code=128).unchecked_paths, set())


class InstalledVersionsTest(support.ProjectTest):
    def test_reads_versions_without_running_anything(self):
        for name, version in (("requests", "2.19.1"), ("idna", "2.7")):
            self.write(f"site-packages/{name}-{version}.dist-info/METADATA",
                       f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        self.write("site-packages/broken-1.0.dist-info/METADATA", "")
        self.assertEqual(installed_versions(self.project / "site-packages"), ["idna==2.7", "requests==2.19.1"])


if __name__ == "__main__":
    unittest.main()
