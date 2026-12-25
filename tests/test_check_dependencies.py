import json
import unittest
from pathlib import Path
from unittest import mock

import support
import check_dependencies
from check_dependencies import installed_versions, read_osv, still_installed
from findings import brought_in_by, merge, pinned_in, proofs
from manifests import is_fixed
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

    def package(self, name, version, path="requirements.txt", kind="lockfile"):
        """One vulnerable package, the way osv-scanner reports it."""
        return {"source": {"path": str(self.project / path), "type": kind}, "packages": [{
            "package": {"name": name, "version": version, "ecosystem": "PyPI"},
            "groups": [{"ids": ["CVE-1"], "aliases": ["CVE-1"], "max_severity": "7.5"}],
            "vulnerabilities": [{"id": "CVE-1", "summary": "Bad", "affected": []}]}]}

    def install(self, name, version, environment=".venv"):
        self.write(f"{environment}/pyvenv.cfg", "")
        self.write(f"{environment}/Lib/site-packages/{name}-{version}.dist-info/METADATA",
                   f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")

    def check(self, code=0, scanned=(), report=None, status="ok", log="", installed_log=""):
        """Run the check with a stand-in osv-scanner, and remember what it was asked to read."""
        self.read = {}
        self.commands = []
        lines = "".join(f"Scanned {self.project / name} file and found 1 package\n" for name in scanned) + log

        def osv_scanner(args, project, timeout=300):
            self.commands.append(args)
            for argument in args:
                if argument.startswith("requirements.txt:"):
                    file = Path(argument.split(":", 1)[1])
                    self.read[file] = file.read_text(encoding="utf-8").split()
            more = installed_log if "--no-resolve" in args else ""
            return ToolResult(status, code, json.dumps(report) if report else "", lines + more)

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
        self.assertIn("api/package-lock.json", result.checked)
        self.assertNotIn("web/package-lock.json", result.checked)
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
        self.assertIn("requirements.txt", result.checked)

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
        self.assertEqual(result.checked, set())
        self.assertIn("requirements.txt", result.not_checked[0])
        [finding] = merge(result.findings)
        self.assertEqual((finding.kind, finding.tier, finding.path), ("hygiene", "low", "requirements.txt"))

    def test_included_requirements_count(self):
        self.write("requirements.txt", "-r base.txt\nrequests==2.19.1\n")
        self.write("base.txt", "flask\n")
        self.assertNotIn("requirements.txt", self.check(scanned=["requirements.txt"]).checked)

    def test_requirements_that_include_each_other_dont_hang(self):
        self.write("requirements.txt", "-r other-requirements.txt\nrequests==2.19.1\n")
        self.write("other-requirements.txt", "-r requirements.txt\n")
        result = self.check(scanned=["requirements.txt", "other-requirements.txt"])
        self.assertEqual(result.not_checked, [])

    def test_package_json_without_lockfile_is_not_checked(self):
        self.write("web/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        result = self.check(code=128)
        self.assertIn("web/package.json", result.not_checked[0])
        self.assertEqual(result.checked, set())

    def test_package_json_uses_a_parent_lockfile_that_covers_it(self):
        self.write("packages/one/package.json", '{"dependencies": {"lodash": "^4.0.0"}}')
        for name, text, root in (
            ("package-lock.json", '{"packages": {"packages/one": {"version": "1.0.0"}}}', "{}"),
            ("pnpm-lock.yaml", "importers:\n\n  packages/one:\n    dependencies:\n", "{}"),
            ("yarn.lock", "# yarn lockfile v1\n", '{"workspaces": ["packages/*"]}'),
            ("yarn.lock", "# yarn lockfile v1\n", '{"workspaces": {"packages": ["packages/*"]}}'),
        ):
            with self.subTest(name=name, root=root):
                lockfile = self.write(name, text)
                self.write("package.json", root)
                result = self.check(scanned=[name])
                self.assertEqual(result.not_checked, [])
                self.assertIn("packages/one/package.json", result.checked)
                lockfile.unlink()

    def test_unrelated_parent_lockfile_covers_nothing(self):
        self.write("package-lock.json", '{"packages": {"": {}}}')
        self.write("frontend/package.json", '{"dependencies": {"lodash": "4.17.15"}}')
        self.assertIn("frontend/package.json", self.check(scanned=["package-lock.json"]).not_checked[0])

    def test_package_json_without_dependencies_is_fine(self):
        self.write("package.json", '{"name": "x", "dependencies": {}}')
        self.assertEqual(self.check(code=128).not_checked, [])

    def test_installed_dependencies_are_not_mistaken_for_the_project(self):
        self.write("node_modules/lodash/package.json", '{"dependencies": {"a": "1"}}')
        self.install("idna", "2.7")
        self.write(".venv/share/requirements.txt", "requests\n")
        self.assertEqual(self.check(code=128).not_checked, [])

    # Nothing may be left out in silence

    def unresolved(self, path):
        """osv-scanner leaves the drive letter out of this message."""
        file = (self.project / path).as_posix().split(":", 1)[-1].lstrip("/")
        reason = "package System(7):private-thing: not found"
        return (f"failed resolution for {file}: {reason}\n"
                f"Error running transitivedependency/requirements enricher: failed resolution for {file}: {reason}\n")

    def test_packages_that_couldnt_be_worked_out_are_not_checked(self):
        self.write("requirements.txt", "requests==2.19.1\nprivate-thing==1.0\n")
        self.write("api/requirements.txt", "requests==2.19.1\n")
        result = self.check(scanned=["requirements.txt", "api/requirements.txt"], log=self.unresolved("requirements.txt"))
        [line] = result.not_checked
        self.assertIn("brought in by requirements.txt", line)
        self.assertLessEqual({"requirements.txt", "api/requirements.txt", brought_in_by("api/requirements.txt")},
                             result.checked)
        self.assertNotIn(brought_in_by("requirements.txt"), result.checked)

    def test_unknown_resolution_error_makes_the_check_incomplete(self):
        self.write("requirements.txt", "requests==2.19.1\n")
        result = self.check(scanned=["requirements.txt"],
                            log="Error running transitivedependency/requirements enricher: odd words\n")
        self.assertEqual((result.complete, result.checked), (False, set()))

    def test_project_cant_choose_what_is_contacted_or_built(self):
        self.write("requirements.txt", "requests\n")
        self.install("requests", "2.19.1")
        self.check(scanned=["requirements.txt"])
        self.assertEqual(len(self.commands), 2)
        for command in self.commands:
            self.assertEqual(command[command.index("--x-disable-plugins") + 1], "transitivedependency/pomxml")
            self.assertIn("--no-call-analysis=all", command)

    def test_java_packages_that_survol_leaves_out_are_not_checked(self):
        def dependency(name, version=""):
            return f"<dependency><groupId>org.x</groupId><artifactId>{name}</artifactId>{version}</dependency>"

        self.write("api/pom.xml", "<project><properties><b.version>2.0</b.version></properties><!--"
                   + dependency("commented", "<version>1</version>") + "-->"
                   + dependency("a", "<version>1.0</version>") + dependency("b", "<version>${b.version}</version>")
                   + dependency("managed") + dependency("elsewhere", "<version>${other.version}</version>")
                   + dependency("excluding", "<exclusions><exclusion><groupId>g</groupId><artifactId>inner"
                                "</artifactId></exclusion></exclusions><version>3</version>") + "</project>")
        result = self.check(scanned=["api/pom.xml"])
        [line] = result.not_checked
        self.assertIn("api/pom.xml", line)
        self.assertEqual(result.checked, {pinned_in("api/pom.xml", f"org.x:{name}") for name in ("a", "b", "excluding")})

    def test_any_other_error_makes_the_check_incomplete(self):
        self.write("package-lock.json", "{}")
        result = self.check(scanned=["package-lock.json"], log="Error running vulnmatch/osvdev enricher: no network\n")
        self.assertEqual((result.complete, result.checked), (False, set()))
        self.assertTrue(result.not_checked)

    def test_error_while_checking_the_environment_makes_the_check_incomplete(self):
        self.write("requirements.txt", "requests\n")
        self.install("requests", "2.19.1")
        result = self.check(scanned=["requirements.txt"],
                            installed_log="Error running vulnmatch/osvdev enricher: no network\n")
        self.assertEqual((result.complete, result.checked), (False, set()))
        self.assertIn("requirements.txt", result.not_checked[0])

    def test_settings_of_the_project_are_not_used(self):
        self.check()
        for command in self.commands:
            settings = Path(command[command.index("--config") + 1])
            self.assertTrue(settings.is_file())
            self.assertFalse(settings.is_relative_to(self.project))

    def test_exact_version_in_a_loose_file_keeps_its_finding(self):
        self.write("requirements.txt", "Django==1.2\nrequests\n")
        report = {"results": [self.package("django", "1.2"), self.package("requests", "2.0"),
                              self.package("idna", "2.7", kind="unknown")]}
        result = self.check(code=1, scanned=["requirements.txt"], report=report)
        self.assertEqual([f.package for f in result.findings if f.kind == "dependency"], ["django"])
        self.assertIn("requirements.txt", result.not_checked[0])
        [finding] = [f for f in result.findings if f.kind == "dependency"]
        self.assertTrue(proofs(finding) & result.checked)
        self.assertNotIn("requirements.txt", result.checked)

    def test_packages_missing_from_the_environment_are_named(self):
        self.write("requirements.txt", 'django>=2.0\nidna\ncolorama; sys_platform == "win32"\n')
        self.install("idna", "2.7")
        result = self.check(scanned=["requirements.txt"])
        [line] = result.not_checked
        self.assertIn("django", line)
        self.assertNotIn("idna", line)
        self.assertNotIn("colorama", line)
        self.assertNotIn("requirements.txt", result.checked)

    def test_pyproject_beside_unrelated_requirements_is_not_checked(self):
        self.write("pyproject.toml", '[project]\nname = "x"\ndependencies = [\n  "django[argon2]>=2.0", # web\n]\n')
        self.write("requirements-dev.txt", "pytest==8.0\n")
        result = self.check(scanned=["requirements-dev.txt"])
        self.assertIn("pyproject.toml", result.not_checked[0])

    def test_pyproject_fixed_by_requirements_is_checked(self):
        self.write("pyproject.toml", '[project]\ndependencies = ["Django[argon2]>=2.0", "a.b"]\n')
        self.write("requirements.txt", "django==5.0\na-b==1.0\n")
        result = self.check(scanned=["requirements.txt"])
        self.assertEqual(result.not_checked, [])
        self.assertIn("pyproject.toml", result.checked)

    def test_pyproject_that_also_asks_for_something_unnamed_is_not_checked(self):
        self.write("pyproject.toml", '[project]\ndependencies = ["django", "./local-package"]\n')
        self.write("requirements.txt", "django==5.0\n")
        self.assertIn("pyproject.toml", self.check(scanned=["requirements.txt"]).not_checked[0])

    def test_rust_package_uses_a_parent_lockfile_that_names_it(self):
        self.write("crates/one/Cargo.toml", '[package]\nname = "one"\n')
        self.write("Cargo.lock", '[[package]]\nname = "one"\n')
        self.assertEqual(self.check(scanned=["Cargo.lock"]).not_checked, [])
        self.write("Cargo.lock", '[[package]]\nname = "other"\n')
        self.assertIn("crates/one/Cargo.toml", self.check(scanned=["Cargo.lock"]).not_checked[0])

    def test_cocoapods_is_named_as_not_covered(self):
        self.write("Podfile", "pod 'X'")
        result = self.check(code=128)
        self.assertIn("CocoaPods", result.not_checked[0])
        self.assertEqual(result.findings, [], "a lockfile wouldn't help, so don't suggest one")

    def test_every_way_to_name_dependencies_in_pyproject_counts(self):
        for text in ('[project.optional-dependencies]\nweb = ["django>=2"]\n', '[dependency-groups]\ndev = ["django"]\n',
                     '[tool.poetry.dependencies]\npython = "^3.10"\ndjango = "^2"\n',
                     '[tool.poetry.group.dev.dependencies]\ndjango = "^2"\n', '[tool.uv]\ndev-dependencies = ["django"]\n'):
            with self.subTest(text=text):
                self.write("pyproject.toml", text)
                self.assertEqual(len(self.check(code=128).not_checked), 1)
        self.write("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\n\n[tool.black]\nline-length = 100\n')
        self.assertEqual(self.check(code=128).not_checked, [])

    def test_lines_that_name_no_version_make_a_file_loose(self):
        for line in ("-r missing.txt", "-e git+https://example.com/x.git#egg=x", "--editable git+https://example.com/x"):
            with self.subTest(line=line):
                self.write("requirements.txt", f"requests==2.19.1\n{line}\n")
                self.assertEqual(len(self.check(scanned=["requirements.txt"]).not_checked), 1)
        self.write("requirements.txt", "requests==2.19.1\n-e .\n--index-url https://example.com\n")
        self.assertEqual(self.check(scanned=["requirements.txt"]).not_checked, [])

    def test_address_with_a_password_is_never_repeated(self):
        self.write("requirements.txt", "git+https://user:hunter2@example.com/x.git\n")
        self.install("idna", "2.7")
        result = self.check(scanned=["requirements.txt"])
        self.assertTrue(result.not_checked)
        self.assertNotIn("hunter2", repr(result))

    def test_capital_letters_in_the_file_name(self):
        file = self.write("Requirements.txt", "requests==2.19.1\n")
        self.assertIn("Requirements.txt", self.check().not_checked[0])
        self.assertIn(file, self.read)

    def test_exact_versions_in_a_requirements_in_file(self):
        file = self.write("requirements.in", "requests==2.19.1\n")
        self.assertEqual(self.check(scanned=["requirements.in"]).not_checked, [])
        self.assertIn(file, self.read)

    def test_other_files_that_name_dependencies(self):
        for name, text in (("setup.py", "setup(install_requires=['django'])"),
                           ("setup.cfg", "[options]\ninstall_requires =\n  django\n"),
                           ("pubspec.yaml", "dependencies:\n  http: any\n"), ("mix.exs", "defp deps do [] end"),
                           ("Podfile", "pod 'X'"), ("Package.swift", "// swift"),
                           ("App.csproj", '<PackageReference Include="X" Version="1.0" />')):
            with self.subTest(name=name):
                file = self.write(name, text)
                self.assertIn(name, self.check(code=128).not_checked[0])
                file.unlink()

    def test_setup_files_without_dependencies_are_fine(self):
        self.write("setup.py", "from setuptools import setup\nsetup()\n")
        self.write("App.csproj", "<Project></Project>")
        self.assertEqual(self.check(code=128).not_checked, [])

    def test_deeply_nested_package_json_doesnt_stop_the_check(self):
        self.write("package.json", "[" * 200_000)
        self.assertIn("package.json", self.check(code=128).not_checked[0])

    def test_old_version_left_in_the_environment_is_noticed(self):
        self.write("requirements.txt", "requests\n")
        self.install("requests", "2.19.1")
        report = {"results": [self.package("requests", "2.19.1")]}
        [finding] = self.check(code=1, scanned=["requirements.txt"], report=report).findings
        self.assertTrue(still_installed(self.project, finding))
        (self.project / ".venv/Lib/site-packages/requests-2.19.1.dist-info/METADATA").unlink()
        self.install("requests", "2.33.0")
        self.assertFalse(still_installed(self.project, finding))


class InstalledVersionsTest(support.ProjectTest):
    def test_reads_versions_without_running_anything(self):
        for name, version in (("requests", "2.19.1"), ("idna", "2.7")):
            self.write(f"site-packages/{name}-{version}.dist-info/METADATA",
                       f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        self.write("site-packages/broken-1.0.dist-info/METADATA", "")
        self.assertEqual(installed_versions(self.project / "site-packages"), ["idna==2.7", "requests==2.19.1"])


if __name__ == "__main__":
    unittest.main()
