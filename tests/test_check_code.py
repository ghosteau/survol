import json
import unittest
from pathlib import Path
from unittest import mock

import support
import check_code
from findings import merge
from test_notebooks import notebook
from tools import ToolResult

MODEL = [
    "import pickle", "import subprocess", "from pickle import loads as read", "", "import joblib", "import torch",
    "from torch import load", "from transformers import AutoModel", "", 'a = torch.load("a.pth")',
    'b = torch.load("b.pth", weights_only=False)', 'c = torch.load("c.pth", weights_only=True)',
    'd = load("d.pth", map_location="cpu")', 'e = pickle.load(open("e.pkl", "rb"))', 'f = read(b"")',
    'g = joblib.load("g.joblib")', 'h = AutoModel.from_pretrained("someone/model", trust_remote_code=True)',
    'subprocess.call("ls " + input(), shell=True)',
]


def match(rule, path, line, **extra):
    details = {"message": "", "metadata": {}, "severity": "ERROR", "lines": "requires login", **extra}
    return {"check_id": rule, "path": path, "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9},
            "extra": details}


class CheckCodeTest(support.ProjectTest):
    folder_name = "projet été"

    def check(self, results=(), scanned=None, errors=(), codes=(0,), status="ok", report=None):
        """Run the check with a stand-in semgrep. `codes` holds one exit code per run."""
        self.commands = []

        def semgrep(args, project, timeout=300, settings=None):
            self.settings = settings
            code = codes[min(len(self.commands), len(codes) - 1)]
            self.commands.append(args)
            cells = Path(args[-1])
            seen = scanned
            if seen is None:
                seen = [str(p.relative_to(project)) for p in project.rglob("*") if p.suffix in (".py", ".js")]
                seen += [str(p) for p in cells.glob("*.py")] if cells.is_absolute() else []
            content = report or {"results": list(results), "errors": list(errors), "paths": {"scanned": seen}}
            text = json.dumps(content).replace("@CELLS@", cells.as_posix())
            return ToolResult(status, code, text, "")

        with mock.patch.object(check_code, "run_tool", semgrep):
            result = check_code.check_code(self.project)
        result.findings = merge(result.findings)
        return result

    def test_reads_recorded_report(self):
        self.write("model.py", "\n".join(MODEL) + "\n")
        self.write("été/modèle v2.py", "import torch; torch.load('x')\n")
        self.write("lab.ipynb", notebook(("markdown", "Intro"), 'import torch; torch.load("n")'))
        report = json.loads((support.RECORDED / "semgrep.json").read_text(encoding="utf-8"))
        result = self.check(report=report)
        found = {(f.path, f.line, f.rule.split(".")[-1]): f for f in result.findings}
        self.assertEqual(set(found), {
            ("model.py", 10, "torch-load-may-run-code"), ("model.py", 11, "torch-load-safety-off"),
            ("model.py", 13, "torch-load-may-run-code"), ("model.py", 14, "pickle-load"),
            ("model.py", 15, "pickle-load"), ("model.py", 16, "joblib-load"), ("model.py", 17, "trust-remote-code"),
            ("model.py", 18, "subprocess-shell-true"), ("été/modèle v2.py", 1, "torch-load-may-run-code"),
            ("lab.ipynb", 1, "torch-load-may-run-code"),
        })
        self.assertEqual(found["lab.ipynb", 1, "torch-load-may-run-code"].cell, 2)
        self.assertEqual(found["model.py", 11, "torch-load-safety-off"].tier, "urgent")
        self.assertEqual(found["model.py", 10, "torch-load-may-run-code"].tier, "mild")
        self.assertEqual(result.not_checked, [])

    def test_rule_names_dont_reveal_where_survol_is_installed(self):
        self.write("model.py", "\n".join(MODEL) + "\n")
        report = json.loads((support.RECORDED / "semgrep.json").read_text(encoding="utf-8"))
        self.assertNotIn("someone.survol", repr(self.check(report=report)))

    def test_message_and_code_are_never_copied(self):
        value = support.fake_key()
        self.write("a.py", f'token = "{value}"\n')
        [finding] = self.check([match("x.hardcoded-token", "a.py", 1, message=f"Found {value}", lines=value)]).findings
        self.assertNotIn(value, repr({**vars(finding), "key": ""}))

    def test_identical_lines_are_separate_findings(self):
        self.write("a.py", "eval(x)\neval(x)\n")
        found = self.check([match("x.eval", "a.py", 1), match("x.eval", "a.py", 2)]).findings
        self.assertEqual(len({f.id for f in found}), 2)

    def test_languages_without_enough_rules_are_not_checked(self):
        self.write("src/a.rs", "fn main() {}")
        self.write("src/b.rs", "fn main() {}")
        self.assertEqual(self.check().not_checked, ["Risky code in Rust (2 files): there are few or no rules for it"])

    def test_every_kind_of_code_is_accounted_for(self):
        for name in ("a.vue", "a.svelte", "a.html", "a.mts", "a.cts", "a.pyw", "a.dart", "a.pl", "a.ex", "a.bash",
                     "a.bat", "a.m", "a.cxx", "a.hs", "a.clj", "a.groovy", "a.vb", "a.fs", "a.erb", "a.jsp"):
            with self.subTest(name=name):
                file = self.write(name, "x")
                self.assertEqual(len(self.check(scanned=[name]).not_checked), 1)
                file.unlink()
        for name in ("a.sol", "a.tf", "a.kts"):
            with self.subTest(name=name):
                file = self.write(name, "x")
                self.assertEqual(self.check(scanned=[name]).not_checked, [])
                self.assertIn(name, self.check(scanned=[]).not_checked[0])
                file.unlink()

    def test_scans_at_the_same_time_dont_share_a_settings_file(self):
        self.write("a.py", "x = 1\n")
        self.check()
        first = Path(self.settings["SEMGREP_SETTINGS_FILE"])
        self.check()
        self.assertNotEqual(first, Path(self.settings["SEMGREP_SETTINGS_FILE"]))
        self.assertFalse(first.is_relative_to(self.project))
        self.assertFalse(first.parent.exists(), "it is thrown away afterwards")

    def test_ignore_comments_are_not_obeyed(self):
        self.write("a.py", "x = 1\n")
        self.check()
        self.assertIn("--disable-nosem", self.commands[0])

    def test_file_names_with_split_accents(self):
        name = "e\u0301te\u0301.py"
        self.write(name, "eval(x)\n")
        result = self.check([match("x.eval", name, 1)])
        [finding] = result.findings
        self.assertEqual((finding.path, result.not_checked), ("\u00e9t\u00e9.py", []))
        self.assertEqual(result.checked, {"\u00e9t\u00e9.py"})
        self.project.joinpath(name).unlink()
        self.write("\u00e9t\u00e9.py", "eval(x)\n")
        self.assertEqual(self.check([match("x.eval", "\u00e9t\u00e9.py", 1)]).findings[0].id, finding.id)

    def test_general_rules_always_run(self):
        self.write("Dockerfile", "FROM scratch\n")
        self.check()
        self.assertIn("p/default", self.commands[0])

    def test_same_weakness_on_one_line_is_one_finding(self):
        self.write("a.py", "eval(x)\n")
        cwe = {"cwe": ["CWE-95: Eval Injection"]}
        [finding] = self.check([match("x.b-eval", "a.py", 1, severity="WARNING", metadata=cwe),
                                match("x.a-eval", "a.py", 1, metadata=cwe)]).findings
        self.assertEqual((finding.rule, finding.tier, finding.weakness), ("x.a-eval", "urgent", "CWE-95"))

    def test_survols_own_words_win_when_rules_agree(self):
        self.write("a.py", "pickle.load(x)\n")
        own = {"title": "Pickle data loaded", "cwe": "CWE-502: Untrusted Data"}
        [finding] = self.check([match("x.avoid-pickle", "a.py", 1, metadata={"cwe": ["CWE-502: Untrusted Data"]}),
                                match("rules.pickle-load", "a.py", 1, severity="WARNING", metadata=own)]).findings
        self.assertEqual((finding.title, finding.tier), ("Pickle data loaded", "urgent"))

    def test_different_weaknesses_on_one_line_stay_apart(self):
        self.write("a.py", "requests.get(url, verify=False)\n")
        found = self.check([match("x.ssrf", "a.py", 1, metadata={"cwe": ["CWE-918: SSRF"]}),
                            match("x.cert", "a.py", 1, metadata={"cwe": ["CWE-295: Certificates"]}),
                            match("x.other", "a.py", 1), match("x.another", "a.py", 1)]).findings
        self.assertEqual(len(found), 4)

    def test_secrets_are_left_to_the_secrets_check(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(self.check([match("generic.secrets.security.token", "a.py", 1)]).findings, [])

    def test_rule_that_also_flags_the_safe_setting_is_left_to_survols_own(self):
        self.write("a.py", "torch.load(path, weights_only=True)\ntorch.load(path)\n")
        general = "trailofbits.python.pickles-in-pytorch.pickles-in-pytorch"
        cwe = {"cwe": "CWE-502: Untrusted Data", "category": "security"}
        own = {"title": "Model file loaded", "cwe": "CWE-502: Untrusted Data"}
        [finding] = self.check([match(general, "a.py", 1, metadata=cwe), match(general, "a.py", 2, metadata=cwe),
                                match("rules.torch-load", "a.py", 2, severity="WARNING", metadata=own)]).findings
        self.assertEqual((finding.line, finding.rule, finding.tier), (2, "torch-load", "mild"))

    def test_dependabot_without_a_waiting_time_is_ranked_by_survol(self):
        self.write(".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: pip\n")
        rule = "package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown"
        [finding] = self.check([match(rule, ".github/dependabot.yml", 3, severity="MEDIUM")]).findings
        self.assertEqual(finding.tier, "low")
        self.assertIn("3 days", finding.reason)

    def test_versions_of_pytorch_are_named_when_they_matter(self):
        self.write("a.py", "torch.load(path)\neval(x)\n")
        self.write("requirements.txt", "torch==2.13.0\n")
        own = {"title": "Model file loaded", "cwe": "CWE-502: Untrusted Data"}
        result = self.check([match("rules.torch-load-may-run-code", "a.py", 1, metadata=own)])
        self.assertIn("torch==2.13.0", result.facts[0])
        self.assertEqual(self.check([match("x.eval", "a.py", 2)]).facts, [])

    def test_rules_that_arent_about_security_are_left_out(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(self.check([match("x.slow", "a.py", 1, metadata={"category": "performance"})]).findings, [])

    def test_files_semgrep_skips_are_named(self):
        self.write("a.py", "x = 1\n")
        self.write("tests/test_a.py", "x = 1\n")
        result = self.check(scanned=["a.py"])
        self.assertIn("tests/test_a.py", result.not_checked[0])
        self.assertEqual(result.checked, {"a.py"})

    def test_code_that_isnt_valid_python_is_named(self):
        self.write("old.py", "print 'hello'\n")
        result = self.check()
        self.assertIn("old.py", result.not_checked[0])
        self.assertEqual(result.checked, set())

    def test_files_semgrep_couldnt_finish_are_named(self):
        self.write("a.py", "x = 1\n")
        result = self.check(errors=[{"code": 2, "level": "warn", "type": "Timeout", "path": "a.py"}])
        self.assertEqual(result.checked, set())

    def test_no_online_rules_falls_back_and_says_so(self):
        self.write("a.py", "eval(x)\n")
        result = self.check([match("x.eval", "a.py", 1)], codes=(2, 0))
        self.assertEqual(len(self.commands), 2)
        self.assertNotIn("p/python", self.commands[1])
        self.assertEqual(len(result.findings), 1)
        self.assertFalse(result.complete)
        self.assertIn("online rules", result.not_checked[0])
        self.assertEqual(result.checked, set(), "without the online rules, nothing is proven")

    def test_crash_and_missing_are_not_checked(self):
        self.write("a.py", "x = 1\n")
        for options in ({"codes": (2, 2)}, {"status": "missing"}, {"status": "timed_out"}):
            with self.subTest(**options):
                result = self.check(**options)
                self.assertFalse(result.complete)
                self.assertIn("semgrep", result.not_checked[0])

    def test_unusable_notebooks_are_named_and_the_scan_carries_on(self):
        self.write("a.py", "eval(x)\n")
        self.write("broken.ipynb", "{ broken")
        self.write("stats.ipynb", notebook("x <- 1", language="R"))
        result = self.check([match("x.eval", "a.py", 1)])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.checked, {"a.py"})
        self.assertTrue(all(any(name in line for line in result.not_checked) for name in ("broken.ipynb", "stats.ipynb")))

    def test_usage_metrics_are_always_off(self):
        self.write("a.py", "x = 1\n")
        self.check(codes=(2, 0))
        self.assertTrue(all("--metrics=off" in command for command in self.commands))


if __name__ == "__main__":
    unittest.main()
