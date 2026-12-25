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

        def semgrep(args, project, timeout=300):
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

    def test_java_files_are_listed_as_not_checked(self):
        self.write("src/A.java", "class A {}")
        self.write("src/B.java", "class B {}")
        result = self.check()
        self.assertEqual(result.not_checked, ["Risky code in Java (2 files): Survol has no rules for it yet"])
        self.assertEqual(self.commands, [])

    def test_files_semgrep_skips_are_named(self):
        self.write("a.py", "x = 1\n")
        self.write("tests/test_a.py", "x = 1\n")
        result = self.check(scanned=["a.py"])
        self.assertIn("tests/test_a.py", result.not_checked[0])
        self.assertEqual(result.unchecked_paths, {"tests/test_a.py"})

    def test_code_that_isnt_valid_python_is_named(self):
        self.write("old.py", "print 'hello'\n")
        result = self.check()
        self.assertIn("old.py", result.not_checked[0])
        self.assertEqual(result.unchecked_paths, {"old.py"})

    def test_files_semgrep_couldnt_finish_are_named(self):
        self.write("a.py", "x = 1\n")
        result = self.check(errors=[{"code": 2, "level": "warn", "type": "Timeout", "path": "a.py"}])
        self.assertEqual(result.unchecked_paths, {"a.py"})

    def test_no_online_rules_falls_back_and_says_so(self):
        self.write("a.py", "eval(x)\n")
        result = self.check([match("x.eval", "a.py", 1)], codes=(2, 0))
        self.assertEqual(len(self.commands), 2)
        self.assertNotIn("p/python", self.commands[1])
        self.assertEqual(len(result.findings), 1)
        self.assertFalse(result.complete)
        self.assertIn("online rules", result.not_checked[0])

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
        self.assertEqual(result.unchecked_paths, {"broken.ipynb", "stats.ipynb"})

    def test_usage_metrics_are_always_off(self):
        self.write("a.py", "x = 1\n")
        self.check(codes=(2, 0))
        self.assertTrue(all("--metrics=off" in command for command in self.commands))


if __name__ == "__main__":
    unittest.main()
