"""Scans the practice projects with the real scanners. Needs them installed, and the internet.

    SURVOL_REAL_SCANNERS=1 python -m unittest discover -s tests -p test_practice.py
"""

import base64
import contextlib
import io
import json
import os
import shutil
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor

import support
import practice
import scan
from check_code import check_code
from findings import load, repeats_a_secret


@unittest.skipUnless(os.environ.get("SURVOL_REAL_SCANNERS"), "set SURVOL_REAL_SCANNERS=1 to run it")
class PracticeTest(support.ProjectTest):
    folder_name = "projets d'été"

    def test_finds_every_planted_problem(self):
        key = practice.make_ml_project(self.project / "ml")
        old_key = practice.make_web_project(self.project / "web")
        practice.make_clean_project(self.project / "clean")
        names = ["ml", "web", "clean"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), ThreadPoolExecutor() as pool:
            codes = list(pool.map(lambda name: scan.main(["scan", str(self.project / name)]), names))
        self.assertEqual(codes, [0, 0, 0])

        everything = output.getvalue()
        found = {}
        for name in names:
            for file in (self.project / name / ".survol").iterdir():
                everything += file.read_text(encoding="utf-8")
            saved = json.loads((self.project / name / ".survol/findings.json").read_text(encoding="utf-8"))
            found[name] = {(f["kind"], f["path"], f["package"] or f["line"]): f for f in saved["findings"]}
            self.assertEqual([line for line in saved["not_checked"] if not line.startswith("GitHub")], [])

        planted = {
            "ml": {("secret", "config.py", 1), ("dependency", "requirements.txt", "requests"), ("code", "app.py", 11),
                   ("code", "train.py", 4), ("code", "train.py", 5), ("code", "explore.ipynb", 2),
                   ("code", ".github/dependabot.yml", 3)},
            "web": {("secret", "deploy.js", 1), ("dependency", "package-lock.json", "lodash"),
                    ("code", "server.js", 6), ("hygiene", ".env", 1)},
        }
        for name, problems in planted.items():
            self.assertLessEqual(problems, set(found[name]), name)
        self.assertIn("torch==2.13.0 (in requirements.txt)", output.getvalue())
        self.assertIn("3 days", found["ml"]["code", ".github/dependabot.yml", 3]["reason"], "semgrep renamed the rule")
        self.assertFalse(found["web"]["secret", "deploy.js", 1]["in_files"])
        self.assertEqual([f for f in found["clean"].values() if f["tier"] == "urgent"], [])
        for secret in (key, old_key):
            self.assertNotIn(secret, everything)

    def test_own_rules_know_when_a_pytorch_file_can_run_code(self):
        """From version 2.6 on, PyTorch only runs code in a file for a call that asks for it."""
        by_version, always = "torch-load-may-run-code", ("torch-load-own-unpickler", "torch-load-safety-off")
        calls = {
            "torch.load(path)": by_version,
            "torch.load(path, map_location='cpu', mmap=True)": by_version,
            "torch.load(path, pickle_module=dill)": always[0],
            "torch.load(path, 'cpu', dill)": always[0],
            "torch.load(path, weights_only=False)": always[1],
            "torch.load(path, pickle_module=dill, weights_only=False)": always[1],
            "torch.load(path, weights_only=True)": None,
            "torch.save(model, path)": None,
        }
        practice.write(self.project, {"load.py": "import dill\nimport torch\n" + "\n".join(calls) + "\n"})
        found = {finding.line: finding for finding in check_code(self.project).findings}
        lines = dict(enumerate(calls.values(), start=3))
        self.assertEqual({line: finding.rule for line, finding in found.items()},
                         {line: rule for line, rule in lines.items() if rule})
        for line, finding in found.items():
            self.assertEqual("before PyTorch 2.6" in finding.title, lines[line] == by_version, finding.title)

    def test_committed_password_that_is_still_used(self):
        password = "Vq7#mL" + support.fake_key()[4:14]
        practice.write(self.project, {".gitignore": ".env\nbuild/\n", "src/app.properties":
                                      f"db.url=jdbc:postgresql://localhost/shop\ndb.password={password}\n"})
        practice.commit(self.project, "Shop")
        practice.write(self.project, {"src/app.properties": "db.password=${DB_PASSWORD}\n",
                                      ".env": f"DB_PASSWORD={password}\n",
                                      "build/src/app.properties": f"db.password={password}\n"})
        practice.commit(self.project, "Move the password out")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(scan.main(["scan", str(self.project)]), 0)
        findings, _ = load(self.project)
        [leak] = [f for f in findings if f.kind == "secret"]
        self.assertEqual((leak.path, leak.line, leak.in_files), ("src/app.properties", 2, False))
        self.assertEqual(leak.ignored_places, [".env:1"])
        self.assertRegex(output.getvalue(), r"commit [0-9a-f]{7} of 20\d\d-\d\d-\d\d")
        self.assertTrue(repeats_a_secret(f"the password is {password}.", findings), "betterleaks changed its hashes")
        self.assertNotIn(password, output.getvalue())

    def test_leaked_key_from_swap_to_changed_and_back(self):
        key = practice.make_tested_project(self.project)
        practice.write(self.project, {".gitignore": ".env\n", ".env": f"GITHUB_TOKEN={key}\n"})
        output = io.StringIO()

        def run(command, *more):
            with contextlib.redirect_stdout(output):
                return scan.main([command, str(self.project), *more])

        def leak():
            [finding] = [f for f in load(self.project)[0] if f.kind == "secret"]
            return finding

        run("scan")
        identifier, settings = leak().id, self.project / "settings.py"
        self.assertEqual(run("swap", identifier, "GITHUB_TOKEN"), 0)
        self.assertIn(key, settings.read_text(encoding="utf-8"))
        self.assertEqual(run("swap", identifier, "GITHUB_TOKEN", "--write"), 0)
        self.assertEqual(settings.read_text(encoding="utf-8"), '"""Where the price list lives."""\n\nimport os\n\n'
                         'PRICE_LIST = "prices.csv"\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n')
        self.assertEqual(run("changed", identifier), 1)
        self.assertEqual(leak().tier, "urgent")
        for value, tier in ((support.fake_key(), "low"), (key, "urgent")):
            practice.write(self.project, {".env": f"GITHUB_TOKEN={value}\n"})
            if tier == "low":
                self.assertEqual(run("changed", identifier), 0)
            run("scan")
            self.assertEqual((leak().id, leak().tier), (identifier, tier))
        self.assertNotIn(key, output.getvalue())

    def test_changed_looks_where_only_the_scanner_can(self):
        """A key can hide in an archive or behind base64, where a search for its letters finds nothing."""
        key = support.fake_key()
        practice.write(self.project, {".gitignore": "build/\n", "config.py": f'TOKEN = "{key}"\n'})
        self.commit_all()
        practice.write(self.project, {"config.py": "TOKEN = None\n"})
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            scan.main(["scan", str(self.project)])
            [finding] = [f for f in load(self.project)[0] if f.kind == "secret"]
            (self.project / "build").mkdir()
            with zipfile.ZipFile(self.project / "build" / "app.jar", "w", zipfile.ZIP_DEFLATED) as jar:
                jar.writestr("settings.properties", "filler=1\n" * 50 + f"token={key}\n")
            encoded = base64.b64encode(key.encode()).decode()
            practice.write(self.project, {"build/secret.yml": f"data:\n  token: {encoded}\n"})
            self.assertEqual(scan.main(["changed", str(self.project), finding.id]), 1)
        for place in ("- build/app.jar!settings.properties:51\n", "- build/secret.yml:2\n"):
            self.assertIn(place, output.getvalue())
        self.assertNotIn(key, output.getvalue())

    def test_word_that_is_also_the_user_name_stays_the_user_name(self):
        word = "postgres"
        practice.write(self.project, {"settings.py": f'DB_USER = "{word}"\nDB_PASSWORD = "{word}"\n'})
        with contextlib.redirect_stdout(io.StringIO()):
            scan.main(["scan", str(self.project)])
            [finding] = [f for f in load(self.project)[0] if f.kind == "secret"]
            self.assertEqual(scan.main(["swap", str(self.project), finding.id, "DB_PASSWORD", "--write"]), 1)
        self.assertEqual((self.project / "settings.py").read_text(encoding="utf-8"),
                         f'import os\n\nDB_USER = "{word}"\nDB_PASSWORD = os.environ["DB_PASSWORD"]\n')

    def test_recheck_only_says_gone_after_a_real_fix(self):
        gone, still_there, could_not_check = 0, 1, 2
        pickle, requests, idna, key = "app.py", "requests", "idna", "config.py"

        def replace(name, old, new):
            def change(folder):
                text = (folder / name).read_text(encoding="utf-8")
                self.assertIn(old, text)
                (folder / name).write_text(text.replace(old, new), encoding="utf-8")
            return change

        def add(name, text):
            return lambda folder: practice.write(folder, {name: text})

        def move(name, target):
            def change(folder):
                (folder / target).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).rename(folder / target)
            return change

        ignore = '[[PackageOverrides]]\nname = "requests"\necosystem = "PyPI"\nignore = true\nreason = "x"\n'
        loads = "pickle.loads(request.get_data())"
        cases = {
            "code-fixed": (pickle, replace("app.py", loads, "request.get_json()"), gone),
            "code-silenced": (pickle, replace("app.py", loads, f"{loads}  # nosemgrep"), still_there),
            "code-ignored": (pickle, add(".semgrepignore", "app.py\n"), could_not_check),
            "code-moved-to-tests": (pickle, move("app.py", "tests/app.py"), could_not_check),
            "code-broken": (pickle, replace("app.py", "import pickle", "def ("), None),
            "package-updated": (requests, replace("requirements.txt", "requests==2.19.1", "requests==2.33.0"), gone),
            "package-silenced": (requests, add("osv-scanner.toml", ignore), still_there),
            "package-list-deleted": (requests, lambda folder: (folder / "requirements.txt").unlink(), could_not_check),
            "package-made-loose": (requests, replace("requirements.txt", "requests==2.19.1", "requests"), could_not_check),
            "others-unknown": (idna, replace("requirements.txt", "flask", "no-such-package-zz==1.0\nflask"), could_not_check),
            "key-deleted-but-in-history": (key, add("config.py", "MODEL_FOLDER = 'models'\n"), still_there),
            "key-deleted-without-history": (key, add("config.py", "MODEL_FOLDER = 'models'\n"), gone),
            "key-silenced-without-history": (
                key, replace("config.py", '"\nMODEL', '"  # gitleaks:allow\nMODEL'), still_there),
        }
        base = self.project / "base"
        practice.make_ml_project(base)
        for name in cases:
            left_out = shutil.ignore_patterns(".git") if name.endswith("without-history") else None
            shutil.copytree(base, self.project / name, ignore=left_out)

        def recheck(name):
            wanted, change, _ = cases[name]
            folder = self.project / name
            scan.main(["scan", str(folder)])
            saved = json.loads((folder / ".survol/findings.json").read_text(encoding="utf-8"))["findings"]
            identifier = next(f["id"] for f in saved if wanted in (f["package"], f["path"]))
            change(folder)
            return scan.main(["recheck", str(folder), identifier])

        with contextlib.redirect_stdout(io.StringIO()) as output, ThreadPoolExecutor(4) as pool:
            answers = dict(zip(cases, pool.map(recheck, cases)))
        self.assertNotEqual(answers.pop("code-broken"), gone)
        self.assertEqual(answers, {name: expected for name, (_, _, expected) in cases.items() if expected is not None},
                         output.getvalue())


if __name__ == "__main__":
    unittest.main()
