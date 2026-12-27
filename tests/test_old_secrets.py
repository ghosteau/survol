import contextlib
import hashlib
import io
import json
import random
import string
import unittest
from datetime import date
from pathlib import Path
from unittest import mock
from urllib.parse import quote

import support
import old_secrets
import scan
from findings import CheckResult, Finding, load, merge, rank_secrets, save


def fake_password():
    """Has characters that look different in a web address."""
    return "Vq7#m%" + "".join(random.choices(string.ascii_letters + string.digits, k=12))


def fake_private_key(kind, *lines):
    """Put together here, so that a scanner doesn't take this file for a leak."""
    dashes = "-" * 5
    return "\n".join([f"{dashes}BEGIN {kind}PRIVATE KEY{dashes}", *lines, f"{dashes}END {kind}PRIVATE KEY{dashes}"])


class OldSecretTest(support.ProjectTest):
    folder_name = "projet été"

    def setUp(self):
        super().setUp()
        self.value, self.other = fake_password(), fake_password()

    def write(self, path, text):
        return super().write(path, text.replace("<V>", self.value).replace("<O>", self.other))

    def leak(self, path="settings.py", line=1, **changes):
        values = dict(kind="secret", title="Leaked secret (generic-password)", tool="betterleaks", severity="high",
                      rule="generic-password", key=hashlib.sha256(self.value.encode()).hexdigest(),
                      path=path, line=line)
        return Finding(**{**values, **changes})

    def leak_in_history(self, path="settings.py", line=1, **changes):
        """Commit the file as it is now. The finding then points at that commit."""
        self.commit_all()
        old = {"path": path, "line": line, "commit": self.git("rev-parse", "HEAD")[:7], "date": "2026-01-02"}
        return self.leak(path, line, in_history=True, in_files=False, history=[old], **changes)

    def save(self, *found):
        """The ID of the first one."""
        findings = merge(list(found))
        rank_secrets(findings)
        save(self.project, findings, [])
        return next(finding.id for finding in findings if finding.key == found[0].key)

    def run_command(self, command, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = scan.main([command, str(self.project), *arguments])
        self.assert_value_is_nowhere_in(output.getvalue())
        return exit_code, output.getvalue()

    def assert_value_is_nowhere_in(self, output):
        saved = "".join(file.read_text(encoding="utf-8") for file in (self.project / ".survol").iterdir())
        for value in (self.value, quote(self.value, safe=""), self.other):
            self.assertNotIn(value, output + saved)

    def text(self, path):
        return (self.project / path).read_bytes().decode("utf-8")


class PrivateKeyTest(OldSecretTest):
    """A private key takes many lines, and each file can write their ends in another way."""

    def setUp(self):
        super().setUp()
        self.body = ["".join(random.choices(string.ascii_letters + string.digits, k=64)) for _ in range(6)]
        self.value = fake_private_key("RSA ", *self.body)

    def assert_value_is_nowhere_in(self, output):
        super().assert_value_is_nowhere_in(output)
        for line in self.body:
            self.assertNotIn(line, output)

    def test_key_is_found_however_its_lines_end(self):
        for line_end in ("\n", "\r\n"):
            original = self.value.replace("\n", line_end)
            (self.project / "server.pem").write_bytes(f"note{line_end}{original}{line_end}".encode())
            finding = self.leak("server.pem", 2, rule="private-key", key=hashlib.sha256(original.encode()).hexdigest())
            if line_end == "\r\n":
                self.commit_all()
                finding.history = [{"path": "server.pem", "line": 2, "commit": self.git("rev-parse", "HEAD")[:7],
                                    "date": "2026-01-02"}]
                finding.in_files, finding.in_history = False, True
            identifier = self.save(finding)
            for name, text in (("a.pem", self.value), ("b.pem", self.value.replace("\n", "\r\n")),
                               ("c.json", json.dumps({"key": self.value}))):
                (self.project / name).write_bytes(text.encode())
            with self.subTest(line_end=line_end):
                exit_code, output = self.run_command("changed", identifier)
                self.assertEqual(exit_code, 1, output)
                for name in ("a.pem", "b.pem", "c.json", "server.pem"):
                    self.assertIn(name, output)

    def test_key_in_the_code_is_left_to_the_user(self):
        self.write("a.py", 'KEY = """<V>"""\n')
        before = self.text("a.py")
        identifier = self.save(self.leak("a.py", rule="private-key"))
        exit_code, output = self.run_command("swap", identifier, "SERVER_KEY", "--write")
        self.assertEqual((exit_code, self.text("a.py")), (1, before))
        self.assertRegex(output, r"Left to you[^\n]*\n- a.py:\d")


class SwapTest(OldSecretTest):
    def swap(self, path, before, line=1, write=True):
        self.write(path, before)
        identifier = self.save(self.leak(path, line))
        return self.run_command("swap", identifier, "DB_PASSWORD", *(["--write"] if write else []))

    def test_without_write_it_only_says_what_would_change(self):
        before = 'import os\npassword = "<V>"\n'
        exit_code, output = self.swap("settings.py", before, line=2, write=False)
        self.assertEqual(exit_code, 0)
        self.assertIn('settings.py:2', output)
        self.assertIn('os.environ["DB_PASSWORD"]', output)
        self.assertIn("Nothing was changed yet", output)
        self.assertIn("Don't open settings.py", output)
        self.assertEqual(self.text("settings.py"), before.replace("<V>", self.value))

    def test_languages(self):
        for path, before, after in (
            ("a.py", "import os\np = '<V>'\n", "import os\np = os.environ['DB_PASSWORD']\n"),
            ("a.py", "import os\nlog(f\"{x['<V>']}\")\n", "import os\nlog(f\"{x[os.environ['DB_PASSWORD']]}\")\n"),
            ("a.js", "login('admin', '<V>');\n", "login('admin', process.env.DB_PASSWORD);\n"),
            ("a.ts", 'const p: string = "<V>";\n', "const p: string = process.env.DB_PASSWORD;\n"),
            ("A.java", 'String p = "<V>";\n', 'String p = System.getenv("DB_PASSWORD");\n'),
            ("A.kt", 'val p = "<V>"\n', 'val p = System.getenv("DB_PASSWORD")\n'),
            ("src/application.properties", "# note\ndb.password=<V>\n", "# note\ndb.password=${DB_PASSWORD}\n"),
            ("application-dev.properties", "db.password : <V>", "db.password : ${DB_PASSWORD}"),
            ("application.yml", "db:\n  password: <V>  # old\n", "db:\n  password: ${DB_PASSWORD}  # old\n"),
            ("application.yaml", "password: '<V>'\n", "password: '${DB_PASSWORD}'\n"),
        ):
            with self.subTest(path=path, before=before):
                line = before[:before.index("<V>")].count("\n") + 1
                exit_code, output = self.swap(path, before, line)
                self.assertEqual((exit_code, self.text(path)), (0, after), output)
                (self.project / path).unlink()

    def test_python_import_goes_where_it_belongs(self):
        for before, after in (
            ('p = "<V>"\n', 'import os\n\np = os.environ["DB_PASSWORD"]\n'),
            ('import sys\np = "<V>"\n', 'import os\nimport sys\np = os.environ["DB_PASSWORD"]\n'),
            ('#!/usr/bin/python\n"""Doc."""\n\np = "<V>"\n',
             '#!/usr/bin/python\n"""Doc."""\n\nimport os\n\np = os.environ["DB_PASSWORD"]\n'),
            ('"""Doc."""\nfrom __future__ import annotations\n\n\n@wrap\ndef f(p="<V>"):\n    pass\n',
             '"""Doc."""\nfrom __future__ import annotations\n\n\nimport os\n\n@wrap\n'
             'def f(p=os.environ["DB_PASSWORD"]):\n    pass\n'),
            ('import os.path\np = "<V>"\n', 'import os.path\np = os.environ["DB_PASSWORD"]\n'),
            ('def f():\n    import os\np = "<V>"\n',
             'import os\n\ndef f():\n    import os\np = os.environ["DB_PASSWORD"]\n'),
            ('import os as system\np = "<V>"\n', 'import os\nimport os as system\np = os.environ["DB_PASSWORD"]\n'),
        ):
            with self.subTest(before=before):
                line = before[:before.index("<V>")].count("\n") + 1
                exit_code, _ = self.swap("a.py", before, line)
                self.assertEqual((exit_code, self.text("a.py")), (0, after))

    def test_what_isnt_safe_is_left_to_the_user(self):
        for path, before in (
            ("a.py", 'url = "postgresql://admin:<V>@db/shop"\n'),
            ("a.py", 'p = b"<V>"\n'), ("a.py", 'p = """<V>"""\n'), ("a.py", 'p = "<V>" "more"\n'),
            ("a.py", "# <V>\n"),
            ("a.js", 'const x = { "<V>": 1 };\n'), ("a.js", "const p = `<V>`;\n"),
            ("a.js", 'const x = <Login password="<V>" />;\n'), ("a.jsx", 'const p = "<V>";\n'),
            ("A.java", '    @Value("<V>")\n'), ("a.go", 'p := "<V>"\n'),
            ("other.properties", "db.password=<V>\n"), ("application.properties", "#db.password=<V>\n"),
            ("application.properties", "db.url=jdbc:x?password=<V>\n"),
            ("application.yml", "# password: <V>\n"), ("notes.txt", "<V>\n"),
            ("a.ipynb", '{"source": ["p = \\"<V>\\""]}\n'),
        ):
            with self.subTest(path=path, before=before):
                exit_code, output = self.swap(path, before)
                self.assertEqual((exit_code, self.text(path)), (1, before.replace("<V>", self.value)), output)
                self.assertIn(f"{path}:1", output)
                self.assertIn("Left to you", output)
                (self.project / path).unlink()

    def test_every_place_is_handled_and_each_file_on_its_own(self):
        self.write("b/other.js", 'a("<V>");\nb("<V>");\n')
        self.write("README.md", "The password is <V>.\n")
        exit_code, output = self.swap("settings.py", 'import os\np = "<V>"\nq = "x <V>"\n', line=2)
        self.assertEqual(exit_code, 1)
        for place in ("settings.py:2", "settings.py:3", "b/other.js:1", "b/other.js:2", "README.md:1"):
            self.assertIn(place, output)
        self.assertEqual(self.text("b/other.js"), "a(process.env.DB_PASSWORD);\nb(process.env.DB_PASSWORD);\n")
        self.assertEqual(self.text("settings.py"),
                         f'import os\np = os.environ["DB_PASSWORD"]\nq = "x {self.value}"\n')

    def test_line_ends_and_the_mark_at_the_start_stay(self):
        exit_code, _ = self.swap("a.py", '\ufeffimport sys\r\np = "<V>"\r\n', line=2)
        self.assertEqual(exit_code, 0)
        self.assertEqual(self.text("a.py"), '\ufeffimport os\r\nimport sys\r\np = os.environ["DB_PASSWORD"]\r\n')

    def test_file_that_isnt_utf8_is_left_alone(self):
        before = f'p = "{self.value}"  # caf\xe9\n'.encode("latin-1")
        (self.project / "a.py").write_bytes(before)
        exit_code, output = self.run_command("swap", self.save(self.leak("a.py")), "DB_PASSWORD", "--write")
        self.assertEqual((exit_code, (self.project / "a.py").read_bytes()), (1, before))
        self.assertIn("a.py:1", output)

    def test_ignored_file_stays_and_is_named(self):
        self.write(".gitignore", ".env\n")
        self.write(".env", "DB_PASSWORD=<V>\n")
        self.write("settings.py", 'p = "<V>"\n')
        self.commit_all()
        identifier = self.save(self.leak())
        exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
        self.assertEqual(exit_code, 0)
        self.assertIn(".env:1", output)
        self.assertIn("new value", output)
        self.assertEqual(self.text(".env"), f"DB_PASSWORD={self.value}\n")

    def test_says_what_the_secret_is_called_and_what_uses_it(self):
        self.write("publish.py", "import settings\n\nsend(settings.API_KEY)\n")
        self.write("deploy.yml", "env:\n  DB_PASSWORD: ${{ secrets.X }}\n")
        self.write("other.py", "MY_API_KEY_2 = 1\n")
        (self.project / "photo.bin").write_bytes(b"\0API_KEY")
        for path, before in (("settings.py", 'API_KEY = "<V>"\n'), ("settings.json", '{"API_KEY": "<V>"}\n'),
                             ("a.properties", "API_KEY=<V>\n")):
            with self.subTest(path=path):
                _, output = self.swap(path, before, write=False)
                self.assertIn("It is called API_KEY there", output)
                self.assertRegex(output, "use that name or DB_PASSWORD: deploy.yml:2, publish.py:3\n")
                (self.project / path).unlink()

    def test_secret_or_user_name_before_the_value_isnt_its_name(self):
        self.write("a.py", 'pair = "<O>:<V>"\nother = "ab12:<V>"\nthird = "<O>=<V>"\naddress = "https://sam:<V>@host/"\n')
        first, second = self.leak("a.py"), self.leak("a.py", key=hashlib.sha256(self.other.encode()).hexdigest())
        identifier = self.save(first, second)
        _, output = self.run_command("swap", identifier, "DB_PASSWORD")
        self.assertNotIn("It is called", output)
        for part in ("sam", "ab12", self.other[-8:]):
            self.assertNotIn(part, output)

    def test_huge_file_is_never_loaded(self):
        self.write("a.py", 'x = 1\ny = 2\np = "<V>"\n')
        before, identifier = self.text("a.py"), self.save(self.leak("a.py", line=3))
        with mock.patch.object(old_secrets, "LONGEST_SOURCE", 20):
            exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
        self.assertEqual((exit_code, self.text("a.py")), (1, before))
        self.assertIn("- a.py:3\n", output.split("Left to you")[1])

    def test_huge_file_in_the_history_is_never_loaded(self):
        self.write("old.log", "<V>\n")
        [finding] = merge([self.leak_in_history("old.log")])
        (self.project / "old.log").unlink()
        self.assertEqual(old_secrets.old_value(self.project, finding), self.value)
        with mock.patch.object(old_secrets, "LARGEST_TEXT", 10):
            self.assertIsNone(old_secrets.old_value(self.project, finding))

    def test_file_that_cant_be_written_is_left_to_the_user(self):
        for name in ("a.py", "b.py"):
            self.write(name, 'p = "<V>"\n')
        write_bytes = Path.write_bytes

        def refuse_first(path, content):
            if path.name == "a.py":
                raise PermissionError
            return write_bytes(path, content)

        identifier = self.save(self.leak("a.py"))
        with mock.patch.object(Path, "write_bytes", refuse_first):
            exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
        self.assertEqual(exit_code, 1, output)
        self.assertIn("- a.py:1\n", output.split("Left to you")[1])
        self.assertNotIn("a.py:1: the secret becomes", output)
        self.assertIn("b.py:1: the secret becomes", output)
        self.assertIn("os.environ", self.text("b.py"))

    def test_name_that_nothing_else_uses(self):
        _, output = self.swap("a.py", 'send("<V>")\n', write=False)
        self.assertNotIn("It is called", output)
        self.assertIn("No other file uses the name DB_PASSWORD", output)

    def test_another_secret_on_the_same_line_is_never_shown(self):
        exit_code, output = self.swap("a.js", "login('<O>', '<V>');\n", write=False)  # run_command looks for it
        self.assertEqual(exit_code, 0)
        self.assertNotIn("login", output)

    def test_only_the_history_is_left(self):
        self.write("settings.py", 'p = "<V>"\n')
        finding = self.leak_in_history()
        self.write("settings.py", "p = None\n")
        exit_code, output = self.run_command("swap", self.save(finding), "DB_PASSWORD", "--write")
        self.assertEqual(exit_code, 0)
        self.assertIn("No file in the project holds it", output)
        self.assertNotIn("Don't open", output)

    def test_names_that_dont_work_are_refused(self):
        before = 'p = "<V>"\n'
        self.write("settings.py", before)
        identifier = self.save(self.leak())
        for name in ("", "MY PASSWORD", "1ST", "A-B", 'X"]', "pässword", "x" * 200):
            with self.subTest(name=name):
                self.assertEqual(self.run_command("swap", identifier, name, "--write")[0], 2)
        self.assertEqual(self.text("settings.py"), before.replace("<V>", self.value))

    def test_the_secret_itself_is_refused_as_a_name(self):
        self.value = "SuperSecret" + support.fake_key()[4:14]
        self.write("settings.py", 'p = "<V>"\n')
        exit_code, output = self.run_command("swap", self.save(self.leak()), self.value, "--write")
        self.assertEqual(exit_code, 2)
        self.assertIn("repeats a leaked", output)

    def test_only_a_leaked_secret_can_be_swapped(self):
        risky = Finding(kind="code", title="t", tool="semgrep", rule="r", key="k", severity="ERROR", path="a.py")
        for command, more in (("swap", ["NAME"]), ("changed", [])):
            exit_code, output = self.run_command(command, self.save(risky), *more)
            self.assertEqual(exit_code, 2)
            self.assertIn("isn't a leaked", output)


class ChangedTest(OldSecretTest):
    def setUp(self):
        super().setUp()
        self.write(".gitignore", ".env\nlogs/\nbuild/\n")
        self.write("app.properties", "a=1\ndb.password=<V>\n")
        self.finding = self.leak_in_history("app.properties", 2, ignored_places=[".env:1"])
        self.write("app.properties", "a=1\ndb.password=${DB_PASSWORD}\n")
        self.commit_all()
        self.identifier = self.save(self.finding)

    def saved(self):
        [finding] = load(self.project)[0]
        return finding

    def scan(self, **changes):
        found = Finding(**{**vars(self.finding), "ignored_places": [], **changes})
        checks = {name: (name, lambda project: CheckResult()) for name in scan.CHECKS}
        checks["betterleaks"] = ("Secrets", lambda project: CheckResult(findings=[found]))
        with mock.patch.dict(scan.CHECKS, checks), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scan.main(["scan", str(self.project)]), 0)
        return self.saved()

    def test_replaced_secret_drops_to_low_and_stays_there(self):
        self.write(".env", "DB_PASSWORD=<O>\n")
        exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 0, output)
        self.assertIn("other computers", output)
        reason = f"Changed on {date.today()}, confirmed by you"
        for finding in (self.saved(), self.scan()):
            self.assertEqual((finding.tier, finding.reason, finding.tier_set_by), ("low", reason, "you"))
            self.assertNotIn("in use", finding.plain_title)
        self.assertIn("in the git history", self.run_command("show")[1])

    def test_old_value_still_in_a_file_keeps_it_urgent(self):
        for path, text, line in (
            (".env", "A=1\nDB_PASSWORD=<V>\n", 2),
            ("logs/app.log", "login failed for <V> at 10:00\n", 1),
            ("deploy.sh", f"psql postgresql://admin:{quote(self.value, safe='')}@db/shop\n", 1),
            ("app.json", '{"password": "<V>"}', 1),
        ):
            with self.subTest(path=path):
                self.write(path, text)
                exit_code, output = self.run_command("changed", self.identifier)
                self.assertEqual(exit_code, 1)
                self.assertIn(f"{path}:{line}", output)
                self.assertEqual(self.saved().tier, "urgent")
                (self.project / path).unlink()

    def test_copy_kept_for_an_undo_counts(self):
        self.write(".survol/undo/settings.py", 'p = "<V>"\n')
        self.assertEqual(old_secrets.search(self.project, self.value).places, [".survol/undo/settings.py:1"])

    def test_value_is_found_however_it_was_written(self):
        self.value = 'q"\\' + self.value  # a value that JSON has to escape
        self.write("old.json", json.dumps({"password": self.value}))
        self.assertEqual(old_secrets.search(self.project, self.value).places, ["old.json:1"])
        (self.project / "old.json").write_bytes(f"one\ntwo {self.value}\n".encode("utf-16"))  # what PowerShell writes
        self.assertEqual(old_secrets.search(self.project, self.value).places, ["old.json:2"])

    def test_value_across_two_blocks_is_found(self):
        with mock.patch.object(old_secrets, "BLOCK", 64):
            for before in range(40, 70):
                self.write("big.log", "\n" * 9 + "x" * before + "\n" * 9 + "<V>" + "y" * 90)
                self.assertEqual(old_secrets.search(self.project, self.value).places, ["big.log:19"], before)

    def test_file_that_cant_be_read_keeps_it_urgent(self):
        self.write("locked.db", "x")
        real = old_secrets.find_in_file

        def find_in_file(file, *rest):
            if file.name == "locked.db":
                raise PermissionError
            return real(file, *rest)

        with mock.patch.object(old_secrets, "find_in_file", find_in_file):
            exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 2)
        self.assertIn("locked.db", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_folder_that_cant_be_opened_keeps_it_urgent(self):
        real = old_secrets.project_files

        def project_files(folder, unopened=None):
            if unopened is not None:
                unopened.append(self.project / "locked")
            return real(folder, unopened)

        with mock.patch.object(old_secrets, "project_files", project_files):
            exit_code, output = self.run_command("changed", self.identifier)
            self.assertEqual(exit_code, 2)
            self.assertIn("- locked couldn't be read", output)
            exit_code, output = self.run_command("swap", self.identifier, "DB_PASSWORD")
            self.assertEqual(exit_code, 1)
            self.assertIn("- locked couldn't be read", output)

    def test_place_outside_the_project_is_never_read(self):
        outside = self.project.parent / "outside.py"
        outside.write_text(f'p = "{self.value}"\n', encoding="utf-8")
        self.addCleanup(outside.unlink)
        [finding] = merge([self.leak("../outside.py")])
        self.assertIsNone(old_secrets.old_value(self.project, finding))

    def test_password_above_a_private_key(self):
        self.write("both.py", f'p = "<V>"\nk = """{fake_private_key("", "abcd")}"""\n')
        [finding] = merge([self.leak("both.py")])
        self.assertEqual(old_secrets.old_value(self.project, finding), self.value)

    def test_running_out_of_time_keeps_it_urgent(self):
        with mock.patch.object(old_secrets, "TIME_LIMIT", -1):
            exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 2)
        self.assertIn("time", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_unknown_old_value_keeps_it_urgent(self):
        alert = self.leak(key="alert 3", tool="GitHub secret scanning", rule="secret-scanning", path="")
        exit_code, output = self.run_command("changed", self.save(alert))
        self.assertEqual(exit_code, 2)
        self.assertIn("couldn't work out", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_secret_that_was_never_committed_needs_a_recheck_instead(self):
        self.write("new.py", "p = None\n")
        exit_code, output = self.run_command("changed", self.save(self.leak("new.py")))
        self.assertEqual(exit_code, 2)
        self.assertIn("recheck", output)

    def test_old_value_that_comes_back_is_urgent_again(self):
        self.run_command("changed", self.identifier)
        for changes, place in (({"ignored_places": [".env:3"]}, ".env:3"),
                               ({"in_files": True, "path": "backup.py", "line": 7}, "backup.py:7")):
            finding = self.scan(**changes)
            self.assertEqual((finding.tier, finding.tier_set_by), ("urgent", "scanner"))
            self.assertIn(f"You replaced it on {date.today()}", finding.reason)
            self.assertIn(place, finding.reason)
        self.assertEqual(self.scan().tier, "low")

    def test_your_own_tier_replaces_the_note(self):
        self.run_command("changed", self.identifier)
        self.run_command("set-tier", self.identifier, "mild", "Not sure yet")
        finding = self.scan(ignored_places=[".env:3"])
        self.assertEqual((finding.tier, finding.reason), ("mild", "Not sure yet"))


if __name__ == "__main__":
    unittest.main()
