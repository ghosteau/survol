import contextlib
import hashlib
import io
import json
import os
import random
import string
import tracemalloc
import unittest
from datetime import date
from unittest import mock
from urllib.parse import quote, quote_plus
from xml.sax.saxutils import escape

import support
import old_secrets
import scan
from findings import CheckResult, Finding, load, merge, rank_secrets, save


def fake_password():
    """Has characters that look different in a web address, and is too random to be a word."""
    return "Vq7#m%2K!d8&w" + "".join(random.choices(string.ascii_letters + string.digits, k=12))


def fake_private_key(kind, *lines):
    """Put together here, so that a scanner doesn't take this file for a leak."""
    dashes = "-" * 5
    return "\n".join([f"{dashes}BEGIN {kind}PRIVATE KEY{dashes}", *lines, f"{dashes}END {kind}PRIVATE KEY{dashes}"])


class OldSecretTest(support.ProjectTest):
    folder_name = "projet été"

    def setUp(self):
        super().setUp()
        self.value, self.other = fake_password(), fake_password()
        self.seen_by_scanner = ([], None)  # what betterleaks would find in the files now
        scanner = mock.patch.object(scan, "places_in_files", lambda project, finding: self.seen_by_scanner)
        scanner.start()
        self.addCleanup(scanner.stop)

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
        saved = "".join(file.read_text(encoding="utf-8") for file in (self.project / ".survol").iterdir()
                        if file.is_file())  # a copy for an undo is a folder further down
        for value in (self.value, quote(self.value, safe=""), self.other):
            self.assertNotIn(value, output + saved)

    def text(self, path):
        return (self.project / path).read_bytes().decode("utf-8")

    def link(self, path, target, is_folder=False):
        """Windows only lets some users make links."""
        try:
            (self.project / path).symlink_to(target, target_is_directory=is_folder)
        except OSError:
            self.skipTest("this computer doesn't allow links")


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

    def places(self):
        return old_secrets.search(self.project, self.value).places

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
        self.assertEqual(self.places(), [".survol/undo/settings.py:1"])

    def test_value_is_found_however_it_was_written(self):
        self.value = 'q"\\' + self.value  # a value that JSON has to escape
        self.write("old.json", json.dumps({"password": self.value}))
        self.assertEqual(self.places(), ["old.json:1"])
        (self.project / "old.json").write_bytes(f"one\ntwo {self.value}\n".encode("utf-16"))  # what PowerShell writes
        self.assertEqual(self.places(), ["old.json:2"])

    def test_encoded_value_is_found_however_it_was_encoded(self):
        self.value = "Pässw0rd!/a&b #+€"
        web = quote(self.value, safe="")
        for name, content in (
            ("what Python writes", web.encode()),
            ("small letters", web.lower().replace("p%c3%a4ssw", "P%c3%a4ssw").encode()),
            ("JavaScript leaves some signs", quote(self.value, safe="!'()*").encode()),
            ("a web address keeps the slash", quote(self.value).encode()),
            ("a form writes + for a space", quote_plus(self.value).encode()),
            ("twice", quote(web, safe="").encode()),
            ("XML", escape(self.value).encode()),
            ("XML with numbers", self.value.replace("&", "&#38;").replace("!", "&#x21;").encode()),
            ("PHP", json.dumps(self.value).replace("/", "\\/").encode()),
            ("JSON inside JSON", json.dumps(json.dumps({"p": self.value})).encode()),
            ("Go", json.dumps(self.value).replace("&", "\\u0026").encode()),
            ("Java settings", self.value.replace("!", "\\!").replace("#", "\\#").encode()),
            ("old Windows text", self.value.encode("cp1252")),
            ("PowerShell", ("one\ntwo " + self.value).encode("utf-16")),
        ):
            with self.subTest(name=name):
                (self.project / "x.txt").write_bytes(b"first\n" + content + b"\nlast\n")
                self.assertEqual([place.partition(":")[0] for place in self.places()], ["x.txt"])
        (self.project / "x.txt").write_bytes(web.replace("w0rd", "w0rt").encode())
        self.assertEqual(self.places(), [])

    def test_backslashes_in_the_value(self):
        for in_code, elsewhere in (("a1\\\\b2", "a1\\b2"), ("a1\\\"b2", 'a1"b2'), ("a1\\b2", "a1%5Cb2"),
                                   ("a1b2\\", "a1b2")):
            self.value = in_code
            self.write("x.txt", elsewhere)
            self.assertEqual(self.places(), ["x.txt:1"], in_code)

    def test_value_with_many_signs_is_looked_for_in_no_time(self):
        self.value = "\\" * 30 + "!" * 30 + "a"
        self.write("x.txt", "\\" * 300_000 + "a" + "!" * 300_000 + "a")
        with mock.patch.object(old_secrets, "TIME_LIMIT", 20):
            self.assertFalse(old_secrets.search(self.project, self.value).out_of_time)

    def test_value_across_two_blocks_is_found(self):
        with mock.patch.object(old_secrets, "BLOCK", 64):
            for before in range(20, 70):
                for way in (self.value, quote(self.value, safe="")):
                    self.write("big.log", "\n" * 9 + "x" * before + "\n" * 9 + way + "y" * 90)
                    self.assertEqual(self.places(), ["big.log:19"], before)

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

        def project_files(folder, unopened=None, links=None):
            if unopened is not None:
                unopened.append(self.project / "locked")
            return real(folder, unopened, links)

        with mock.patch.object(old_secrets, "project_files", project_files):
            exit_code, output = self.run_command("changed", self.identifier)
            self.assertEqual(exit_code, 2)
            self.assertIn("- locked couldn't be read", output)
            exit_code, output = self.run_command("swap", self.identifier, "DB_PASSWORD")
            self.assertEqual(exit_code, 1)
            self.assertIn("- locked couldn't be read", output)

    def test_what_only_the_scanner_can_read_keeps_it_urgent(self):
        """It looks inside archives and decodes base64. A search for the value can't."""
        self.seen_by_scanner = (["build/app.jar!settings.properties:51"], None)
        exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 1)
        self.assertIn("- build/app.jar!settings.properties:51\n", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_scanner_that_couldnt_look_keeps_it_urgent(self):
        self.seen_by_scanner = ([], "betterleaks isn't installed")
        exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 2)
        self.assertIn("betterleaks isn't installed", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_each_place_is_named_once_with_what_to_do_there(self):
        """The new value must never be written into a file that git keeps."""
        self.write(".env", "DB_PASSWORD=<V>\n")
        self.write("settings.py", 'p = "<V>"\n')
        self.write(".survol/undo/SV-1/before/old.js", "x\n")
        self.seen_by_scanner = ([".env:1", "settings.py:1"], None)
        exit_code, output = self.run_command("changed", self.identifier)
        self.assertEqual(exit_code, 1)
        self.assertRegex(output, r"never[^\n]*new[^\n]*\n- settings.py:1\n")
        self.assertRegex(output, r"need the new value[^\n]*\n- .env:1\n")
        self.assertEqual((output.count(".env"), output.count("settings.py")), (1, 1))

    def test_ordinary_word_may_be_something_else(self):
        for value, said in (("postgres", True), (self.value, False)):
            self.value = value
            self.write("app.properties", "a=1\ndb.password=<V>\n")
            identifier = self.save(self.leak("app.properties", 2))
            _, output = self.run_command("changed", identifier)
            self.assertEqual("something else" in output, said)

    def test_tier_that_isnt_urgent_is_named_as_it_is(self):
        self.write("tests/test_a.py", 'password = "<V>"\n')
        identifier = self.save(self.leak("tests/test_a.py"))
        _, output = self.run_command("changed", identifier)
        self.assertIn("stays low", output)

    def test_link_out_of_the_project_keeps_it_urgent(self):
        shared = self.outside / "shared"
        shared.mkdir()
        (shared / "x.env").write_text("DB_PASSWORD=1\n", encoding="utf-8")
        for name, target, is_folder in ((".env", shared / "x.env", False), ("logs", shared, True)):
            with self.subTest(name=name):
                self.link(name, target, is_folder)
                exit_code, output = self.run_command("changed", self.identifier)
                self.assertEqual(exit_code, 2)
                self.assertIn(f"- {name} is a link that leads out of the project", output)
                self.assertEqual(self.saved().tier, "urgent")
                (self.project / name).rmdir() if is_folder and os.name == "nt" else (self.project / name).unlink()

    def test_link_inside_the_project_or_to_nowhere_is_no_problem(self):
        self.link("again.properties", self.project / "app.properties")
        self.link("gone", self.project.parent / "nothing-here")
        self.assertEqual(self.run_command("changed", self.identifier)[0], 0)

    def test_place_outside_the_project_is_never_read(self):
        outside = self.project.parent / "outside.py"
        outside.write_text(f'p = "{self.value}"\n', encoding="utf-8")
        self.addCleanup(outside.unlink)
        [finding] = merge([self.leak("../outside.py")])
        self.assertIsNone(old_secrets.old_value(self.project, finding))

    def test_log_with_the_secret_on_many_lines_stays_small_in_memory(self):
        """One copy of the whole log for every line would fill the computer's memory."""
        self.write("logs/app.log", ("login with <V> ok\n" + "x" * 5000 + "\n") * 400)  # 2 MB
        places = [f"logs/app.log:{line}" for line in range(1, 800, 2)]
        for value, found in ((self.value, True), ("another", False)):
            [finding] = merge([self.leak("gone.py", ignored_places=places,
                                         key=hashlib.sha256(value.encode()).hexdigest())])
            tracemalloc.start()
            self.assertEqual(old_secrets.old_value(self.project, finding) is not None, found)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertLess(peak, 12_000_000)

    def test_password_above_a_private_key(self):
        for before in ("", f"c = '{'-' * 5}BEGIN CERTIFICATE'; "):
            self.write("both.py", f'{before}p = "<V>"\nk = """{fake_private_key("", "abcd")}"""\n')
            [finding] = merge([self.leak("both.py")])
            self.assertEqual(old_secrets.old_value(self.project, finding).value, self.value)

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
        self.assertIn("close the alert on GitHub", output)
        self.assertNotIn("never committed", output)
        self.assertEqual(self.saved().tier, "urgent")

    def test_secret_that_was_never_committed_needs_a_recheck_instead(self):
        self.write("new.py", "p = None\n")
        exit_code, output = self.run_command("changed", self.save(self.leak("new.py")))
        self.assertEqual(exit_code, 2)
        self.assertIn("Recheck can say", output)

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
