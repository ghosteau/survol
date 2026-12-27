import hashlib
import json
import os
import tracemalloc
import unittest
from unittest import mock
from urllib.parse import quote

import support
import files
import old_secrets
import swap_secrets
from findings import Finding, merge
from test_old_secrets import OldSecretTest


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
            ("a.py", "import os\nx = 'été'; p = '<V>'\n", "import os\nx = 'été'; p = os.environ['DB_PASSWORD']\n"),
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
        with mock.patch.object(swap_secrets, "LONGEST_SOURCE", 20):
            exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
        self.assertEqual((exit_code, self.text("a.py")), (1, before))
        self.assertIn("- a.py:3\n", output.split("Left to you")[1])

    def test_huge_file_in_the_history_is_never_loaded(self):
        self.write("old.log", "<V>\n")
        [finding] = merge([self.leak_in_history("old.log")])
        (self.project / "old.log").unlink()
        self.assertEqual(old_secrets.old_value(self.project, finding).value, self.value)
        with mock.patch.object(old_secrets, "LARGEST_TEXT", 10):
            self.assertIsNone(old_secrets.old_value(self.project, finding))

    def test_file_that_cant_be_written_is_left_to_the_user(self):
        for name in ("a.py", "b.py"):
            self.write(name, 'p = "<V>"\n')
        (self.project / "a.py").chmod(0o444)
        self.addCleanup((self.project / "a.py").chmod, 0o644)
        exit_code, output = self.run_command("swap", self.save(self.leak("a.py")), "DB_PASSWORD", "--write")
        self.assertEqual(exit_code, 1, output)
        self.assertIn("- a.py:1\n", output.split("Left to you")[1])
        self.assertNotIn("a.py:1: the secret becomes", output)
        self.assertIn("b.py:3: the secret becomes", output)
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

    def leak_that_only_env_still_uses(self, env, name=".env", old="db.password=<V>\n"):
        """The code was corrected long ago. Git remembers the value, and an ignored file still holds it."""
        self.write("application.properties", old)
        self.write(".gitignore", f"{name}\n")
        finding = self.leak_in_history("application.properties")
        self.write("application.properties", "db.password=${STORE_PASSWORD}\n")
        self.write(name, env)
        return self.save(finding)

    def test_name_in_an_env_file_says_what_the_code_uses_now(self):
        for name in (".env", ".env.local", "api/dev.env"):
            with self.subTest(name=name):
                identifier = self.leak_that_only_env_still_uses("DB_USER=sam\nexport STORE_PASSWORD='<V>'\n", name)
                exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD")
                self.assertEqual(exit_code, 0)
                self.assertIn("It is called STORE_PASSWORD there", output)
                self.assertIn("Other files use that name or DB_PASSWORD: application.properties:1\n", output)
                self.assertIn(f"- {name}:2\n", output.split("need the new value")[1])
                (self.project / name).unlink()

    def test_name_in_another_ignored_file_isnt_a_variable(self):
        identifier = self.leak_that_only_env_still_uses("password: <V>\n", "server.log")
        self.assertNotIn("It is called", self.run_command("swap", identifier, "DB_PASSWORD")[1])

    def test_ordinary_word_in_an_env_file_is_only_named_where_it_is_the_secret(self):
        self.value = "".join(("post", "gres"))
        self.assertFalse(old_secrets.is_one_of_a_kind(self.value))
        identifier = self.leak_that_only_env_still_uses("STORE_USER=<V>\nSTORE_PASSWORD=<V>\n",
                                                        old="store.password=<V>\n")
        _, output = self.run_command("swap", identifier, "DB_PASSWORD")
        self.assertIn("It is called STORE_PASSWORD there", output)

    def test_env_file_is_never_changed_even_if_it_looks_like_code(self):
        identifier = self.leak_that_only_env_still_uses("STORE_PASSWORD = '<V>'\n", ".env.py")
        _, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
        self.assertIn("It is called STORE_PASSWORD there", output)
        self.assertEqual(self.text(".env.py"), f"STORE_PASSWORD = '{self.value}'\n")

    def test_lines_are_numbered_as_they_are_after_the_change(self):
        text = '# one\nif a:\n    p = "<V>"\nq = "x <V>"\n'
        for write, first in ((False, 3), (True, 5)):
            exit_code, output = self.swap("a.py", text, line=3, write=write)
            self.assertEqual(exit_code, 1)
            self.assertIn(f"- a.py:{first}: the secret becomes", output)
            self.assertIn(f"- a.py:{first + 1}\n", output.split("Left to you")[1])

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

    # inside a longer text ----------------------------------------------------

    def assert_left_alone(self, path, before):
        line = before[:before.index("<V>")].count("\n") + 1
        exit_code, output = self.swap(path, before, line)
        self.assertEqual((exit_code, self.text(path)), (1, before.replace("<V>", self.value)), output)
        self.assertIn(f"{path}:{line}", output.split("Left to you")[1])
        (self.project / path).unlink()

    def test_quotes_inside_a_longer_text_are_not_a_spot(self):
        """`"... password='x' ..."` would become a text with code in it, and nobody would see it."""
        for path, before in (
            ("db.py", "import os\nconnect(\"host=db password='<V>' user=shop\")\n"),
            ("db.py", "run(\"ALTER USER shop PASSWORD '<V>';\")\n"),
            ("make.py", 'T = """\npassword = "<V>"\n"""\n'),
            ("make.py", "body = '{\"password\": \"<V>\"}'\n"),
            ("make.py", 'x = 1  # it was "<V>"\n'),
            ("db.js", "connect(\"host=db password='<V>' user=shop\");\n"),
            ("db.js", "const b = '{\"password\": \"<V>\", \"u\": 1}';\n"),
            ("db.js", 'const t = `\npassword = "<V>"\n`;\n'),
            ("db.js", 'const t = `${user} and "<V>"`;\n'),
            ("db.js", 'login(); // it was "<V>"\n'),
            ("db.js", '/*\n  "<V>"\n*/\n'),
            ("db.js", "s.replace(/\"/g, \"'\") + 'a \"<V>\" b' + t.replace(/'/g, 1);\n"),
            ("db.ts", "const t = `a ${f({b: `c`})} \"<V>\"`;\n"),
            ("A.java", 'String b = """\n  {"password": "<V>"}\n  """;\n'),
            ("A.java", '/* "<V>" */\n'),
            ("A.kt", 'val b = """ "<V>" """\n'),
            ("A.kt", 'val b = "${if (a) "x" else "<V>"}"\n'),
            ("A.kt", 'val b = "${f(""" "<V>" """)}"\n'),
            ("A.kt", 'val b = "${f(""" "<V>" "x""")}" // "\n'),
        ):
            with self.subTest(path=path, before=before):
                self.assert_left_alone(path, before)

    def test_code_that_cant_be_followed_is_left_alone(self):
        for path, before in (
            ("a.js", 'if (x) /"/.test(y); login("<V>"); z = \'"\';\n'),
            ("a.js", "const t = `never closed;\nlogin('<V>');\n"),
            ("a.js", "it's broken\nlogin('<V>');\n"),
            ("a.js", "}\nlogin('<V>');\n"),
            ("a.js", "const half = (a + b) / 2; login('<V>'); const c = d / e;\n"),
            ("a.js", "login('<V>'); /* never closed\n"),
            ("a.js", "login('<V>'); const t = `never closed;\n"),
            ("a.js", "login('<V>'); if (x) {\n"),
            ("a.js", "x = / login('<V>');\n"),
            ("A.java", "char c = 'never closed;\nlogin(\"<V>\");\n"),
        ):
            with self.subTest(before=before):
                self.assert_left_alone(path, before)

    def test_quotes_elsewhere_dont_get_in_the_way(self):
        for path, before in (
            ("a.js", "// don't\n/* \"it's\" */\nlogin('<V>');\n"),
            ("a.js", "const r = /[\"'`/]/g; const s = x.split(/\\//);\nreturn /'/.test(x) ? 1 : login('<V>');\n"),
            ("a.js", "const t = `a ${b ? `c ${d({e: 1})}` : ''} it's`; login('<V>');\n"),
            ("a.js", "const u = `${login('<V>')}`;\n"),
            ("a.js", "const half = (a + b) / 2;\nlogin('<V>'); const c = d[0] / e / 2 + 'a/b';\n"),
            ("a.js", "const c = d[0] / 2 + login('<V>') / 3;\n"),
            ("a.js", "function f() { return login('<V>'); }\n"),
            ("a.js", "#!/usr/bin/env node\nconst s = 'it\\'s \\\nmore'; login('<V>');\n"),
            ("A.java", "char c = '\"'; char d = '\\'';\nlogin('<V>');\n".replace("'<V>'", '"<V>"')),
        ):
            with self.subTest(before=before):
                line = before[:before.index("<V>")].count("\n") + 1
                exit_code, output = self.swap(path, before, line)
                new = "process.env.DB_PASSWORD" if path == "a.js" else 'System.getenv("DB_PASSWORD")'
                after = before.replace("'<V>'", new).replace('"<V>"', new)
                self.assertEqual((exit_code, self.text(path)), (0, after), output)
                (self.project / path).unlink()

    def test_value_that_the_program_reads_differently_is_left_alone(self):
        for path, before, value in (("a.js", "login('<V>');\n", "k7Qv\\x41mZ2pWv9TbR4n"),
                                    ("A.kt", 'val p = "<V>"\n', "k7Q$mZ2pWv9TbR4nX8cJ5d")):
            with self.subTest(path=path):
                self.value = value
                self.assert_left_alone(path, before)

    # a password that is an ordinary word --------------------------------------

    def test_word_without_a_name_is_meant_where_the_scanner_found_it(self):
        self.value = "postgres"
        exit_code, output = self.swap("a.js", "send('<V>');\n")
        self.assertEqual((exit_code, self.text("a.js")), (0, "send(process.env.DB_PASSWORD);\n"), output)
        self.assert_left_alone("b.js", "send('x <V>');\n")
        self.assertIn("something else", self.swap("c.js", "send('<V>', '<V>');\n")[1])

    def test_word_that_was_encoded_is_the_secret(self):
        self.value = "shop/2024"
        self.write("deploy.sh", f"psql postgresql://admin:{quote(self.value, safe='')}@db/shop\n")
        _, output = self.swap("a.js", "const password = '<V>';\n")
        self.assertIn("- deploy.sh:1\n", output.split("Left to you")[1])
        self.assertNotIn("something else", output)

    def test_same_word_with_another_job_stays(self):
        """Otherwise the new password would also become the user name and the host."""
        self.value = "postgres"
        env = 'os.environ["DB_PASSWORD"]'
        for path, before, line, after in (
            ("pg.py", 'import os\nUSER = "<V>"\nPASSWORD = "<V>"\nENGINE = "<V>"\n', 3,
             f'import os\nUSER = "<V>"\nPASSWORD = {env}\nENGINE = "<V>"\n'),
            ("pg.py", 'import os\nconnect("<V>", user="<V>", password="<V>")\n', 2,
             f'import os\nconnect("<V>", user="<V>", password={env})\n'),
            ("pg.js", "const user = '<V>', dbPassword = '<V>';\n", 1,
             "const user = '<V>', dbPassword = process.env.DB_PASSWORD;\n"),
            ("application.properties", "db.username=<V>\ndb.password=<V>\n", 2,
             "db.username=<V>\ndb.password=${DB_PASSWORD}\n"),
        ):
            with self.subTest(before=before):
                exit_code, output = self.swap(path, before, line)
                self.assertEqual((exit_code, self.text(path)), (1, after.replace("<V>", self.value)), output)
                self.assertIn(f"- {path}:", output.split("may be something else")[1])
                (self.project / path).unlink()

    def assert_value_is_nowhere_in(self, output):
        if self.value != "postgres":  # a word that Survol's own files may hold
            super().assert_value_is_nowhere_in(output)

    def test_same_word_in_other_files_needs_the_same_name(self):
        self.value = "postgres"
        self.write("a_same.py", 'import os\nself.db_password = "<V>"\nconnect(password="<V>")\n')
        self.write("b_other.py", 'redis_password = "<V>"\nprint("<V>")\n')
        self.write("notes.md", "We use <V>.\n")
        exit_code, output = self.swap("settings.py", 'import os\nDB_PASSWORD = "<V>"\n', line=2)
        self.assertEqual(exit_code, 1)
        self.assertNotIn("postgres", self.text("a_same.py") + self.text("settings.py"))
        self.assertNotIn("os.environ", self.text("b_other.py"))
        unsure = output.split("may be something else")[1]
        for place in ("b_other.py:1", "b_other.py:2", "notes.md:1"):
            self.assertIn(f"- {place}\n", unsure)
        self.assertIn("It is called DB_PASSWORD, password, self.db_password there", output)

    def test_which_values_are_too_random_to_be_a_word(self):
        for value in (support.fake_key(), "0f8a5f167f44f4964e6c998dee827110c", self.value,
                      "wJalrXUtnFEMI/K7MDENG+bPxRfiCYzz8q3Lm0Tz"):
            self.assertTrue(old_secrets.is_one_of_a_kind(value), value)
        for value in ("postgres", "Shop48213", "redis-cache-1", "shop-db.eu-west-1.rds.example.com",
                      "ShopDatabaseServer2024", "2026-12-26T10:00:00", "correcthorsebatterystaple", ""):
            self.assertFalse(old_secrets.is_one_of_a_kind(value), value)

    # names -------------------------------------------------------------------

    def test_another_secret_is_never_shown_as_a_name(self):
        for self.other in (support.fake_key(), "Shop48213"):
            first = self.leak("a.py")
            second = self.leak("a.py", key=hashlib.sha256(self.other.encode()).hexdigest(), rule="github-pat")
            self.write("a.py", 'NEW_FOR_OLD = {"<O>": "<V>"}\n')
            _, output = self.run_command("swap", self.save(first, second), "DB_PASSWORD")  # it looks for both
            self.assertNotIn("It is called", output)

    def test_name_that_looks_like_a_key_is_never_shown(self):
        self.other = "AKIA" + "QZDXKWJ7" * 2
        self.write("a.py", 'PAIR = {"<O>": "<V>"}\n')
        _, output = self.run_command("swap", self.save(self.leak("a.py")), "DB_PASSWORD")
        self.assertNotIn("It is called", output)

    # the file stays whole ----------------------------------------------------

    def test_python_that_would_break_is_repaired_or_left(self):
        exit_code, _ = self.swap("a.py", 'KEY = "<V>"\nimport os\nprint(KEY)\n')
        self.assertEqual(exit_code, 0)
        self.assertEqual(self.text("a.py"), 'import os\n\nKEY = os.environ["DB_PASSWORD"]\nimport os\nprint(KEY)\n')
        self.assert_left_alone("b.py", 'from __future__ import annotations; KEY = "<V>"\n')
        self.assert_left_alone("c.py", 'match x:\n    case "<V>":\n        pass\n')
        self.assert_left_alone("d.py", 'import os\ndef f():\n    p = "<V>"\n    global os\n')
        self.assert_left_alone("e.py", '"<V>"\nx = 1\n')  # the import would come after its first use

    def test_mixed_line_ends_stay_as_they_are(self):
        before = b'import sys\nA = 1\r\nB = 2\nKEY = "<V>"\nC = 3\r\n'
        (self.project / "a.py").write_bytes(before.replace(b"<V>", self.value.encode()))
        self.assertEqual(self.run_command("swap", self.save(self.leak("a.py", 4)), "DB_PASSWORD", "--write")[0], 0)
        self.assertEqual((self.project / "a.py").read_bytes(),
                         b'import os\nimport sys\nA = 1\r\nB = 2\nKEY = os.environ["DB_PASSWORD"]\nC = 3\r\n')

    def test_full_disk_leaves_the_file_whole(self):
        self.write("a.py", 'p = "<V>"\n')
        before, identifier = self.text("a.py"), self.save(self.leak("a.py"))

        def fail(*arguments):
            raise OSError(28, "No space left on device")

        for step in ("fsync", "replace"):
            with self.subTest(step=step), mock.patch.object(files.os, step, fail):
                exit_code, output = self.run_command("swap", identifier, "DB_PASSWORD", "--write")
            self.assertEqual((exit_code, self.text("a.py")), (1, before))
            self.assertIn("- a.py:1\n", output.split("Left to you")[1])
            self.assertEqual(sorted(file.name for file in self.project.iterdir()), [".survol", "a.py"])

    @unittest.skipIf(os.name == "nt", "Windows has no such permissions")
    def test_permissions_stay(self):
        self.write("a.py", 'p = "<V>"\n').chmod(0o751)
        self.run_command("swap", self.save(self.leak("a.py")), "DB_PASSWORD", "--write")
        self.assertIn("os.environ", self.text("a.py"))
        self.assertEqual((self.project / "a.py").stat().st_mode & 0o777, 0o751)

    # what is said about the rest ---------------------------------------------

    def test_copies_for_an_undo_stay_and_are_named(self):
        self.write(".survol/undo/SV-1/before/a.js", "login('<V>');\n")
        self.write(".env", "DB_PASSWORD=<V>\n")
        exit_code, output = self.swap("a.py", 'import os\np = "<V>"\n', line=2)
        self.assertEqual(exit_code, 0, output)
        self.assertEqual(self.text(".survol/undo/SV-1/before/a.js"), f"login('{self.value}');\n")
        self.assertRegex(output, r"undo[^\n]*\n- .survol/undo/SV-1/before/a.js:1\n")
        self.assertRegex(output, r"new value[^\n]*\n- .env:1\n")

    def test_unfinished_search_never_says_that_no_file_holds_it(self):
        self.write("a.py", 'p = "<V>"\n')
        finding = self.leak_in_history("a.py")
        self.write("a.py", "p = None\n")
        with mock.patch.object(old_secrets, "TIME_LIMIT", -1):
            exit_code, output = self.run_command("swap", self.save(finding), "DB_PASSWORD")
        self.assertEqual(exit_code, 1)
        self.assertIn("No file that Survol could read holds it", output)

    def test_place_that_only_the_scanner_can_read_is_named(self):
        self.write("config.py", 'TOKEN = "<V>"\n')
        (self.project / "app.jar").write_bytes(b"PK")
        finding = self.leak_in_history("config.py", ignored_places=["app.jar!a.properties:51", "gone.jar!a:2"])
        self.write("config.py", "TOKEN = None\n")
        exit_code, output = self.run_command("swap", self.save(finding), "GITHUB_TOKEN")
        self.assertEqual(exit_code, 1)
        self.assertNotIn("No file in the project holds it", output)
        self.assertIn("- app.jar!a.properties:51\n", output)
        self.assertNotIn("gone.jar", output)

    def test_many_big_files_are_never_in_memory_together(self):
        text = "x = 1\n" + "# " + "y" * 200_000 + "\n"
        for number in range(40):
            self.write(f"part{number}.js", text.replace("#", "//") + "login('<V>');\n")
        identifier = self.save(self.leak("part0.js", 3))
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        exit_code, _ = self.run_command("swap", identifier, "DB_PASSWORD")
        self.assertEqual(exit_code, 0)
        self.assertLess(tracemalloc.get_traced_memory()[1], 6_000_000)


if __name__ == "__main__":
    unittest.main()
