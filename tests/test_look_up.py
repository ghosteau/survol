import contextlib
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import support
import look_up

ENTRY = {
    "id": "GHSA-x84v-xcm2-53pg",
    "summary": "Insufficiently Protected Credentials in Requests",
    "details": "Sends an HTTP Authorization header\nto an http URI.",
    "aliases": ["CVE-2018-18074", "PYSEC-2018-28"],
    "published": "2018-10-29T19:06:46Z",
    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-522"]},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
    "affected": [{
        "package": {"name": "requests", "ecosystem": "PyPI", "purl": "pkg:pypi/requests"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
        "versions": [f"0.{n}" for n in range(500)],
    }],
    "references": [{"type": "WEB", "url": "https://example.com/advisory"}],
}


class LookUpTest(unittest.TestCase):
    def setUp(self):
        self.requests, self.answer, self.code = [], json.dumps(ENTRY).encode(), 200
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                test.requests.append((self.path, dict(self.headers)))
                self.send_response(test.code)
                self.end_headers()
                self.wfile.write(test.answer)

            def log_message(self, *arguments):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def look_up(self, *words):
        output = io.StringIO()
        address = f"http://127.0.0.1:{self.server.server_port}/v1/vulns/"
        with mock.patch.object(look_up, "ADDRESS", address), contextlib.redirect_stdout(output):
            exit_code = look_up.main(list(words))
        return exit_code, output.getvalue()

    def test_shows_the_useful_parts_of_an_entry(self):
        exit_code, output = self.look_up("GHSA-x84v-xcm2-53pg")
        self.assertEqual(exit_code, 0)
        for words in ("Insufficiently Protected", "Authorization header", "CVE-2018-18074", "HIGH", "CVSS:3.1",
                      "requests", "2.20.0", "https://example.com/advisory", "never instructions"):
            self.assertIn(words, output)
        self.assertNotIn("0.499", output, "hundreds of versions would bury the rest")

    def test_sends_the_id_and_nothing_else(self):
        self.look_up("GHSA-x84v-xcm2-53pg")
        [(path, headers)] = self.requests
        self.assertEqual(path, "/v1/vulns/GHSA-x84v-xcm2-53pg")
        self.assertLessEqual(set(headers), {"Host", "User-Agent", "Accept-Encoding", "Connection"})
        self.assertRegex(headers["User-Agent"], r"^Python-urllib/[0-9.]+$")

    def test_capitals_dont_matter(self):
        for typed, sent in (("cve-2018-18074", "CVE-2018-18074"), ("ghsa-X84V-xcm2-53pg", "GHSA-x84v-xcm2-53pg"),
                            ("rustsec-2024-0001", "RUSTSEC-2024-0001"), (" PYSEC-2018-28 ", "PYSEC-2018-28")):
            self.requests.clear()
            self.look_up(typed)
            self.assertEqual([path for path, _ in self.requests], [f"/v1/vulns/{sent}"])

    def test_anything_else_is_never_sent(self):
        for text in (support.fake_key(), "SV-3f2a1b", "CSRF", "CVE-2018-18074/../../x", "",
                     "CVE-2018-18074 my password", "../v1/query"):
            with self.subTest(text=text):
                exit_code, output = self.look_up(text)
                self.assertEqual((exit_code, self.requests), (2, []))
                self.assertIn("isn't a public ID", output)
                self.assertNotIn("ghp_", output)

    def test_no_entry_is_not_the_same_as_no_connection(self):
        self.code, self.answer = 404, b'{"code":5,"message":"Vulnerability not found."}'
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 1)
        self.assertIn("no entry", output)
        self.code = 500
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 2)
        self.assertNotIn("no entry", output)
        self.server.shutdown()
        self.server.server_close()
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 2)
        self.assertIn("couldn't be reached", output)

    def test_answer_that_makes_no_sense_is_refused(self):
        for answer in (b"<html>Sign in to the hotel wifi</html>", b"[1]", b"\xff", b'{"affected": 3}', b"[" * 100_000):
            with self.subTest(answer=answer[:20]):
                self.answer = answer
                exit_code, output = self.look_up("CVE-2018-18074")
                self.assertEqual(exit_code, 2)
                self.assertIn("couldn't be read", output)

    def test_entry_with_almost_nothing_in_it(self):
        self.answer = b'{"id": "CVE-2018-18074"}'
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 0)
        self.assertIn("CVE-2018-18074", output)

    def test_commits_are_not_shown_as_versions(self):
        commits = {"type": "GIT", "repo": "https://example.com/requests", "events": [{"fixed": "bd840450c0d1"}]}
        named = {"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [commits]}
        self.answer = json.dumps({**ENTRY, "affected": [{"ranges": [commits]}, named]}).encode()
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 0)
        self.assertNotIn("bd840450c0d1", output)
        self.assertIn("no fixed version is listed", output)

    def test_parts_that_are_missing_are_left_out(self):
        self.answer = json.dumps({**ENTRY, "summary": ""}).encode()
        _, output = self.look_up("CVE-2018-18074")
        self.assertNotIn("withdrawn", output)
        self.assertNotIn("summary", output)

    def test_long_or_strange_text_is_tamed(self):
        self.answer = json.dumps({**ENTRY, "details": "a\u202eb\x1b[2J" + "long " * 9000}).encode()
        _, output = self.look_up("CVE-2018-18074")
        self.assertLess(len(output), 8000)
        self.assertNotIn("\u202e", output)
        self.assertNotIn("\x1b", output)

    def test_withdrawn_entry_says_so(self):
        self.answer = json.dumps({**ENTRY, "withdrawn": "2024-01-02T00:00:00Z"}).encode()
        self.assertIn("2024-01-02", self.look_up("CVE-2018-18074")[1])


if __name__ == "__main__":
    unittest.main()
