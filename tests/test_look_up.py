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
        self.others = {}  # answers for other IDs, or a code
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                test.requests.append((self.path, dict(self.headers)))
                answer = test.others.get(self.path.rpartition("/")[2], test.answer)
                self.send_response(answer if isinstance(answer, int) else test.code)
                self.end_headers()
                self.wfile.write(b"" if isinstance(answer, int) else answer)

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
        commits = {"type": "GIT", "repo": "https://example.com/requests", "events": [{"introduced": "0"}, {"fixed": "bd840450c0d1"}]}
        named = {"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [commits]}
        self.answer = json.dumps({**ENTRY, "affected": [{"ranges": [commits]}, named]}).encode()
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 0)
        self.assertNotIn("bd840450c0d1", output)
        self.assertIn("no fixed version is listed", output)

    def packages(self, *affected):
        """The lines about packages, for an entry with these (name, events) pairs."""
        self.answer = json.dumps({**ENTRY, "affected": [
            {"package": {"name": name, "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": events}]}
            for name, events in affected
        ]}).encode()
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 0)
        return [line for line in output.splitlines() if "package" in line]

    def test_every_range_of_a_package_is_shown_with_its_start(self):
        """Someone on 16.0.1 must not read "fixed in 15.4.8" and feel safe."""
        ranges = [("15.0.0", "15.0.5"), ("15.1.0", "15.1.9"), ("15.2.0", "15.2.6"), ("15.3.0", "15.3.6"),
                  ("15.4.0", "15.4.8"), ("15.5.0", "15.5.7"), ("16.0.0", "16.0.7")]
        [line] = self.packages(*(("next", [{"introduced": a}, {"fixed": b}]) for a, b in ranges))
        for first, fixed in ranges:
            self.assertIn(f"from {first}, fixed in {fixed}", line)

    def test_ranges_with_another_shape(self):
        for events, words in (
            ([{"introduced": "0"}, {"fixed": "2.0"}], "from the first version, fixed in 2.0"),
            ([{"introduced": "1.0"}], "from 1.0, no fixed version is listed"),
            ([{"introduced": "1.0"}, {"last_affected": "1.4"}], "from 1.0 up to and including 1.4"),
            ([{"introduced": "1.0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.3"}],
             "from 1.0, fixed in 1.2; from 2.0, fixed in 2.3"),
            ([{"introduced": "1.0"}, {"introduced": "2.0"}, {"fixed": "2.3"}],
             "from 1.0, no fixed version is listed; from 2.0, fixed in 2.3"),
        ):
            with self.subTest(events=events):
                self.assertIn(words, self.packages(("next", events))[0])

    def test_versions_without_a_range_are_shown(self):
        self.answer = json.dumps({**ENTRY, "affected": [
            {"package": {"name": "evil", "ecosystem": "npm"}, "versions": ["1.0.1", "1.0.2"]}
        ]}).encode()
        self.assertIn("1.0.1, 1.0.2", self.look_up("CVE-2018-18074")[1])

    def test_packages_that_dont_fit_are_still_named(self):
        lines = self.packages(*((f"part-{n}", [{"introduced": "0"}, {"fixed": "2.0"}]) for n in range(30)))
        self.assertLess(len(lines), 15)
        self.assertIn("20 more packages", lines[-1])
        self.assertIn("part-29", lines[-1])

    def test_entry_without_packages_is_completed_from_its_other_name(self):
        """The CVE entry is what people paste, and it often names no package and no severity."""
        short = {"id": "CVE-2018-18074", "details": "Short.", "aliases": ["PYSEC-2018-28", "GHSA-x84v-xcm2-53pg"],
                 "affected": [{"ranges": [{"type": "GIT", "events": [{"fixed": "bd840450c0d1"}]}]}]}
        self.answer = json.dumps(short).encode()
        self.others = {"GHSA-x84v-xcm2-53pg": json.dumps(ENTRY).encode()}
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual(exit_code, 0)
        for words in ("details: Short.", "Insufficiently Protected", "HIGH", "requests", "fixed in 2.20.0",
                      "GHSA-x84v-xcm2-53pg also says"):
            self.assertIn(words, output)
        self.assertEqual(output.count("details: "), 1, "what the first entry says isn't replaced or repeated")
        self.assertEqual([path for path, _ in self.requests],
                         ["/v1/vulns/CVE-2018-18074", "/v1/vulns/GHSA-x84v-xcm2-53pg"])

    def test_other_name_that_cant_be_looked_up_is_said(self):
        for answer in (404, 500, b"<html>"):
            self.answer = json.dumps({"id": "CVE-2018-18074", "aliases": ["GHSA-x84v-xcm2-53pg"]}).encode()
            self.others = {"GHSA-x84v-xcm2-53pg": answer}
            with self.subTest(answer=answer):
                exit_code, output = self.look_up("CVE-2018-18074")
                self.assertEqual(exit_code, 0)
                self.assertRegex(output, "names no package.*GHSA-x84v-xcm2-53pg couldn't be looked up")

    def test_strange_other_name_is_never_sent(self):
        self.answer = json.dumps({"id": "CVE-2018-18074", "aliases": ["../../query?x=1", 3, None]}).encode()
        exit_code, output = self.look_up("CVE-2018-18074")
        self.assertEqual((exit_code, len(self.requests)), (0, 1))
        self.assertIn("names no package", output)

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
