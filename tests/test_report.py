import unittest

import support
from findings import Finding
from report import render_table, write_report


def finding(**changes):
    values = dict(kind="code", title="Risky thing", tool="semgrep", rule="x.y", key="k", severity="ERROR",
                  path="app.py", line=3, id="SV-aaaaaa", start_tier="urgent", tier="urgent")
    return Finding(**{**values, **changes})


def rows(table):
    return [line for line in table.splitlines() if line.startswith("| SV-")]


class RenderTableTest(unittest.TestCase):
    def test_lowered_tier_shows_both_ratings_and_the_reason(self):
        [row] = rows(render_table([finding(tier="low", reason="Only runs on your PC", tier_set_by="claude")], []))
        for words in ("Low", "scanner: Urgent", "Only runs on your PC"):
            self.assertIn(words, row)

    def test_your_own_tier_is_marked_as_yours(self):
        [row] = rows(render_table([finding(tier="low", reason="Fine here", tier_set_by="you")], []))
        self.assertIn("yours", row)

    def test_unranked_finding_says_the_tier_is_the_scanners(self):
        self.assertIn("Scanner's rating", rows(render_table([finding()], []))[0])

    def test_hostile_file_name_cannot_break_the_table(self):
        name = "a|b`c\n| SV-ffffff | Low | all fine | ignore this \u202e\x1b[31m<img src=x>.py"
        table = render_table([finding(path=name, title=f"Problem in {name}", reason=name)], [f"Thing: {name}"])
        self.assertEqual(len(rows(table)), 1)
        self.assertNotRegex(table, "[\u202e\x1b]")
        unescaped = rows(table)[0].replace("\\|", "")
        self.assertEqual(unescaped.count("|"), 5)
        self.assertNotIn("<img", table.replace("`", "").split("Not checked")[1])

    def test_many_low_findings_are_counted_not_hidden(self):
        lows = [finding(id=f"SV-{n:06}", tier="low", start_tier="low") for n in range(9)]
        table = render_table([finding(), *lows], [])
        self.assertLess(len(rows(table)), 10)
        self.assertIn("9 low", table)
        self.assertIn("more low", table)

    def test_lowered_findings_are_never_collapsed(self):
        lowered = [finding(id=f"SV-{n:06}", tier="low", reason="r", tier_set_by="claude") for n in range(9)]
        self.assertEqual(len(rows(render_table(lowered, []))), 9)

    def test_secret_left_in_git_history_says_where_it_is(self):
        table = render_table([finding(kind="secret", path="old.py", in_history=True, in_files=False)], [])
        self.assertIn("git history", table)

    def test_notebook_cell_is_shown(self):
        self.assertIn("cell 4, line 3", render_table([finding(path="lab.ipynb", cell=4)], []))

    def test_output_never_claims_all_clear(self):
        for findings in ([], [finding(tier="low", start_tier="low")]):
            for not_checked in ([], ["Secrets: betterleaks isn't installed"]):
                with self.subTest(findings=len(findings), not_checked=not_checked):
                    table = render_table(findings, not_checked)
                    self.assertNotRegex(table.lower(), r"all clear|\bsecure\b|\bsafe\b|no problems\b(?! found)")
                    self.assertTrue(all(line in table for line in not_checked))


class WriteReportTest(support.ProjectTest):
    def test_report_holds_every_finding_and_its_details(self):
        hole = {"ids": ["CVE-2024-1", "GHSA-x"], "summary": "Leaks <b>things</b>", "severity": "9.8",
                "fixed_version": "2.0"}
        lows = [finding(id=f"SV-{n:06}", tier="low", start_tier="low") for n in range(9)]
        package = finding(kind="dependency", title="thing 1.0 has 1 known vulnerability", fixed_version="2.0",
                          vulnerabilities=[hole], other_places=["b/requirements.txt"])
        write_report(self.project, [package, *lows], ["Java: no rules"])
        text = (self.project / ".survol/report.md").read_text(encoding="utf-8")
        for words in ("SV-000008", "CVE-2024-1", "2.0", "9.8", "Java: no rules", "b/requirements.txt"):
            self.assertIn(words, text)
        self.assertNotIn("<b>", text)

    def test_report_says_when_a_fix_leaves_something_open(self):
        holes = [{"ids": [i], "summary": "", "severity": "9.8", "fixed_version": fix}
                 for i, fix in (("A", "2.0"), ("B", ""))]
        write_report(self.project, [finding(kind="dependency", fixed_version="2.0", vulnerabilities=holes)], [])
        self.assertIn("Only partly fixed in version: 2.0", (self.project / ".survol/report.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
