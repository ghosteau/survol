"""Shows findings as a table for the chat and as a full report on disk.

File and package names come from the scanned project, so they could be written to break
the table or to pose as instructions. Everything shown here goes through `plain` first.
"""

import unicodedata
from collections import Counter
from pathlib import Path

from findings import TIERS, Finding, has_full_fix, write_result

LOW_SHOWN = 3
TIER_MEANINGS = {
    "urgent": "someone could realistically use it against you now, or a secret has leaked",
    "mild": "a real weakness, but it needs unusual conditions or nothing shows your code reaches it",
    "low": "good hygiene, hard to exploit",
}
NO_PROOF = "That isn't proof that there are none."


def plain(text: object, longest: int = 300) -> str:
    """One line of visible characters."""
    visible = "".join(
        " " if character.isspace() or unicodedata.category(character)[0] in "CZ" else character
        for character in str(text)
    )
    line = " ".join(visible.split())
    return line if len(line) <= longest else line[:longest - 1] + "…"


def escaped(text: object, longest: int = 300) -> str:
    """One line in which markdown and HTML characters mean nothing special."""
    line = plain(text, longest).replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;")
    for character in "`|[]":
        line = line.replace(character, "\\" + character)
    return line


def place(finding: Finding) -> str:
    where = finding.path or "this project"
    if finding.cell:
        where += f", cell {finding.cell}, line {finding.line}"
    elif finding.line:
        where += f":{finding.line}"
    return where if finding.in_files else f"git history ({where})"


def tier_text(finding: Finding) -> str:
    notes = ["yours"] if finding.tier_set_by == "you" else []
    if finding.tier != finding.start_tier:
        notes.append(f"scanner: {finding.start_tier.capitalize()}")
    return finding.tier.capitalize() + (f" ({', '.join(notes)})" if notes else "")


def reason_text(finding: Finding) -> str:
    if finding.reason:
        return finding.reason
    if finding.kind == "secret":
        return "A leaked secret stays urgent until it is cancelled"
    return f"Scanner's rating ({finding.severity})" if finding.severity else "Scanner's rating"


def row(finding: Finding) -> str:
    title = finding.plain_title or finding.title
    problem = escaped(title)
    known_place = place(finding) if finding.plain_title else finding.path
    if not known_place or known_place not in title:
        problem += f", in {escaped(place(finding))}"
    return f"| {finding.id} | {tier_text(finding)} | {problem} | {escaped(reason_text(finding))} |"


def count_text(findings: list[Finding]) -> str:
    counts = Counter(finding.tier for finding in findings)
    return " · ".join(f"{counts[tier]} {tier}" for tier in TIERS)


def not_checked_text(not_checked: list[str]) -> list[str]:
    return ["", "Not checked:", *(f"- {escaped(line)}" for line in not_checked)] if not_checked else []


def render_table(findings: list[Finding], not_checked: list[str]) -> str:
    if not findings:
        lines = [f"No known problems were found in what was checked. {NO_PROOF}"]
        return "\n".join(lines + not_checked_text(not_checked)) + "\n"

    # A finding that was lowered always keeps its row, so that you can disagree with it.
    collapsible = [f for f in findings if f.tier == "low" and f.start_tier == "low" and f.tier_set_by == "scanner"]
    hidden = {finding.id for finding in collapsible[LOW_SHOWN:]}
    lines = [count_text(findings), "", "| ID | Tier | Problem | Why this tier |", "|---|---|---|---|"]
    lines += [row(finding) for finding in findings if finding.id not in hidden]
    if hidden:
        lines += ["", f"And {len(hidden)} more low, listed in .survol/report.md"]
    return "\n".join(lines + not_checked_text(not_checked)) + "\n"


def details(finding: Finding) -> list[str]:
    lines = [
        "", f"### {finding.id}: {escaped(finding.plain_title or finding.title)}", "",
        f"- Tier: {tier_text(finding)}",
        f"- Why: {escaped(reason_text(finding), 2000)}",
        f"- Where: {escaped(place(finding))}",
    ]
    if finding.plain_title:
        lines.append(f"- The scanner calls it: {escaped(finding.title)}")
    if finding.other_places:
        lines.append(f"- Also in: {escaped(', '.join(finding.other_places), 2000)}")
    if finding.fixed_version:
        extent = "Fixed" if has_full_fix(finding) else "Only partly fixed"
        lines.append(f"- {extent} in version: {escaped(finding.fixed_version)}")
    lines.append(f"- Found by: {escaped(finding.tool)} (rule {escaped(finding.rule)}, rated {escaped(finding.severity)})")
    for hole in finding.vulnerabilities:
        fix = f", fixed in {escaped(hole['fixed_version'])}" if hole["fixed_version"] else ", no fix yet"
        lines.append(
            f"  - {escaped(' / '.join(hole['ids']))}: {escaped(hole['summary'] or 'no description')} "
            f"(rated {escaped(hole['severity'] or 'unknown')}{fix})"
        )
    return lines


def write_report(project: Path, findings: list[Finding], not_checked: list[str]) -> None:
    lines = [f"# Survol report: {escaped(project.resolve().name)}", "",
             "This is a list of weak points. Don't share it or commit it.", ""]
    lines += [f"- **{tier.capitalize()}**: {meaning}" for tier, meaning in TIER_MEANINGS.items()]
    lines += ["", count_text(findings) if findings else f"No known problems were found in what was checked. {NO_PROOF}"]
    lines += not_checked_text(not_checked)
    for finding in findings:
        lines += details(finding)
    write_result(project, "report.md", "\n".join(lines) + "\n")
