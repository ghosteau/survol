"""Shows findings as a table for the chat and as a full report on disk.

File and package names come from the scanned project, so they could be written to break
the table or to pose as instructions. Everything shown here goes through `plain` first.
"""

import unicodedata
from collections import Counter
from pathlib import Path

from findings import TIERS, Finding, has_full_fix, write_result
from suppressions import some_of

LOW_SHOWN = 3
ROWS_SHOWN = 40  # Claude Code cuts off long output, and the end would be lost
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


def in_commit(sighting: dict) -> str:
    """Where and when a secret was committed."""
    return f"{sighting['path']}:{sighting['line']}, commit {sighting['commit']} of {sighting['date']}"


def older_places(finding: Finding) -> list[str]:
    """Files that held a secret in the past, other than the ones already shown."""
    shown = {finding.path, *finding.other_places}
    return [in_commit(sighting) for sighting in finding.history if sighting["path"] not in shown]


def place(finding: Finding) -> str:
    where = finding.path or "this project"
    if finding.cell:
        where += f", cell {finding.cell}, line {finding.line}"
    elif finding.line:
        where += f":{finding.line}"
    if finding.in_files:
        return where
    return f"git history ({in_commit(finding.history[0]) if finding.history else where})"


def tier_text(finding: Finding) -> str:
    notes = ["yours"] if finding.tier_set_by == "you" else []
    if finding.tier != finding.start_tier:
        notes.append(f"scanner: {finding.start_tier.capitalize()}")
    return finding.tier.capitalize() + (f" ({', '.join(notes)})" if notes else "")


def reason_text(finding: Finding) -> str:
    if finding.reason:
        return finding.reason
    return f"Scanner's rating ({finding.severity})" if finding.severity else "Scanner's rating"


def grouped(findings: list[Finding]) -> list[list[Finding]]:
    """Secrets that were ranked lower for the same reason belong together. Every other finding is alone."""
    groups: dict[object, list[Finding]] = {}
    for finding in findings:
        is_shared = finding.kind == "secret" and finding.tier != "urgent"
        key = (finding.tier, finding.plain_title, finding.reason) if is_shared else finding.id
        groups.setdefault(key, []).append(finding)
    return list(groups.values())


def problem_text(group: list[Finding]) -> str:
    """What is wrong, and where."""
    first = group[0]
    title = first.plain_title or first.title
    if len(group) > 1:
        return f"{plain(title)}, in {some_of([plain(place(finding)) for finding in group])}"
    text = plain(title)
    known_place = place(first) if first.plain_title else first.path
    if not known_place or known_place not in title:
        text += f", in {plain(place(first))}"
    if first.other_places:
        text += f", also in {plain(some_of(first.other_places))}"
    if older_places(first):
        text += f", also in git history ({plain(some_of(older_places(first)))})"
    return text


def row(group: list[Finding]) -> str:
    cells = (some_of([finding.id for finding in group]), tier_text(group[0]),
             escaped(problem_text(group), 1000), escaped(reason_text(group[0])))
    return f"| {' | '.join(cells)} |"


def count_text(findings: list[Finding]) -> str:
    counts = Counter(finding.tier for finding in findings)
    return " · ".join(f"{counts[tier]} {tier}" for tier in TIERS)


def not_checked_text(not_checked: list[str]) -> list[str]:
    return ["", "Not checked:", *(f"- {escaped(line)}" for line in not_checked)] if not_checked else []


def counted(rest: list[Finding]) -> list[str]:
    """What a list that was cut short left out."""
    if not rest:
        return []
    counts = Counter(finding.tier for finding in rest)
    tiers = ", ".join(f"{counts[tier]} more {tier}" for tier in TIERS if counts[tier])
    lowered = sum(TIERS.index(finding.tier) > TIERS.index(finding.start_tier) for finding in rest)
    note = f". The scanner rated {lowered} of these higher" if lowered else ""
    return ["", f"And {tiers}, listed in .survol/report.md{note}"]


def nothing_found(not_checked: list[str]) -> str:
    lines = [f"No known problems were found in what was checked. {NO_PROOF}"]
    return "\n".join(lines + not_checked_text(not_checked)) + "\n"


def render_table(findings: list[Finding], not_checked: list[str]) -> str:
    if not findings:
        return nothing_found(not_checked)

    # A finding that was lowered keeps its row, so that you can disagree with it.
    collapsible = [f for f in findings if f.tier == "low" and f.start_tier == "low" and f.tier_set_by != "you"]
    collapsed = {finding.id for finding in collapsible[LOW_SHOWN:]}
    shown = grouped([finding for finding in findings if finding.id not in collapsed])[:ROWS_SHOWN]
    lines = [count_text(findings), "", "| ID | Tier | Problem | Why this tier |", "|---|---|---|---|"]
    lines += [row(group) for group in shown]
    known = {finding.id for group in shown for finding in group}
    lines += counted([finding for finding in findings if finding.id not in known])
    return "\n".join(lines + not_checked_text(not_checked)) + "\n"


def in_brief(group: list[Finding]) -> str:
    """One line that can be passed on. It doesn't say where a leaked secret is, because a reader could look it up."""
    first = group[0]
    if first.kind == "secret":
        places = {"the current files": any(finding.in_files for finding in group),
                  "the git history": any(finding.in_history for finding in group)}
        where = " and ".join(place for place, is_there in places.items() if is_there)
        text = f"{plain(first.plain_title or first.title)}, in {where or 'this project'}"
        if first.tier_set_by == "you":
            text += f". {plain(reason_text(first))}"
    else:
        text = f"{plain(problem_text(group), 1000)}. {plain(reason_text(first))}"
    return f"- {some_of([finding.id for finding in group])}, {tier_text(first)}: {text}"


def render_brief(findings: list[Finding], not_checked: list[str]) -> str:
    if not findings:
        return nothing_found(not_checked)
    groups = grouped(findings)
    lines = [count_text(findings), "", *map(in_brief, groups[:ROWS_SHOWN])]
    lines += counted([finding for group in groups[ROWS_SHOWN:] for finding in group])
    if any(finding.kind == "secret" for finding in findings):
        lines += ["", "Where a leaked secret is was left out, because summaries get passed on. show <id> has it."]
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
    if older_places(finding):
        lines.append(f"- Also in the git history: {escaped('; '.join(older_places(finding)), 2000)}")
    if finding.ignored_places:
        lines.append(f"- Still used in: {escaped(', '.join(finding.ignored_places), 2000)}, which git ignores")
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
