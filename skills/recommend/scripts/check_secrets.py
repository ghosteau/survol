"""Finds leaked passwords and keys, using betterleaks.

Only the rule, the place, the commit's ID and date, and the fingerprint of a secret are
ever read from the report. Its value, the commit message and the author stay behind.
"""

import json
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

from files import SKIPPED_FOLDERS
from findings import CheckResult, Finding, looks_made_up, tidy_path, worst
from tools import run_tool, why_failed

GOOD_CODES = (0, 1)  # nothing found, secrets found
OPTIONS = [
    "--redact", "--analyze=false", "--validate=false", "--no-allow-signatures",
    "--silent", "--no-banner", "--output", "-",
]


def read_betterleaks(report: dict, in_history: bool) -> list[Finding]:
    findings = []
    for entry in report.get("findings") or []:
        rule, location = entry["rule_id"], entry["location"]
        path = tidy_path(location.get("path", ""))
        if SKIPPED_FOLDERS & set(path.split("/")):
            continue
        finding = Finding(
            kind="secret", title=f"Leaked secret ({rule})", tool="betterleaks", rule=rule,
            key=entry["match"].get("fingerprint") or f"{rule} {path}",
            severity=entry.get("confidence", ""), path=path, line=location.get("start_line"),
            in_history=in_history, in_files=not in_history,
        )
        if in_history:
            details = entry.get("attributes") or {}
            finding.history = [{"path": path, "line": finding.line, "commit": details.get("git.sha", "")[:7],
                                "date": details.get("git.date", "")[:10]}]
        findings.append(finding)
    # The first sighting of a secret decides where it is shown.
    return sorted(findings, key=lambda f: (looks_made_up(f.path), f.history[0]["date"] if f.history else ""))


def ask_git(project: Path, *arguments: str) -> str:
    return run_tool(["git", "-c", "core.quotePath=false", *arguments], project).stdout


def ignored_paths(project: Path, paths: list[str]) -> set[str]:
    ignored = set()
    for start in range(0, len(paths), 100):
        answer = ask_git(project, "check-ignore", "--", *paths[start:start + 100])
        ignored.update(answer.splitlines())
    return ignored


def well_kept(path: str, secrets: list[Finding], reason: str) -> Finding:
    """One finding for all the secrets of an ignored file: a log or a program can hold hundreds."""
    count = len({finding.key for finding in secrets})
    what = "Secret" if count == 1 else f"{count} possible secrets"
    return Finding(
        kind="hygiene", title=f"{what} in {path}, a file that git ignores", tool="betterleaks",
        rule="secret-in-ignored-file", key="", severity=worst("code", [finding.severity for finding in secrets]),
        path=path, line=secrets[0].line if count == 1 and secrets[0].path == path else None, reason=reason,
    )


def set_apart_well_kept(project: Path, findings: list[Finding], read_history: bool) -> list[Finding]:
    """A secret that is only in files git ignores is where it should be, so it isn't a leak."""
    sightings = defaultdict(list)
    for finding in findings:
        sightings[finding.key].append(finding)
    in_files = sorted({finding.path for finding in findings if not finding.in_history})
    ignored = ignored_paths(project, in_files) if in_files else set()
    leaked, kept = [], defaultdict(list)
    for group in sightings.values():
        exposed = {finding.path for finding in group if finding.in_history or finding.path not in ignored}
        if not exposed:
            for finding in group:
                kept[finding.path.split("!")[0]].append(finding)  # "app.jar!settings.xml" is inside app.jar
            continue
        names = {PurePosixPath(path).name for path in exposed}
        for finding in group:
            if not finding.in_history and finding.path in ignored:
                finding.in_files = False
                # A build folder or a second checkout holds copies. Those don't show that the secret is in use.
                if finding.path in exposed or PurePosixPath(finding.path).name not in names:
                    finding.ignored_places = [f"{finding.path}:{finding.line}"]
            leaked.append(finding)
    reason = "None of what it holds was found in a committed file" if read_history else ""
    return leaked + [well_kept(path, secrets, reason) for path, secrets in kept.items()]


def check_secrets(project: Path) -> CheckResult:
    project = project.resolve()
    outcome = CheckResult()
    places = {"fs": "Secrets in files"}
    is_shallow = False
    if not (project / ".git").exists():
        outcome.not_checked.append("Secrets in git history: this folder isn't a git repository")
    elif ask_git(project, "rev-parse", "--is-inside-work-tree").strip() != "true":
        outcome.complete = False
        outcome.not_checked.append("Secrets in git history: git couldn't read this repository")
    else:
        places["git"] = "Secrets in git history"
        is_shallow = ask_git(project, "rev-parse", "--is-shallow-repository").strip() == "true"
        if is_shallow:
            outcome.not_checked.append(
                "Secrets in older git history: this copy of the repository only has recent commits"
            )

    with ThreadPoolExecutor() as pool:
        results = pool.map(lambda place: run_tool(["betterleaks", place, ".", *OPTIONS], project), places)

    for (place, description), result in zip(places.items(), results):
        if result.status == "missing":
            return CheckResult(not_checked=["Secrets: betterleaks isn't installed"], complete=False)
        try:
            report = json.loads(result.stdout or "{}")
        except ValueError:
            report = {}
        outcome.findings += read_betterleaks(report, in_history=place == "git")
        problem = why_failed("betterleaks", result, GOOD_CODES)
        if problem is None and report.get("scan", {}).get("state") != "complete":
            problem = "betterleaks couldn't finish"
        if problem:
            outcome.complete = False
            outcome.not_checked.append(f"{description}: {problem}")

    everything = outcome.complete and not is_shallow
    outcome.findings = set_apart_well_kept(project, outcome.findings, read_history=everything)
    if everything:
        outcome.checked.add("betterleaks")
    return outcome
