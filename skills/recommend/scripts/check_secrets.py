"""Finds leaked passwords and keys, using betterleaks.

Only the rule, the place and the fingerprint of a secret are ever read from the
report. Its value, the commit message and the author stay behind.
"""

import json
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from files import SKIPPED_FOLDERS
from findings import CheckResult, Finding, tidy_path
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
        findings.append(Finding(
            kind="secret", title=f"Leaked secret ({rule})", tool="betterleaks", rule=rule,
            key=entry["match"].get("fingerprint") or f"{rule} {path}",
            severity=entry.get("confidence", ""), path=path, line=location.get("start_line"),
            in_history=in_history, in_files=not in_history,
        ))
    return findings


def ask_git(project: Path, *arguments: str) -> str:
    return run_tool(["git", "-c", "core.quotePath=false", *arguments], project).stdout


def ignored_paths(project: Path, paths: list[str]) -> set[str]:
    ignored = set()
    for start in range(0, len(paths), 100):
        answer = ask_git(project, "check-ignore", "--", *paths[start:start + 100])
        ignored.update(answer.splitlines())
    return ignored


def set_apart_well_kept(project: Path, findings: list[Finding]) -> None:
    """A secret that is only in files git ignores is where it should be, so it isn't a leak."""
    sightings = defaultdict(list)
    for finding in findings:
        sightings[finding.key].append(finding)
    in_files = sorted({finding.path for finding in findings if not finding.in_history})
    ignored = ignored_paths(project, in_files) if in_files else set()
    for group in sightings.values():
        if any(finding.in_history or finding.path not in ignored for finding in group):
            continue
        for finding in group:
            finding.kind = "hygiene"
            finding.rule = "secret-in-ignored-file"
            finding.title = f"Secret in {finding.path}, a file that git ignores"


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

    set_apart_well_kept(project, outcome.findings)
    if outcome.complete and not is_shallow:
        outcome.checked.add("betterleaks")
    return outcome
