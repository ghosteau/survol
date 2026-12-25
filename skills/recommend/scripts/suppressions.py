"""Finds what keeps parts of a project out of the scan, so that nothing is hidden unseen."""

import re
from pathlib import Path

from files import is_skipped, project_files, relative
from findings import RESULTS_FOLDER, CheckResult
from tools import run_tool

# Survol switches off what these do.
OVERRULED_FILES = {"osv-scanner.toml"}
OVERRULED_COMMENT = re.compile(rb"\bnosem(grep)?\b|\b(betterleaks|gitleaks):allow\b")
LARGEST_FILE = 1_000_000  # bytes; bigger files are data, not code


def some_of(names: list[str], shown: int = 3) -> str:
    rest = len(names) - shown
    return ", ".join(names[:shown]) + (f" and {rest} more" if rest > 0 else "")


def has_silencing_comment(file: Path) -> bool:
    try:
        return file.stat().st_size <= LARGEST_FILE and bool(OVERRULED_COMMENT.search(file.read_bytes()))
    except OSError:
        return False


def committed_packages(project: Path) -> list[str]:
    """Folders that Survol skips as installed packages, although they are part of the repository."""
    if not (project / ".git").exists():
        return []
    tracked = run_tool(["git", "-c", "core.quotePath=false", "ls-files"], project).stdout.splitlines()
    skipped = {}
    for folder in sorted({Path(path).parent for path in tracked}):
        for part in reversed([folder, *folder.parents][:-1]):  # the outermost folder first
            if part not in skipped:
                skipped[part] = part.name.lower() != RESULTS_FOLDER and is_skipped(project / part)
            if skipped[part]:
                break
    return [folder.as_posix() for folder, is_hidden in skipped.items() if is_hidden]


def find_suppressions(project: Path) -> CheckResult:
    ignoring, overruled, unopened = [], [], []
    for file in project_files(project, unopened):
        name = file.name.lower()
        if name == ".semgrepignore":
            ignoring.append(relative(file, project))
        elif name in OVERRULED_FILES or has_silencing_comment(file):
            overruled.append(relative(file, project))
    found = CheckResult()
    if ignoring:
        found.not_checked.append(f"Risky code in whatever {some_of(ignoring, shown=6)} tells semgrep to skip")
    if unopened:
        folders = [relative(folder, project) or folder.name for folder in unopened]
        found.not_checked.append(f"Everything in {some_of(folders, shown=6)}: Survol isn't allowed to open it")
    packages = committed_packages(project)
    if packages:
        found.not_checked.append(
            f"Everything in {some_of(packages, shown=6)}: it looks like installed packages, but it is committed to git"
        )
    if overruled:
        found.facts.append(
            f"This project tells the scanners to stay silent in {some_of(overruled)}. "
            "Survol shows those findings anyway"
        )
    return found
