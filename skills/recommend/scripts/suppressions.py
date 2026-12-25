"""Finds what a project uses to silence the scanners, so that nothing is hidden unseen."""

import re
from pathlib import Path

from files import project_files, relative

SILENCING_FILES = {
    "osv-scanner.toml", ".semgrepignore",
    ".betterleaksignore", ".betterleaks.toml", ".gitleaksignore", ".gitleaks.toml",
}
SILENCING_COMMENT = re.compile(rb"\bnosem(grep)?\b|\b(betterleaks|gitleaks):allow\b")
LARGEST_FILE = 1_000_000  # bytes; bigger files are data, not code


def some_of(names: list[str], shown: int = 3) -> str:
    rest = len(names) - shown
    return ", ".join(names[:shown]) + (f" and {rest} more" if rest > 0 else "")


def has_silencing_comment(file: Path) -> bool:
    try:
        return file.stat().st_size <= LARGEST_FILE and bool(SILENCING_COMMENT.search(file.read_bytes()))
    except OSError:
        return False


def find_suppressions(project: Path) -> list[str]:
    settings, comments = [], []
    for file in project_files(project):
        if file.name in SILENCING_FILES:
            settings.append(relative(file, project))
        elif has_silencing_comment(file):
            comments.append(relative(file, project))
    sources = []
    if settings:
        sources.append(f"settings in {some_of(settings, shown=6)}")
    if comments:
        sources.append(f"comments in {some_of(comments)}")
    return [f"Anything this project tells the scanners to skip, through {' and '.join(sources)}"] if sources else []
