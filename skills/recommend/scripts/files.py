"""Lists the project's own files, leaving out git's storage and installed packages."""

import os
from collections.abc import Iterator
from pathlib import Path

SKIPPED_FOLDERS = {".git", ".survol", "node_modules", "site-packages", "__pycache__", ".tox", ".nox"}


def is_skipped(folder: Path) -> bool:
    return folder.name in SKIPPED_FOLDERS or (folder / "pyvenv.cfg").is_file()


def project_files(project: Path) -> Iterator[Path]:
    """Every regular file, in a steady order. Links are not followed."""
    for current, folders, names in os.walk(project):
        folders[:] = sorted(name for name in folders if not is_skipped(Path(current, name)))
        for name in sorted(names):
            file = Path(current, name)
            if not file.is_symlink():
                yield file


def read_text(file: Path) -> str:
    return file.read_text(encoding="utf-8", errors="replace")


def relative(file: Path, project: Path) -> str | None:
    """The path inside the project with "/", or None if it lies outside."""
    try:
        return file.resolve().relative_to(project.resolve()).as_posix()
    except ValueError:
        return None
