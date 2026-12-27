"""Lists the project's own files, leaving out git's storage and installed packages."""

import os
import shutil
import stat
import tempfile
import unicodedata
from collections.abc import Iterator
from pathlib import Path

LARGEST_TEXT = 20_000_000  # bytes: loading a bigger file could fill the computer's memory
SKIPPED_FOLDERS = {".git", ".survol", "node_modules", "site-packages", "__pycache__", ".tox", ".nox"}


def site_packages_in(folder: Path) -> list[Path]:
    """Where a Python environment keeps its packages, on Windows and elsewhere."""
    places = (folder / "Lib/site-packages", *folder.glob("lib/python*/site-packages"))
    return [place for place in places if os.path.isdir(place)]


def is_skipped(folder: Path) -> bool:
    if folder.name in SKIPPED_FOLDERS:
        return True
    # The marker file alone isn't enough: it could be put anywhere to hide a folder.
    # os.path says no, instead of failing, for a folder that can't be opened.
    return os.path.isfile(folder / "pyvenv.cfg") and bool(site_packages_in(folder))


def project_files(
    project: Path, unopened: list[Path] | None = None, links: list[Path] | None = None
) -> Iterator[Path]:
    """Every regular file, in a steady order. A pipe or a socket isn't one: opening it could wait for ever.

    Folders that can't be opened are added to `unopened`, and links, which are not followed, to `links`.
    """
    def remember(problem: OSError) -> None:
        if unopened is not None:
            unopened.append(Path(problem.filename))

    for current, folders, names in os.walk(project, onerror=remember):
        folders[:] = sorted(name for name in folders if not is_skipped(Path(current, name)))
        if links is not None:
            links += [folder for name in folders if (folder := Path(current, name)).is_symlink()]
        for name in sorted(names):
            file = Path(current, name)
            try:
                kind = file.lstat().st_mode
            except OSError:
                kind = stat.S_IFREG  # whoever opens it finds out why
            if stat.S_ISREG(kind):
                yield file
            elif stat.S_ISLNK(kind) and links is not None:
                links.append(file)


def read_text(file: Path) -> str:
    """The text of a file, or nothing if it can't be opened or is too big to load."""
    try:
        if file.stat().st_size > LARGEST_TEXT:
            return ""
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def replace(file: Path, content: bytes) -> None:
    """Give a file new content in one step, so that a full disk or a crash can't leave half of it."""
    if not os.access(file, os.W_OK):
        raise PermissionError
    handle, temporary = tempfile.mkstemp(dir=file.parent)
    try:
        with open(handle, "wb") as new:
            new.write(content)
            new.flush()
            os.fsync(new.fileno())
        shutil.copymode(file, temporary)
        os.replace(temporary, file)
    except BaseException:
        os.unlink(temporary)
        raise


def relative(file: Path, project: Path) -> str | None:
    """The path inside the project with "/" and accents in one piece, or None if it lies outside."""
    try:
        return unicodedata.normalize("NFC", file.resolve().relative_to(project.resolve()).as_posix())
    except ValueError:
        return None
