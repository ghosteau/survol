"""Takes a leaked secret out of the code, and looks for its old value once it was replaced.

The value is recognised by its fingerprint. It stays in this script's memory: it is never
shown, saved or put in an error message.
"""

import ast
import itertools
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from files import LARGEST_TEXT, project_files, read_text, relative
from findings import PRIVATE_KEY, Finding, is_leaked, possible_values
from tools import run_tool

BLOCK = 1 << 20  # bytes read at a time
TIME_LIMIT = 240  # seconds
LONGEST_SOURCE = 2_000_000  # bytes: a bigger file isn't written by hand
LONGEST_KEY = 500  # lines
UNDO_COPIES = ".survol/undo"  # what `patch` keeps while it works
PLACE = re.compile(r"(.+):(\d+)")
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
SPRING_SETTINGS = re.compile(r"(application|bootstrap)[\w.-]*\.(properties|ya?ml)")
ENVIRONMENT = {
    ".py": "os.environ[{quote}{name}{quote}]",
    ".js": "process.env.{name}", ".mjs": "process.env.{name}", ".cjs": "process.env.{name}",
    ".ts": "process.env.{name}", ".mts": "process.env.{name}", ".cts": "process.env.{name}",
    ".java": 'System.getenv("{name}")', ".kt": 'System.getenv("{name}")',
}


@dataclass
class Search:
    places: list[str] = field(default_factory=list)  # "path:line", once for each file
    unread: list[str] = field(default_factory=list)
    out_of_time: bool = False


@dataclass
class Swap:
    path: str
    swapped: list[tuple[int, str]] = field(default_factory=list)  # line, what stands there now
    left: list[int] = field(default_factory=list)  # lines that still hold the value
    adds_import: bool = False
    content: bytes | None = None  # the whole file after the swap


# the old value ----------------------------------------------------------------


def texts_that_held_it(project: Path, finding: Finding) -> list[str]:
    """The line where a secret was found, or the whole block if a private key starts there."""
    texts = []
    places = [match.groups() for match in map(PLACE.fullmatch, finding.ignored_places) if match]
    if finding.line:
        places.append((finding.path, finding.line))
    for path, line in places:
        file = project / path
        if relative(file, project) is not None and file.is_file():
            texts.append((read_text(file), int(line)))
    for sighting in finding.history:
        # `cat-file` shows the file as it was saved. It can't start a program, as `show` can.
        saved = f"{sighting['commit']}:{sighting['path']}"
        size = run_tool(["git", "cat-file", "-s", saved], project)
        if size.status != "ok" or size.code != 0 or int(size.stdout) > LARGEST_TEXT:
            continue
        old = run_tool(["git", "cat-file", "blob", saved], project)
        if old.status == "ok" and old.code == 0:
            texts.append((old.stdout, sighting["line"]))
    found = []
    for text, line in texts:
        lines = text.split("\n")[line - 1:][:LONGEST_KEY]
        block = PRIVATE_KEY.search("\n".join(lines))
        found.append(block[0] if block and "-----BEGIN" in lines[0] else "".join(lines[:1]))
    return found


def old_value(project: Path, finding: Finding) -> str | None:
    """The leaked value itself, read again from a place where it was found."""
    for text in texts_that_held_it(project, finding):
        for value in possible_values(text):
            if is_leaked(value, [finding]):
                return value
    return None


def ways_to_write(value: str) -> set[str]:
    if PRIVATE_KEY.fullmatch(value):
        # One full line of it is enough, and looks the same whatever stands between the lines.
        # The last one, because some kinds of key all start alike.
        lines = re.split(r"\r?\n|\\n|\\r", value)
        return {[line for line in lines if len(line) == max(map(len, lines))][-1]}
    return {value, quote(value, safe=""), json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}


def as_bytes(texts: set[str]) -> list[bytes]:
    return [text.encode(encoding, "replace") for text in texts for encoding in ("utf-8", "utf-16-le")]


def find_in_file(file: Path, wanted: list[bytes], deadline: float) -> int | None:
    """The first line that holds one of these, or None."""
    overlap = max(map(len, wanted)) - 1
    line, kept = 1, b""
    with file.open("rb") as content:
        while block := content.read(BLOCK):
            if time.monotonic() > deadline:
                raise TimeoutError
            text = kept + block
            starts = [start for start in map(text.find, wanted) if start >= 0]
            if starts:
                return line + text.count(b"\n", 0, min(starts))
            kept = text[-overlap:]
            line += text.count(b"\n", 0, len(text) - len(kept))
    return None


def search(project: Path, value: str) -> Search:
    """Look for a value in every current file, also in the ones that git ignores."""
    result, wanted = Search(), as_bytes(ways_to_write(value))
    deadline = time.monotonic() + TIME_LIMIT
    unopened: list[Path] = []
    for file in itertools.chain(project_files(project, unopened), project_files(project / UNDO_COPIES)):
        path = relative(file, project) or file.name
        try:
            line = find_in_file(file, wanted, deadline)
        except TimeoutError:
            result.out_of_time = True
            break
        except OSError:
            result.unread.append(path)
            continue
        if line is not None:
            result.places.append(f"{path}:{line}")
    result.unread += [relative(folder, project) or folder.name for folder in unopened]
    return result


def names_of(project: Path, paths: list[str], value: str) -> list[str]:
    """What the code calls it: `NAME = "value"`, `NAME: value` or `"NAME": "value"`.

    What stands before the value in "one:two" or in a web address isn't a name. It could be a secret too.
    """
    named = re.compile(
        r"(?:^|[\s{,(;\[])([\"']?)([A-Za-z_][\w.-]{0,99})\1[ \t]*(?::[ \t]*\w+[ \t]*)?"
        rf"(?:=[ \t]*|:[ \t]+|:(?=[\"']))[\"']?{re.escape(value)}"
    )
    return sorted({match[2] for path in paths for match in named.finditer(read_text(project / path))})


def mentions(project: Path, names: list[str], left_out: list[str]) -> list[str]:
    """Where these names are used: "path:line", once for each file. The lines themselves could show a secret."""
    wanted = re.compile(rf"(?<![\w-])({'|'.join(map(re.escape, names))})(?![\w-])")
    found = []
    for file in project_files(project):
        path = relative(file, project)
        if path is None or path in left_out or file.stat().st_size > LONGEST_SOURCE:
            continue
        text = read_text(file)
        match = None if "\0" in text else wanted.search(text)
        if match:
            found.append(f"{path}:{text.count(chr(10), 0, match.start()) + 1}")
    return found


# the swap ---------------------------------------------------------------------


def parses(code: str) -> bool:
    try:
        ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def imports_os(tree: ast.Module) -> bool:
    return any(
        alias.asname is None and alias.name.split(".")[0] == "os"
        for statement in tree.body if isinstance(statement, ast.Import) for alias in statement.names
    )


def with_import(code: str) -> str:
    """Python code that also imports `os`, before the first statement that may follow it."""
    tree = ast.parse(code)
    if imports_os(tree):
        return code
    body = tree.body
    first = 1 if ast.get_docstring(tree, clean=False) is not None else 0
    while first < len(body) and isinstance(body[first], ast.ImportFrom) and body[first].module == "__future__":
        first += 1
    if first == len(body):
        return code
    following = body[first]
    start = min([following.lineno, *(mark.lineno for mark in getattr(following, "decorator_list", []))])
    gap = "" if isinstance(following, (ast.Import, ast.ImportFrom)) else "\n"
    lines = code.split("\n")
    lines.insert(start - 1, f"import os{gap}")
    return "\n".join(lines)


def is_safe_spot(suffix: str, line: str, start: int, end: int) -> bool:
    """Can an expression stand in the place of this quoted text?"""
    before, after = line[:start], line[end:]
    if re.search(r"[\w\"'`]$", before) or re.match(r"[\"'`]", after):
        return False  # part of a longer text, or a text of a special kind
    if suffix == ".py":
        return True  # Python itself checks the result
    # A label or a key, and the settings of an annotation, take no expression.
    return not re.match(r"\s*:", after) and not line.lstrip().startswith("@")


def swap_in_code(code: str, suffix: str, value: str, name: str) -> list[tuple[int, int, str]]:
    """Which quoted texts are exactly the value, and what to put there: start, end, new code."""
    if suffix in (".js", ".mjs", ".cjs") and re.search(r"</|/>", code):
        return []  # may hold markup, where the rules are different
    quotes = '"' if suffix in (".java", ".kt") else "\"'"
    found = []
    for match in re.finditer(f"([{quotes}]){re.escape(value)}\\1", code):
        line_start = code.rfind("\n", 0, match.start()) + 1
        line_end = code.find("\n", match.end())
        line = code[line_start:line_end if line_end >= 0 else len(code)]
        if is_safe_spot(suffix, line, match.start() - line_start, match.end() - line_start):
            found.append((*match.span(), ENVIRONMENT[suffix].format(name=name, quote=match[1])))
    return found


def swap_in_settings(text: str, suffix: str, value: str, name: str) -> list[tuple[int, int, str]]:
    exact = re.escape(value)
    if suffix == ".properties":
        whole = re.compile(rf"^[ \t]*[^#!\s=:][^=:\n]*[=:][ \t]*({exact})[ \t]*$", re.MULTILINE)
    else:
        whole = re.compile(rf"^[ \t]*(?:- +)?[^#\s][^:\n]*:[ \t]+([\"']?)({exact})\1[ \t]*(?:[ \t]#.*)?$", re.MULTILINE)
    group = whole.groups
    return [(*match.span(group), f"${{{name}}}") for match in whole.finditer(text)]


def plan_swap(project: Path, place: str, value: str, name: str) -> Swap:
    """Work out the file at "path:line" without the value. Nothing is written here."""
    path, line = PLACE.fullmatch(place).groups()
    if (project / path).stat().st_size > LONGEST_SOURCE:
        return Swap(path, left=[int(line)])
    raw = (project / path).read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or value not in text:  # it is there in another way of writing it
        ways = as_bytes(ways_to_write(value))
        return Swap(path, left=[n for n, line in enumerate(raw.split(b"\n"), 1) if any(way in line for way in ways)])

    mark = "\ufeff" if text.startswith("\ufeff") else ""
    line_end = "\r\n" if "\r\n" in text else "\n"
    code = text.removeprefix(mark).replace("\r\n", "\n")
    file = Path(path)
    if file.suffix in ENVIRONMENT:
        spots = swap_in_code(code, file.suffix, value, name)
    elif SPRING_SETTINGS.fullmatch(file.name):
        spots = swap_in_settings(code, file.suffix, value, name)
    else:
        spots = []
    after = code
    for start, end, new in reversed(spots):
        after = after[:start] + new + after[end:]

    result = Swap(path)
    if spots and file.suffix == ".py":
        if parses(code) and parses(after):
            imported = with_import(after)
            result.adds_import, after = imported != after, imported
        else:
            spots, after = [], code
    result.swapped = [(code.count("\n", 0, start) + 1, new) for start, _, new in spots]
    result.left = left_lines(code, spots, value)
    if spots:
        result.content = (mark + after.replace("\n", line_end)).encode("utf-8")
    return result


def left_lines(code: str, spots: list[tuple[int, int, str]], value: str) -> list[int]:
    """The lines that hold the value anywhere outside the swapped spots."""
    for start, end, _ in spots:  # blanked out, so that every line keeps its number
        code = code[:start] + " " * (end - start) + code[end:]
    ways = ways_to_write(value)
    return [number for number, line in enumerate(code.split("\n"), 1) if any(way in line for way in ways)]
