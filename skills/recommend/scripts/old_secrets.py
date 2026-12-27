"""Works out the value of a leaked secret again, and looks for it in every current file.

The value is recognised by its fingerprint. It stays in this script's memory: it is never
shown, saved or put in an error message.
"""

import itertools
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from html.entities import codepoint2name
from pathlib import Path

from files import LARGEST_TEXT, project_files, read_text, relative
from findings import PRIVATE_KEY, Finding, is_leaked, possible_values, repeats_a_secret
from tools import run_tool

BLOCK = 1 << 20  # bytes read at a time
TIME_LIMIT = 240  # seconds
LARGEST_USER = 2_000_000  # bytes: a bigger file isn't looked at for names
LONGEST_KEY = 100_000  # characters
LONGEST_SPELLING = 64  # bytes for one character, in the longest way of writing it
UNDO_COPIES = ".survol/undo"  # what `patch` keeps while it works
PLACE = re.compile(r"(.+):(\d+)")
NAME_BEFORE = re.compile(  # `NAME = "`, `NAME: "` or `"NAME": "`, up to the value
    r"(?:^|[\s{,(;\[])([\"']?)([A-Za-z_][\w.-]{0,99})\1[ \t]*(?::[ \t]*\w+[ \t]*)?(?:=[ \t]*|:[ \t]+|:(?=[\"']))[\"']?$"
)
SECRET_WORDS = {"pass", "password", "passwd", "passphrase", "pwd", "secret", "token", "key", "auth", "credential",
                "credentials", "cred"}


# recognising the value --------------------------------------------------------


def spelling_of(char: str) -> bytes:
    """A pattern for every way to write one character: as it is, or for a web address, JSON, XML or a settings file."""
    if char.isascii() and char.isalnum():
        return char.encode()
    number, pairs = ord(char), char.encode("utf-16-be")
    kinds = ("utf-8", "cp1252", "utf-16-le", "utf-16-be")
    plain = {char.encode(kind, "ignore").replace(b"\0", b"") for kind in kinds} - {b""}
    escaped = [b"".join(rb"(?:\\{0,8}u%02x%02x)" % (pairs[n], pairs[n + 1]) for n in range(0, len(pairs), 2))]
    escaped += [rb"\\{1,8}x%02x" % number] if number < 256 else []
    web = b"".join(rb"%%(?:25){0,3}%02x" % byte for byte in char.encode())
    name = {"'": "apos"}.get(char) or codepoint2name.get(number)
    entities = [rb"&#0{0,4}%d;" % number, rb"&#x0{0,4}%x;" % number, *([b"&%s;" % name.encode()] if name else [])]
    space = [rb"\+"] if char == " " else []
    return b"(?:%s|(?i:%s))" % (b"|".join([rb"\\{0,8}" + re.escape(way) for way in sorted(plain)] + space),
                                b"|".join([web, *entities, *escaped]))


class Spelling:
    """Finds one value in a text, however it was written there."""

    def __init__(self, value: str):
        if PRIVATE_KEY.fullmatch(value):
            # One full line of it is enough, and looks the same whatever stands between the lines.
            # The last one, because some kinds of key all start alike.
            lines = re.split(r"\r?\n|\\n|\\r", value)
            value = [line for line in lines if len(line) == max(map(len, lines))][-1]
        # Letters and digits are written the same way everywhere, so most texts are ruled out by them alone.
        self.fixed_part = max(re.findall(r"[A-Za-z0-9]+", value), key=len, default="").encode()
        pattern = b""
        for part in re.finditer(r"\\+|[^\\]", value):
            if part[0][0] != "\\":
                pattern += spelling_of(part[0])
            else:  # it may stand for one backslash, or belong to the quote that follows it
                fewest = 1 if value[part.end():part.end() + 1].isalnum() else 0
                pattern += rb"(?:\\{%d,64}|(?i:%%(?:25){0,3}5c|&#92;){1,8})" % fewest
        self.pattern = re.compile(pattern)
        self.longest = min(2 * LONGEST_SPELLING * len(value), BLOCK)

    def lines_before(self, text: bytes) -> int | None:
        """How many line ends stand before the value, or None if the text doesn't hold it."""
        # Without its zeros, text with two bytes for each character reads like any other.
        for readable in (text, text.replace(b"\0", b"")) if b"\0" in text else (text,):
            found = self.pattern.search(readable) if self.fixed_part in readable else None
            if found:
                return readable.count(b"\n", 0, found.start())
        return None


def is_one_of_a_kind(value: str) -> bool:
    """Is this too random to be a word, a user name or a host, which the code may also use for something else?"""
    for part in re.split(r"[\s_./:@-]+", value):
        pieces = re.findall(r"[A-Z]?[a-z]+|[A-Z]+|\d+|[^A-Za-z0-9]", part)
        if len(part) >= 16 and len(part) < 3 * len(pieces):
            return True
    return False


# names ------------------------------------------------------------------------


def name_before(line: str, start: int) -> str | None:
    """What the code calls the value that starts here, such as DB_PASSWORD in `DB_PASSWORD = "value"`.

    What stands before the value in "one:two" or in a web address isn't a name. It could be a secret too.
    """
    match = NAME_BEFORE.search(line[max(0, start - 300):start])
    return match[2] if match else None


def words_of_name(name: str) -> list[str]:
    words = [word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)]
    return words[1:] if words[:1] in (["self"], ["this"], ["cls"]) else words


def names_in(line: str, value: str) -> list[str]:
    """The names of a value in the line where a scanner found it."""
    names = {name_before(line, match.start()) for match in re.finditer(re.escape(value), line)} - {None}
    # In `connect(user="x", password="x")` only one of the two is the secret.
    return sorted(names if len(names) == 1 else {name for name in names if SECRET_WORDS & set(words_of_name(name))})


def names_to_show(names: Iterable[str], findings: list[Finding]) -> list[str]:
    """In a table of old and new keys, a "name" can be another secret."""
    return sorted(name for name in set(names) if not repeats_a_secret(name, findings) and not is_one_of_a_kind(name)
                  and not re.search(r"(?=[A-Za-z]*\d)[A-Za-z0-9]{16}", name))


def mentions(project: Path, names: list[str], left_out: list[str]) -> list[str]:
    """Where these names are used: "path:line", once for each file. The lines themselves could show a secret."""
    wanted = re.compile(rf"(?<![\w-])({'|'.join(map(re.escape, names))})(?![\w-])")
    found = []
    for file in project_files(project):
        path = relative(file, project)
        if path is None or path in left_out or file.stat().st_size > LARGEST_USER:
            continue
        text = read_text(file)
        match = None if "\0" in text else wanted.search(text)
        if match:
            found.append(f"{path}:{text.count(chr(10), 0, match.start()) + 1}")
    return found


# the old value ----------------------------------------------------------------


@dataclass(repr=False)
class OldSecret:
    """The value must never be shown or saved."""
    value: str
    names: list[str] = field(default_factory=list)  # what it was called where the scanner found it

    def is_meant(self, line: str, start: int, is_reported: bool = False) -> bool:
        """Is this the secret, and not the same word with another job, such as a user name?"""
        if is_one_of_a_kind(self.value):
            return True
        name = name_before(line, start)
        if name is None:
            return is_reported and line.count(self.value) == 1
        words = words_of_name(name)
        return any(words == known[-len(words):] for known in map(words_of_name, self.names) if words)


def part_at(text: str, line: int) -> str:
    """This line, or the whole block if a private key starts there. The text is never cut into a list."""
    start = 0
    for _ in range(line - 1):
        start = text.find("\n", start) + 1
        if start == 0:
            return ""
    end = text.find("\n", start)
    end = end if end >= 0 else len(text)
    block = PRIVATE_KEY.search(text, start, start + LONGEST_KEY)
    return block[0] if block and block.start() < end else text[start:end]


def texts_that_held_it(project: Path, finding: Finding) -> Iterator[str]:
    """The lines where a secret was found. One file at a time, each only once: a log can hold it a thousand times."""
    places = {finding.path: finding.line} if finding.line else {}
    for match in filter(None, map(PLACE.fullmatch, finding.ignored_places)):
        places.setdefault(match[1], int(match[2]))
    for path, line in places.items():
        file = project / path
        if relative(file, project) is not None and file.is_file():
            yield part_at(read_text(file), line)
    for sighting in finding.history:
        # `cat-file` shows the file as it was saved. It can't start a program, as `show` can.
        saved = f"{sighting['commit']}:{sighting['path']}"
        size = run_tool(["git", "cat-file", "-s", saved], project)
        if size.status != "ok" or size.code != 0 or int(size.stdout) > LARGEST_TEXT:
            continue
        old = run_tool(["git", "cat-file", "blob", saved], project)
        if old.status == "ok" and old.code == 0:
            yield part_at(old.stdout, sighting["line"])


def old_value(project: Path, finding: Finding) -> OldSecret | None:
    """The leaked value itself, read again from a place where it was found."""
    for text in texts_that_held_it(project, finding):
        for value in possible_values(text):
            if is_leaked(value, [finding]):
                return OldSecret(value, names_in(text, value))
    return None


# the search -------------------------------------------------------------------


@dataclass
class Search:
    places: list[str] = field(default_factory=list)  # "path:line", once for each file
    unread: list[str] = field(default_factory=list)
    leads_out: list[str] = field(default_factory=list)  # links to something outside the project
    out_of_time: bool = False

    @property
    def is_complete(self) -> bool:
        return not (self.unread or self.leads_out or self.out_of_time)


def find_in_file(file: Path, spelling: Spelling, deadline: float) -> int | None:
    """The first line that holds the value, or None."""
    line, kept = 1, b""
    with file.open("rb") as content:
        while block := content.read(BLOCK):
            if time.monotonic() > deadline:
                raise TimeoutError
            text = kept + block
            before = spelling.lines_before(text)
            if before is not None:
                return line + before
            kept = text[-spelling.longest:]
            line += text.count(b"\n", 0, len(text) - len(kept))
    return None


def search(project: Path, value: str) -> Search:
    """Look for a value in every current file, also in the ones that git ignores."""
    result, spelling = Search(), Spelling(value)
    deadline = time.monotonic() + TIME_LIMIT
    unopened: list[Path] = []
    links: list[Path] = []
    for file in itertools.chain(project_files(project, unopened, links), project_files(project / UNDO_COPIES)):
        path = relative(file, project) or file.name
        try:
            line = find_in_file(file, spelling, deadline)
        except TimeoutError:
            result.out_of_time = True
            break
        except OSError:
            result.unread.append(path)
            continue
        if line is not None:
            result.places.append(f"{path}:{line}")
    result.unread += [relative(folder, project) or folder.name for folder in unopened]
    for link in links:
        try:
            target = link.resolve(strict=True)
        except (FileNotFoundError, RuntimeError):
            continue  # it leads nowhere, or in a circle
        except OSError:
            target = None
        if target is None or relative(target, project) is None:
            result.leads_out.append(link.relative_to(project).as_posix())
    return result
