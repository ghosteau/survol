"""Takes a leaked secret out of the code: a quoted text that is exactly the secret becomes an environment variable.

Whatever isn't certain is left to the user, because nobody looks at these lines afterwards.
"""

import ast
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from old_secrets import PLACE, OldSecret, Spelling, is_one_of_a_kind, name_before

LONGEST_SOURCE = 300_000  # bytes. Python needs up to a thousand times as much memory to understand its own code
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
SPRING_SETTINGS = re.compile(r"(application|bootstrap)[\w.-]*\.(properties|ya?ml)")
JAVASCRIPT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
ENVIRONMENT = {
    ".py": "os.environ[{quote}{name}{quote}]",
    **dict.fromkeys(JAVASCRIPT, "process.env.{name}"),
    **dict.fromkeys((".java", ".kt"), 'System.getenv("{name}")'),
}
Spot = tuple[int, int, str]  # start, end, and the code to put there


@dataclass
class Swap:
    path: str
    swapped: list[tuple[int, str]] = field(default_factory=list)  # line, what stands there now
    left: list[int] = field(default_factory=list)  # lines that still hold the secret
    unsure: list[int] = field(default_factory=list)  # lines with the same text, which may be something else
    names: set[str] = field(default_factory=set)  # what the code calls the secret
    import_line: int | None = None  # where `import os` was added
    import_lines: int = 0  # how many lines that took
    content: bytes | None = None  # the whole file after the swap

    def count_new_lines(self) -> None:
        """Give each place its line number after the change."""
        def moved(line: int) -> int:
            return line + self.import_lines if self.import_line and line >= self.import_line else line

        self.swapped = [(moved(line), new) for line, new in self.swapped]
        self.left, self.unsure = list(map(moved, self.left)), list(map(moved, self.unsure))


class Unclear(Exception):
    """The code can't be followed, so nothing in it is changed."""


# JavaScript, TypeScript, Java and Kotlin ---------------------------------------

QUOTED = r""" "[^"\\\n]*(?:\\(?:\r\n|.)[^"\\\n]*)*" | '[^'\\\n]*(?:\\(?:\r\n|.)[^'\\\n]*)*' """
COMMENT = r" //[^\n]* | /\*(?:.*?\*/)? "
JAVASCRIPT_PIECE = re.compile(rf"{COMMENT} | {QUOTED} | [/`{{}}\"']", re.DOTALL | re.VERBOSE)
JAVA_PIECE = re.compile(
    rf'{COMMENT} | """(?:[^"\\]*(?:(?:\\.|"(?!""))[^"\\]*)*""")? | {QUOTED} | ["\']', re.DOTALL | re.VERBOSE
)
KOTLIN_PIECE = re.compile(rf'{COMMENT} | """(?:.*?"{{3,}})? | {QUOTED} | ["\']', re.DOTALL | re.VERBOSE)
TEMPLATE_PART = re.compile(r"[^`\\$]*(?:(?:\\.|\$(?!\{))[^`\\$]*)*(`|\$\{)?", re.DOTALL)
REGULAR_EXPRESSION = re.compile(
    r"/(?![/*])([^/\\\[\n]*(?:(?:\\.|\[[^\]\\\n]*(?:\\.[^\]\\\n]*)*\])[^/\\\[\n]*)*)/[A-Za-z]*"
)
BEFORE_A_REGULAR_EXPRESSION = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do",
                               "instanceof", "await", "yield"}


def after_slash(code: str, start: int) -> int:
    """A division, or a regular expression? In JavaScript only what stands before it can tell."""
    before = code[max(0, start - 200):start].rstrip()
    word = re.search(r"[\w$]+$", before)
    expression = REGULAR_EXPRESSION.match(code, start)
    if word and word[0] not in BEFORE_A_REGULAR_EXPRESSION or before.endswith(("]", '"', "'", "`")):
        return start + 1
    if before.endswith((")", "}", "/", "++", "--")):  # it can be both
        if expression and re.search(r"[\"'`{}/]", expression[1]):
            raise Unclear
        return start + 1
    if expression is None:
        raise Unclear
    return expression.end()


def quoted_in_javascript(code: str) -> Iterator[tuple[int, int]]:
    """Where each quoted text starts and ends, outside comments, templates and regular expressions."""
    open_braces = []  # "{" for a block, "`" for code inside a template
    position = 0
    while piece := JAVASCRIPT_PIECE.search(code, position):
        text, position = piece[0], piece.end()
        if text in ('"', "'", "/*") or text == "}" and not open_braces:
            raise Unclear
        if text[0] in "\"'":
            yield piece.span()
        elif text == "/":
            position = after_slash(code, piece.start())
        elif text == "{":
            open_braces.append(text)
        elif text == "`" or text == "}" and open_braces.pop() == "`":
            part = TEMPLATE_PART.match(code, position)
            position = part.end()
            if part[1] is None:
                raise Unclear
            if part[1] == "${":
                open_braces.append("`")
    if open_braces:
        raise Unclear


def quoted_in_java(code: str, piece_of_code: re.Pattern) -> Iterator[tuple[int, int]]:
    for piece in piece_of_code.finditer(code):
        if piece[0] in ('"', "'", '"""', "/*"):
            raise Unclear
        if piece[0][0] == '"':
            yield piece.span()


def is_safe_spot(line: str, start: int, end: int) -> bool:
    """Can an expression stand in the place of this quoted text?"""
    before, after = line[:start], line[end:]
    if re.search(r"[\w$\"'`]$", before) or re.match(r"[\"'`]", after):
        return False  # part of a longer text, or a text of a special kind
    # A label or a key, and the settings of an annotation, take no expression.
    return not re.match(r"\s*:", after) and not line.lstrip().startswith("@")


def spots_in_code(code: str, suffix: str, value: str, name: str) -> list[Spot]:
    if "\\" in value or suffix == ".kt" and "$" in value:
        return []  # the program reads something else there than what is written
    if suffix in (".js", ".mjs", ".cjs") and re.search(r"</|/>", code):
        return []  # may hold markup, where the rules are different
    if suffix in JAVASCRIPT:
        quoted = quoted_in_javascript(code)
    else:
        quoted = quoted_in_java(code, KOTLIN_PIECE if suffix == ".kt" else JAVA_PIECE)
    try:
        exact = [(start, end) for start, end in quoted if code[start + 1:end - 1] == value]
    except Unclear:
        return []
    found = []
    for start, end in exact:
        line, line_start = line_around(code, start)
        if suffix == ".kt" and "${" in line:
            continue  # a text inside a text
        if is_safe_spot(line, start - line_start, end - line_start):
            found.append((start, end, ENVIRONMENT[suffix].format(name=name)))
    return found


# Python -------------------------------------------------------------------------


class Replacer(ast.NodeTransformer):
    def __init__(self, positions: set[tuple[int, int]], new: ast.expr):
        self.positions, self.new = positions, new

    def visit_Constant(self, node: ast.Constant) -> ast.expr:
        return self.new if (node.lineno, node.col_offset) in self.positions else node


def is_import_of_os(statement: ast.stmt) -> bool:
    return isinstance(statement, ast.Import) and any(
        alias.asname is None and alias.name.split(".")[0] == "os" for alias in statement.names
    )


class PythonCode:
    """Python's own parser says what is a text of its own, and afterwards whether the rest is still the same."""

    def __init__(self, code: str):
        self.code, self.tree = code, ast.parse(code)
        self.line_starts = [0, *(match.end() for match in re.finditer(r"\r\n|\r|\n", code))]

    def offset(self, line: int, column: int) -> int:
        """Python counts the bytes in a line, and not its characters."""
        start = self.line_starts[line - 1]
        return start + len(self.code[start:start + column].encode()[:column].decode(errors="ignore"))

    def spots(self, value: str, name: str) -> dict[Spot, tuple[int, int]]:
        found = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Constant) and node.value == value:
                start, end = self.offset(node.lineno, node.col_offset), self.offset(node.end_lineno, node.end_col_offset)
                quote = self.code[start:start + 1]
                if quote in ("'", '"') and self.code[start:end] == f"{quote}{value}{quote}":
                    new = ENVIRONMENT[".py"].format(name=name, quote=quote)
                    found[start, end, new] = (node.lineno, node.col_offset)
        return found

    def import_spot(self, first_use: int) -> tuple[int, Spot] | None:
        """Where `import os` has to go: before the first statement that may follow it."""
        body = self.tree.body
        if any(is_import_of_os(each) and self.offset(each.lineno, each.col_offset) < first_use for each in body):
            return None
        number = 1 if ast.get_docstring(self.tree, clean=False) is not None else 0
        while number < len(body) and isinstance(body[number], ast.ImportFrom) and body[number].module == "__future__":
            number += 1
        following = body[number]
        first_line = min([following.lineno, *(mark.lineno for mark in getattr(following, "decorator_list", []))])
        start = self.line_starts[first_line - 1]
        line_end = re.search(r"\r?\n|$", self.code[start:])[0] or "\n"
        gap = "" if isinstance(following, (ast.Import, ast.ImportFrom)) else line_end
        return number, (start, start, f"import os{line_end}{gap}")

    def swapped(self, chosen: dict[Spot, tuple[int, int]]) -> tuple[str, Spot | None]:
        """The new code, and the import that it got. Fails if anything else would change."""
        first_use = min(chosen)[0]
        added = self.import_spot(first_use)
        if added and first_use < added[1][0]:
            raise Unclear
        after = put_in(self.code, [*([added[1]] if added else []), *chosen])
        tree = ast.parse(after)
        compile(tree, "swap", "exec", dont_inherit=True)  # it is never run
        if added:
            del tree.body[added[0]]
        replacer = Replacer(set(chosen.values()), ast.parse(next(iter(chosen))[2], mode="eval").body)
        expected = replacer.visit(self.tree).body
        if len(expected) != len(tree.body) or any(ast.dump(a) != ast.dump(b) for a, b in zip(expected, tree.body)):
            raise Unclear
        return after, added[1] if added else None


# any file -----------------------------------------------------------------------


def spots_in_settings(text: str, suffix: str, value: str, name: str) -> list[Spot]:
    exact = re.escape(value)
    if suffix == ".properties":
        whole = re.compile(rf"^[ \t]*[^#!\s=:][^=:\n]*[=:][ \t]*({exact})[ \t]*\r?$", re.MULTILINE)
    else:
        whole = re.compile(rf"^[ \t]*(?:- +)?[^#\s][^:\n]*:[ \t]+([\"']?)({exact})\1[ \t]*(?:[ \t]#.*)?\r?$", re.MULTILINE)
    group = whole.groups
    return [(*match.span(group), f"${{{name}}}") for match in whole.finditer(text)]


def line_around(code: str, position: int) -> tuple[str, int]:
    """The line that this position is in, and where it starts."""
    start, end = code.rfind("\n", 0, position) + 1, code.find("\n", position)
    return code[start:end if end >= 0 else len(code)], start


def put_in(code: str, spots: list[Spot]) -> str:
    for start, end, new in sorted(spots, reverse=True):
        code = code[:start] + new + code[end:]
    return code


def swap_in(
    code: str, file: Path, secret: OldSecret, name: str, reported: int | None
) -> tuple[list[Spot], str, Spot | None]:
    """The spots that are certain, the code after the swap, and the import that it got."""
    def is_meant(spot: Spot) -> bool:
        line, line_start = line_around(code, spot[0])
        start = code.index(secret.value, spot[0]) - line_start
        return secret.is_meant(line, start, code.count("\n", 0, spot[0]) + 1 == reported)

    nothing = [], code, None
    if file.suffix == ".py":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                python = PythonCode(code)
                chosen = {spot: place for spot, place in python.spots(secret.value, name).items() if is_meant(spot)}
                return (sorted(chosen), *python.swapped(chosen)) if chosen else nothing
        except (Unclear, SyntaxError, ValueError, IndexError, RecursionError, MemoryError):
            return nothing
    if file.suffix in ENVIRONMENT:
        spots = spots_in_code(code, file.suffix, secret.value, name)
    elif SPRING_SETTINGS.fullmatch(file.name):
        spots = spots_in_settings(code, file.suffix, secret.value, name)
    else:
        return nothing
    spots = [spot for spot in spots if is_meant(spot)]
    return spots, put_in(code, spots), None


def plan_swap(project: Path, place: str, secret: OldSecret, name: str, reported: int | None = None) -> Swap:
    """Work out the file at "path:line" without the secret. Nothing is written here.

    `reported` is the line in this file where the scanner found it.
    """
    path, first_line = PLACE.fullmatch(place).groups()
    file, result = project / path, Swap(path)
    if file.stat().st_size > LONGEST_SOURCE:
        (result.left if is_one_of_a_kind(secret.value) else result.unsure).append(int(first_line))
        return result
    raw, spots = file.read_bytes(), []
    mark = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
    try:
        code = raw.removeprefix(mark).decode("utf-8")
    except UnicodeDecodeError:
        code = None
    if code is not None:
        spots, after, added = swap_in(code, file, secret, name, reported)
        if added:
            result.import_line, result.import_lines = code.count("\n", 0, added[0]) + 1, added[2].count("\n")
        raw = put_in(code, [(start, end, " " * (end - start)) for start, end, _ in spots]).encode()
        if spots:
            result.content = mark + after.encode()
    for start, _, new in spots:
        line, line_start = line_around(code, start)
        result.swapped.append((code.count("\n", 0, start) + 1, new))
        result.names.add(name_before(line, code.index(secret.value, start) - line_start))

    spelling = Spelling(secret.value)
    for number, content in enumerate(raw.split(b"\n"), 1):
        if spelling.lines_before(content) is None:
            continue
        line = content.replace(b"\0", b"").decode("utf-8", "replace")
        starts = [match.start() for match in re.finditer(re.escape(secret.value), line)]
        meant = [start for start in starts if secret.is_meant(line, start, number == reported)]
        # Written in another way, such as in a web address, it isn't an ordinary word any more.
        (result.left if meant or not starts else result.unsure).append(number)
        result.names.update(name_before(line, start) for start in meant)
    result.names.discard(None)
    return result
