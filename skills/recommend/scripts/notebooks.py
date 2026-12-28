"""Turns a notebook's Python cells into one plain file that a scanner can read."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from files import LARGEST_TEXT

# Cells that start with one of these still hold Python.
PYTHON_CELL_MAGICS = ("%%time", "%%timeit", "%%capture", "%%prun")
# Lines only a notebook understands: %magic, !command, x = !command, name?
NOTEBOOK_LINE = re.compile(r"(\s*)(%{1,2}[A-Za-z_].*|!.*|[\w, ]+=\s*(?:%[A-Za-z_]|!).*|[\w.]+\?{1,2}\s*)")

# %time, %timeit and %prun run the Python that follows them and their options
TIMED_LINE = re.compile(
    r"(\s*)(?:[\w, ]+=\s*)?%{1,2}(?:timeit|time|prun)\b"
    r"(?:\s+-(?:[nrpl]\s*\d+|[sTDl]\s+\S+|[A-Za-z]+))*\s+(?!-)(\S.*)"
)


class NotebookError(Exception):
    """The notebook can't be read. The message is safe to show."""


@dataclass
class CellMap:
    cells: list[tuple[int, int, int]] = field(default_factory=list)  # first line, last line, cell number
    left_out: int = 0  # cells written in another language

    def locate(self, line: int) -> tuple[int, int]:
        """Turn a line of the plain file into a cell number and a line inside that cell."""
        for first, last, number in self.cells:
            if first <= line <= last:
                return number, line - first + 1
        raise ValueError(f"line {line} belongs to no cell")


def replace_notebook_lines(lines: list[str]) -> list[str]:
    """Turn notebook-only lines into plain Python or `pass`. The line count and indentation stay the same."""
    replaced = []
    continued = ""
    for line in lines:
        timed = None if continued else TIMED_LINE.fullmatch(line)
        if timed:
            line = timed.group(1) + timed.group(2)
        special = NOTEBOOK_LINE.fullmatch(line)
        if continued or special:
            indent = special.group(1) if special and not continued else continued.removesuffix("pass")
            replaced.append(f"{indent}pass")
            continued = f"{indent}pass" if line.rstrip().endswith("\\") else ""
        else:
            replaced.append(line)
    return replaced


def read_cells(notebook: Path) -> list[dict]:
    try:
        if notebook.stat().st_size > LARGEST_TEXT:
            raise NotebookError("it is too big")
        content = json.loads(notebook.read_text(encoding="utf-8"))
        info = content.get("metadata", {})
        language = info.get("language_info", {}).get("name") or info.get("kernelspec", {}).get("language")
        cells = content["cells"]
        if not isinstance(cells, list) or not all(isinstance(cell, dict) for cell in cells):
            raise TypeError
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
        raise NotebookError("it can't be read as a notebook") from None
    if language and not str(language).lower().startswith("python"):
        raise NotebookError(f"it is written in {re.sub(r'[^A-Za-z0-9+# ]', '', str(language))[:20]}")
    return cells


def source_of(cell: dict) -> str:
    source = cell.get("source", "")
    return "".join(map(str, source)) if isinstance(source, list) else str(source)


def extract_notebook(notebook: Path, target: Path) -> CellMap:
    """Write the Python cells to `target`, one after the other, and say which line is which cell."""
    cells = CellMap()
    lines: list[str] = []
    for number, cell in enumerate(read_cells(notebook), start=1):
        if cell.get("cell_type") != "code":
            continue
        code = source_of(cell).splitlines()
        if code and code[0].startswith("%%") and not code[0].startswith(PYTHON_CELL_MAGICS):
            cells.left_out += 1
            continue
        if code:
            cells.cells.append((len(lines) + 1, len(lines) + len(code), number))
            lines += replace_notebook_lines(code)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", errors="backslashreplace", newline="\n")
    return cells
