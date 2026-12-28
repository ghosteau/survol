"""Finds what decides whether PyTorch loads a model file safely: its version, and a switch.

From version 2.6 on, `torch.load` doesn't run code that is hidden in a file, unless the project asks for it.
"""

import re
from pathlib import Path

from files import read_text, relative
from findings import some_of
from manifests import PYTHON_LOCKFILES, PYTHON_MANIFESTS, is_requirements_file, requirement_lines
from notebooks import NotebookError, read_cells, source_of
from versions import version_key

SWITCH = "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD"
VERSIONS_SHOWN = 5

# Only the name and what is plainly a version are ever shown: a password can be on the same line.
NUMBER = r"\d{1,4}(?:\.\d{1,8}){0,3}(?:\.\*|(?:a|b|rc|\.dev|\.post)\d{1,8})?(?:\+[a-z]{2,4}\d{0,4})?(?!\w|\.\d)"
VERSION = re.compile(
    r"(?<![\w-])(?:py)?torch(?:\[[\w, -]{1,60}\])?"
    # `torch>=2.6`, `torch = "^2.6"`, `pytorch:2.6`, `torch-2.6.0.whl`, or `version = "2.6.0"` after it, as in lockfiles
    r"[ \t\"'\\{:=<>~!^-]{1,12}(?:\n?version[ \t\"':=<>~!^]{1,12})?"
    rf"{NUMBER}(?:\s?(?:,|\|\|)\s?[<>=!~^]{{1,2}}\s?{NUMBER}){{0,5}}"
)
COMMENT = re.compile(r"^[ \t]*#.*$", re.MULTILINE)


def can_name_versions(file: Path) -> bool:
    return (
        file.name in PYTHON_MANIFESTS | PYTHON_LOCKFILES or is_requirements_file(file)
        or file.suffix in (".ipynb", ".sh", ".yml", ".yaml") or "dockerfile" in file.name.lower()
    )


def code_of(file: Path) -> str:
    if is_requirements_file(file):
        return "\n".join(requirement_lines(file))
    if file.suffix != ".ipynb":
        return read_text(file)
    try:
        return "\n".join(source_of(cell) for cell in read_cells(file) if cell.get("cell_type") == "code")
    except NotebookError:  # check_code says so under "Not checked"
        return ""


def versions_in(file: Path) -> list[str]:
    found = (re.sub(r"[\"'\\{]", "", match[0]) for match in VERSION.finditer(COMMENT.sub("", code_of(file))))
    return list(dict.fromkeys(" ".join(version.split()) for version in found))


def pytorch_facts(project: Path, files: list[Path]) -> list[str]:
    versions, switched_off = [], []
    for file in files:
        path = relative(file, project)
        if can_name_versions(file):
            versions += [f"{version} (in {path})" for version in versions_in(file)]
        if can_name_versions(file) or file.suffix in (".py", ".env") or file.name.startswith(".env"):
            if SWITCH in read_text(file):
                switched_off.append(path)
    # Oldest first, because one old version is enough.
    versions.sort(key=lambda text: version_key(re.search(r"\d[\d.]*", text)[0]))
    facts = [f"PyTorch versions that the project names: {some_of(versions, VERSIONS_SHOWN) or 'none'}"]
    if switched_off:
        facts.append(f"{SWITCH} is mentioned in {some_of(switched_off)}. "
                     "Where it is on, PyTorch's protection is off, on every version")
    return facts
