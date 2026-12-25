"""Finds the files that name a project's dependencies, and works out which have exact versions."""

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from files import read_text
from versions import normal

# osv-scanner reads exact versions from these.
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "Pipfile.lock", "poetry.lock", "pdm.lock", "pylock.toml", "uv.lock",
    "gradle.lockfile", "buildscript-gradle.lockfile", "go.mod", "Cargo.lock",
    "Gemfile.lock", "gems.locked", "composer.lock", "packages.lock.json", "packages.config", "mix.lock",
    "pubspec.lock", "conan.lock", "renv.lock", "stack.yaml.lock", "cabal.project.freeze", "Package.resolved",
}
PYTHON_LOCKFILES = {"poetry.lock", "pdm.lock", "pylock.toml", "uv.lock"}
# Files that name dependencies without exact versions, and the lockfiles that would add them.
NEEDS_LOCKFILE = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
    "pyproject.toml": PYTHON_LOCKFILES,
    "setup.py": PYTHON_LOCKFILES,
    "setup.cfg": PYTHON_LOCKFILES,
    "Pipfile": {"Pipfile.lock"},
    "environment.yml": set(),
    "environment.yaml": set(),
    "build.gradle": {"gradle.lockfile"},
    "build.gradle.kts": {"gradle.lockfile"},
    "Cargo.toml": {"Cargo.lock"},
    "Gemfile": {"Gemfile.lock"},
    "composer.json": {"composer.lock"},
    "pubspec.yaml": {"pubspec.lock"},
    "mix.exs": {"mix.lock"},
    "Package.swift": {"Package.resolved"},
    "Podfile": set(),
}
PYTHON_MANIFESTS = {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile"}
DOTNET_PROJECTS = {".csproj", ".fsproj", ".vbproj"}

EXACT = re.compile(r"([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,*]+)\s*(?:;.*|--hash.*)?")
NAME = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:$|[\[<>=!~;@,\s(])")
INCLUDE = re.compile(r"(?:-r|--requirement)[\s=]*(\S+)")
EDITABLE = re.compile(r"(?:-e|--editable)[\s=]*(\S+)")

XML_ASIDES = re.compile(r"<!--.*?-->|<exclusions>.*?</exclusions>", re.DOTALL)
POM_DEPENDENCY = re.compile(r"<dependency>(.*?)</dependency>", re.DOTALL)
POM_PART = re.compile(r"<(groupId|artifactId|version)>\s*([^<]*?)\s*</")

TABLE = re.compile(r"^\s*\[{1,2}([^\[\]\"']+)\]{1,2}\s*(?:#.*)?$", re.MULTILINE)
# `name = [ ... ]`, where the list may hold brackets inside quotes and comments
LIST = re.compile(r"^\s*([\w-]+)\s*=\s*\[((?:[^\]\"'#]|\"[^\"\n]*\"|'[^'\n]*'|#[^\n]*)*)\]", re.MULTILINE)
QUOTED = re.compile(r"#[^\n]*|\"([^\"\n]*)\"|'([^'\n]*)'")
KEY = re.compile(r"^\s*[\"']?([A-Za-z0-9._-]+)[\"']?\s*=", re.MULTILINE)


@dataclass
class Asked:
    """What a Python file asks for."""
    names: set[str] = field(default_factory=set)
    pinned: dict[str, str] = field(default_factory=dict)  # name to exact version
    unclear: bool = False  # it also asks for something without a name that can be looked up


# Requirements files -----------------------------------------------------------


def is_requirements_file(file: Path) -> bool:
    name = file.stem.lower()
    if "requirements" not in name and file.parent.name.lower() != "requirements":
        return False
    # requirements.in is the loose original of a requirements.txt beside it
    return file.suffix == ".txt" or (file.suffix == ".in" and not file.with_suffix(".txt").exists())


def requirement_lines(file: Path, seen: set[Path] | None = None) -> list[str]:
    """The requirements in a file and in the files it includes with -r."""
    seen = set() if seen is None else seen
    seen.add(file)
    lines = []
    for line in read_text(file).replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        include, editable = INCLUDE.fullmatch(line), EDITABLE.match(line)
        if include:
            included = (file.parent / include.group(1)).resolve()
            if not included.is_file():
                lines.append(line)
            elif included not in seen:
                lines += requirement_lines(included, seen)
        elif editable:
            if not editable.group(1).startswith("."):  # a folder of the project has files of its own
                lines.append(line)
        elif line and not line.startswith("-"):
            lines.append(line)
    return lines


def is_fixed(requirements: list[str]) -> bool:
    return all(EXACT.fullmatch(line) for line in requirements)


def read_requirements(requirements: list[str]) -> Asked:
    asked = Asked()
    for line in requirements:
        exact, name = EXACT.fullmatch(line), NAME.match(line)
        if exact:
            asked.pinned[normal(exact.group(1))] = exact.group(2)
        if not name:
            asked.unclear = True
        elif ";" not in line:  # "only on Windows" and the like needn't be installed here
            asked.names.add(normal(name.group(1)))
    return asked


# Other Python files -----------------------------------------------------------


def in_lists(body: str, only: str | None = None) -> list[str]:
    return [
        double or single
        for name, content in LIST.findall(body) if only in (None, name)
        for double, single in QUOTED.findall(re.sub(r"\{[^{}]*\}", "", content)) if double or single
    ]


def read_pyproject(text: str) -> Asked:
    parts = TABLE.split(text)
    lines = []
    for table, body in zip(parts[1::2], parts[2::2]):
        table = table.strip()
        if table == "project":
            lines += in_lists(body, only="dependencies")
        elif table in ("project.optional-dependencies", "dependency-groups", "tool.pdm.dev-dependencies"):
            lines += in_lists(body)
        elif table == "tool.uv":
            lines += in_lists(body, only="dev-dependencies")
        elif re.fullmatch(r"tool\.poetry(\.group\..+)?\.(dev-)?dependencies", table):
            lines += [key for key in KEY.findall(body) if key != "python"]
    return read_requirements(lines)


def read_pipfile(text: str) -> Asked:
    parts = TABLE.split(text)
    return read_requirements([
        key for table, body in zip(parts[1::2], parts[2::2])
        if table.strip() in ("packages", "dev-packages") for key in KEY.findall(body)
    ])


def read_python_manifest(file: Path) -> Asked:
    text = read_text(file)
    if file.name == "pyproject.toml":
        return read_pyproject(text)
    if file.name == "Pipfile":
        return read_pipfile(text)
    return Asked(unclear=bool(re.search(r"\b(install|setup|tests|extras)_requires?\b|options\.extras_require", text)))


# Java -------------------------------------------------------------------------


def read_pom(text: str) -> set[str]:
    """The packages to which a Maven file itself gives a version."""
    text = XML_ASIDES.sub("", text)
    names = set()
    for block in POM_DEPENDENCY.findall(text):
        parts = dict(POM_PART.findall(block))
        version = parts.get("version", "")
        variable = re.search(r"\$\{([^}]*)\}", version)
        if version and (variable is None or f"<{variable.group(1)}>" in text):
            names.add(f"{parts.get('groupId')}:{parts.get('artifactId')}")
    return names


# Which files have exact versions ----------------------------------------------


def names_dependencies(manifest: Path) -> bool:
    if manifest.name in PYTHON_MANIFESTS:
        asked = read_python_manifest(manifest)
        return bool(asked.names or asked.pinned or asked.unclear)
    if manifest.name == "package.json":
        try:
            content = json.loads(read_text(manifest))
            kinds = ("dependencies", "devDependencies", "optionalDependencies")
            return any(content.get(kind) for kind in kinds)
        except (ValueError, AttributeError, RecursionError):
            return True  # unreadable, so don't claim there is nothing to check
    return True


def is_npm_workspace(root: Path, folder: str) -> bool:
    try:
        workspaces = json.loads(read_text(root / "package.json")).get("workspaces") or []
        patterns = workspaces.get("packages", []) if isinstance(workspaces, dict) else workspaces
        return any(fnmatch.fnmatch(folder, str(pattern).removeprefix("./").rstrip("/")) for pattern in patterns)
    except (ValueError, AttributeError, TypeError, RecursionError):
        return False


def covers(lockfile: Path, manifest: Path) -> bool:
    """Does this lockfile hold the versions for this manifest?"""
    if lockfile.parent == manifest.parent:
        return True
    text = read_text(lockfile)
    folder = manifest.parent.relative_to(lockfile.parent).as_posix()
    if manifest.name == "Cargo.toml":
        name = re.search(r"^name\s*=\s*[\"']([^\"']+)", read_text(manifest), re.MULTILINE)
        return bool(name) and f'name = "{name.group(1)}"' in text
    if manifest.name == "package.json" and is_npm_workspace(lockfile.parent, folder):
        return True
    # npm, bun and uv write the folder in quotes, pnpm as a key, and newer yarn after "workspace:"
    exact = re.escape(folder)
    return bool(re.search(rf"\"{exact}\"|^\s+'?{exact}'?:\s*$|workspace:{exact}\"", text, re.MULTILINE))


@dataclass
class Manifests:
    lockfiles: list[Path] = field(default_factory=list)  # osv-scanner should read these
    fixed: dict[Path, Asked] = field(default_factory=dict)  # requirements files with only exact versions
    loose: dict[Path, Asked] = field(default_factory=dict)  # files where some version isn't exact
    covered: list[Path] = field(default_factory=list)  # loose files whose versions are in another file
    dotnet: list[Path] = field(default_factory=list)
    poms: dict[Path, set[str]] = field(default_factory=dict)  # Maven files and their exact packages


def find_manifests(project: Path, files: list[Path]) -> Manifests:
    found = Manifests()
    by_folder: dict[Path, dict[str, Path]] = {}
    for file in files:
        by_folder.setdefault(file.parent, {})[file.name] = file
        if file.name in LOCKFILES:
            found.lockfiles.append(file)
        elif file.name == "pom.xml":
            found.poms[file] = read_pom(read_text(file))
        elif is_requirements_file(file):
            lines = requirement_lines(file)
            (found.fixed if is_fixed(lines) else found.loose)[file] = read_requirements(lines)
        elif file.suffix in DOTNET_PROJECTS and "PackageReference" in read_text(file):
            found.dotnet.append(file)
    requirements = {**found.fixed, **found.loose}
    for file in files:
        if file.name not in NEEDS_LOCKFILE or not names_dependencies(file):
            continue
        asked = read_python_manifest(file) if file.name in PYTHON_MANIFESTS else Asked()
        beside = set().union(*(other.names for path, other in requirements.items() if path.parent == file.parent))
        parents = [folder for folder in (file.parent, *file.parent.parents) if folder.is_relative_to(project)]
        locks = [by_folder[f][n] for f in parents for n in NEEDS_LOCKFILE[file.name] if n in by_folder.get(f, {})]
        if any(covers(lock, file) for lock in locks) or (asked.names and not asked.unclear and asked.names <= beside):
            found.covered.append(file)
        else:
            found.loose[file] = asked
    return found
