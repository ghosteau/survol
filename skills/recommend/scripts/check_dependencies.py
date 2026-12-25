"""Finds dependencies with known vulnerabilities, using osv-scanner."""

import json
import re
import tempfile
from importlib import metadata
from pathlib import Path

from files import project_files, read_text, relative
from findings import CheckResult, Finding
from tools import run_tool, why_failed

GOOD_CODES = (0, 1, 128)  # nothing found, vulnerabilities found, no dependencies found

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "Pipfile.lock", "poetry.lock", "pdm.lock", "pylock.toml", "uv.lock",
    "pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile", "go.mod", "Cargo.lock",
    "Gemfile.lock", "composer.lock", "packages.lock.json", "mix.lock", "pubspec.lock",
    "conan.lock", "renv.lock", "stack.yaml.lock", "cabal.project.freeze",
}
# Files that name dependencies without exact versions, and the lockfiles that would add them.
NEEDS_LOCKFILE = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
    "pyproject.toml": {"poetry.lock", "pdm.lock", "pylock.toml", "uv.lock"},
    "Pipfile": {"Pipfile.lock"},
    "environment.yml": set(),
    "environment.yaml": set(),
    "build.gradle": {"gradle.lockfile"},
    "build.gradle.kts": {"gradle.lockfile"},
    "Cargo.toml": {"Cargo.lock"},
    "Gemfile": {"Gemfile.lock"},
    "composer.json": {"composer.lock"},
}
PYTHON_MANIFESTS = {"pyproject.toml", "Pipfile"}

EXACT = re.compile(r"[A-Za-z0-9._-]+\s*(\[[^\]]*\])?\s*={2,3}\s*[^\s;,*]+\s*(;.*|--hash.*)?")
INCLUDE = re.compile(r"(?:-r|--requirement)[\s=]+(\S+)")
SCANNED = re.compile(r"^Scanned (.+) file and found \d+ package", re.MULTILINE)
PYPROJECT_DEPENDENCIES = re.compile(
    r"^\s*dependencies\s*=\s*\[\s*[\"']|^\[tool\.poetry\.dependencies\]", re.MULTILINE
)


# Reading versions ------------------------------------------------------------


def version_key(version: str) -> tuple[int, ...]:
    release = re.match(r"\d+(\.\d+)*", version.lstrip("vV="))
    numbers = [int(part) for part in release.group().split(".")] if release else [0]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def smallest_fix(version: str, events: list[dict]) -> str:
    """The first fixed version on the branch that `version` belongs to."""
    current = version_key(version)
    later_fixes = []
    introduced = (0,)
    for event in events:
        if "introduced" in event:
            introduced = version_key(event["introduced"])
        elif "fixed" in event:
            if version_key(event["fixed"]) > current:
                if introduced <= current:
                    return event["fixed"]
                later_fixes.append(event["fixed"])
    return min(later_fixes, key=version_key, default="")


def installed_versions(site_packages: Path) -> list[str]:
    """Read what is installed from the files on disk, without starting that Python."""
    versions = set()
    for distribution in metadata.distributions(path=[str(site_packages)]):
        name, version = distribution.metadata.get("Name"), distribution.metadata.get("Version")
        if name and version:
            versions.add(f"{name}=={version}")
    return sorted(versions)


def requirement_lines(file: Path, seen: set[Path] | None = None) -> list[str]:
    """The requirements in a file and in the files it includes with -r."""
    seen = set() if seen is None else seen
    if file in seen or not file.is_file():
        return []
    seen.add(file)
    lines = []
    for line in read_text(file).replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        include = INCLUDE.fullmatch(line)
        if include:
            lines += requirement_lines((file.parent / include.group(1)).resolve(), seen)
        elif line and not line.startswith("-"):
            lines.append(line)
    return lines


def is_fixed(requirements: list[str]) -> bool:
    return all(EXACT.fullmatch(line) for line in requirements)


# Reading osv-scanner's report -------------------------------------------------


def by_familiarity(identifier: str) -> tuple[int, str]:
    order = ("CVE-", "GHSA-")
    return next((i for i, start in enumerate(order) if identifier.startswith(start)), len(order)), identifier


def score(severity: str) -> float:
    if severity == "malicious":
        return 11
    try:
        return float(severity)
    except ValueError:
        return 5  # unknown, so neither first nor last


def read_vulnerability(group: dict, package: dict, details: dict[str, dict]) -> dict:
    ids = sorted({*group["ids"], *group.get("aliases", [])}, key=by_familiarity)
    known = [details[i] for i in group["ids"] if i in details]
    events = [
        event
        for entry in known
        for affected in entry.get("affected", [])
        if affected.get("package", {}).get("name", "").lower() == package["name"].lower()
        for span in affected.get("ranges", [])
        if span["type"] != "GIT"
        for event in span["events"]
    ]
    malicious = any(i.startswith("MAL-") for i in ids)
    return {
        "ids": ids,
        "summary": next((entry["summary"] for entry in known if entry.get("summary")), ""),
        "severity": "malicious" if malicious else group.get("max_severity", ""),
        "fixed_version": smallest_fix(package["version"], events),
    }


def read_osv(report: dict, project: Path, report_as: str | None = None) -> list[Finding]:
    """One finding per vulnerable package. `report_as` replaces the path osv-scanner saw."""
    findings = []
    for result in report.get("results", []):
        path = report_as or relative(Path(result["source"]["path"]), project)
        if path is None:
            continue
        for entry in result["packages"]:
            package = entry["package"]
            details = {hole["id"]: hole for hole in entry.get("vulnerabilities", [])}
            holes = [read_vulnerability(group, package, details) for group in entry.get("groups", [])]
            if not holes:
                continue
            holes.sort(key=lambda hole: score(hole["severity"]), reverse=True)
            fixes = [hole["fixed_version"] for hole in holes if hole["fixed_version"]]
            findings.append(Finding(
                kind="dependency", title="", tool="osv-scanner", rule="vulnerable-package",
                key=package["name"], severity=holes[0]["severity"], path=path,
                package=package["name"], version=package["version"],
                fixed_version=max(fixes, key=version_key, default=""), vulnerabilities=holes,
                indirect=result["source"].get("type") == "unknown",
            ))
    return findings


# The check --------------------------------------------------------------------


def is_requirements_file(file: Path) -> bool:
    return file.suffix == ".txt" and ("requirements" in file.stem or file.parent.name == "requirements")


def names_dependencies(manifest: Path) -> bool:
    if manifest.name == "package.json":
        try:
            content = json.loads(read_text(manifest))
            return bool(content.get("dependencies") or content.get("devDependencies"))
        except (ValueError, AttributeError):
            return True  # unreadable, so don't claim there is nothing to check
    if manifest.name == "pyproject.toml":
        return bool(PYPROJECT_DEPENDENCIES.search(read_text(manifest)))
    return True


def folders_up_to(project: Path, folder: Path) -> list[Path]:
    return [f for f in (folder, *folder.parents) if f == project or project in f.parents]


def find_site_packages(project: Path, manifest: Path) -> Path | None:
    for folder in (manifest.parent, project):
        for name in (".venv", "venv", "env"):
            environment = folder / name
            for found in (environment / "Lib/site-packages", *environment.glob("lib/python*/site-packages")):
                if found.is_dir() and relative(found, project):
                    return found
    return None


def find_loose_manifests(project: Path, files: list[Path]) -> tuple[list[Path], list[Path]]:
    """Return the files without exact versions, and the requirements files with them."""
    names = {}
    for file in files:
        names.setdefault(file.parent, set()).add(file.name)
    loose, fixed = [], []
    for file in files:
        if is_requirements_file(file):
            (fixed if is_fixed(requirement_lines(file)) else loose).append(file)
    for file in files:
        if file.name in NEEDS_LOCKFILE and names_dependencies(file):
            nearby = set().union(*(names.get(f, set()) for f in folders_up_to(project, file.parent)))
            has_requirements = any(f.parent == file.parent for f in (*fixed, *loose))
            if nearby & NEEDS_LOCKFILE[file.name] or (file.name in PYTHON_MANIFESTS and has_requirements):
                continue
            loose.append(file)
    return loose, fixed


def scan(project: Path, arguments: list[str]):
    result = run_tool(["osv-scanner", "scan", "source", "--format", "json", *arguments], project)
    try:
        report = json.loads(result.stdout or "{}")
    except ValueError:
        report = {}
    return report, result


def check_environment(project: Path, site_packages: Path, path: str) -> tuple[list[Finding], str | None]:
    """Check what is really installed, reporting it under the file that asked for it."""
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "requirements.txt")
        file.write_text("\n".join(installed_versions(site_packages)) + "\n", encoding="utf-8")
        report, result = scan(project, ["--no-resolve", "-L", f"requirements.txt:{file}"])
    return read_osv(report, project, report_as=path), why_failed("osv-scanner", result, GOOD_CODES)


def versions_not_fixed(path: str) -> Finding:
    return Finding(
        kind="hygiene", title=f"Exact versions aren't fixed in {path}", tool="osv-scanner",
        rule="versions-not-fixed", key=path, severity="low", path=path,
    )


def check_dependencies(project: Path) -> CheckResult:
    project = project.resolve()
    files = list(project_files(project))
    loose, fixed = find_loose_manifests(project, files)

    # osv-scanner doesn't recognise files such as requirements/base.txt by itself.
    unusual = [f"requirements.txt:{file}" for file in fixed if "requirements" not in file.stem]
    extra = [argument for file in unusual for argument in ("-L", file)]
    report, result = scan(project, ["-r", str(project), *extra])

    outcome = CheckResult()
    problem = why_failed("osv-scanner", result, GOOD_CODES)
    if problem:
        outcome.complete = False
        outcome.not_checked.append(f"Dependencies: {problem}")
        if result.status != "ok":
            return outcome

    loose_paths = {relative(file, project) for file in loose}
    outcome.findings = [f for f in read_osv(report, project) if f.path not in loose_paths]

    scanned = {relative(Path(name), project) for name in SCANNED.findall(result.stderr)}
    for file in files:
        path = relative(file, project)
        if (file.name in LOCKFILES or file in fixed) and path not in scanned:
            outcome.unchecked_paths.add(path)
            outcome.not_checked.append(f"Dependencies in {path}: osv-scanner couldn't read the file")

    environments: dict[Path, str | None] = {}
    for file in loose:
        path = relative(file, project)
        is_python = is_requirements_file(file) or file.name in PYTHON_MANIFESTS
        site_packages = find_site_packages(project, file) if is_python else None
        if site_packages is None:
            outcome.unchecked_paths.add(path)
            outcome.not_checked.append(f"Dependencies in {path}: exact versions aren't fixed")
            outcome.findings.append(versions_not_fixed(path))
            continue
        if site_packages not in environments:
            found, problem = check_environment(project, site_packages, path)
            environments[site_packages] = problem
            outcome.findings += found
        if environments[site_packages]:
            outcome.complete = False
            outcome.not_checked.append(f"Dependencies in {path}: {environments[site_packages]}")
    return outcome
