"""Finds dependencies with known vulnerabilities, using osv-scanner."""

import json
import re
import tempfile
from importlib import metadata
from pathlib import Path

from files import project_files, relative, site_packages_in
from findings import CheckResult, Finding, brought_in_by, pinned_in
from manifests import PYTHON_MANIFESTS, Asked, find_manifests, is_requirements_file
from suppressions import some_of
from tools import ToolResult, run_tool, why_failed
from versions import highest, normal, smallest_fix, version_key

GOOD_CODES = (0, 1, 128)  # nothing found, vulnerabilities found, no dependencies found
NO_SETTINGS = Path(__file__).resolve().parents[1] / "rules" / "osv-scanner.toml"
SCANNED = re.compile(r"^Scanned (.+) file and found (\d+) package", re.MULTILINE)
UNRESOLVED = re.compile(r"^failed resolution for (.+?\.\w+): ", re.MULTILINE)
OTHER_ERROR = re.compile(
    r"^Error running (?!transitivedependency/requirements\b.*: failed resolution for )", re.MULTILINE)
COMMAND = [
    "osv-scanner", "scan", "source", "--format", "json", "--config", str(NO_SETTINGS),
    # Working out what a Maven file brings in would contact any server that the file names.
    "--x-disable-plugins", "transitivedependency/pomxml",
    # This would build the project's Go or Rust code.
    "--no-call-analysis=all",
]


# Installed packages -----------------------------------------------------------


def installed_versions(site_packages: Path) -> list[str]:
    """Read what is installed from the files on disk, without starting that Python."""
    versions = set()
    for distribution in metadata.distributions(path=[str(site_packages)]):
        name, version = distribution.metadata.get("Name"), distribution.metadata.get("Version")
        if name and version:
            versions.add(f"{name}=={version}")
    return sorted(versions)


def find_site_packages(project: Path, manifest: Path) -> Path | None:
    for folder in (manifest.parent, project):
        for name in (".venv", "venv", "env"):
            for found in site_packages_in(folder / name):
                if relative(found, project):
                    return found
    return None


def still_installed(project: Path, finding: Finding) -> bool:
    """Is the vulnerable version still in the environment it was found in?"""
    if not finding.environment:
        return False
    installed = {tuple(entry.split("==", 1)) for entry in installed_versions(project / finding.environment)}
    return any(normal(name) == normal(finding.package) and version in finding.version.split(", ")
               for name, version in installed)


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


def read_osv(report: dict, project: Path, report_as: str | None = None, environment: str = "") -> list[Finding]:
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
            findings.append(Finding(
                kind="dependency", title="", tool="osv-scanner", rule="vulnerable-package",
                key=package["name"], severity=holes[0]["severity"], path=path,
                package=package["name"], version=package["version"],
                fixed_version=highest([hole["fixed_version"] for hole in holes]), vulnerabilities=holes,
                indirect=result["source"].get("type") == "unknown", environment=environment,
            ))
    return findings


# The check --------------------------------------------------------------------


def scan(project: Path, arguments: list[str]) -> tuple[dict, ToolResult]:
    result = run_tool([*COMMAND, *arguments], project)
    try:
        report = json.loads(result.stdout or "{}")
    except ValueError:
        report = {}
    return report, result


def without_drive(file: str) -> str:
    """osv-scanner leaves the drive or the first slash out of some messages."""
    return re.sub(r"^[A-Za-z]:", "", file.replace("\\", "/")).strip("/")


def scan_environment(project: Path, site_packages: Path, path: str) -> tuple[list[Finding], str | None]:
    """Check what is really installed, reporting it under the file that asked for it."""
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "requirements.txt")
        file.write_text("\n".join(installed_versions(site_packages)) + "\n", encoding="utf-8")
        report, result = scan(project, ["--no-resolve", "-L", f"requirements.txt:{file}"])
    findings = read_osv(report, project, report_as=path, environment=relative(site_packages, project))
    problem = why_failed("osv-scanner", result, GOOD_CODES)
    if not problem and OTHER_ERROR.search(result.stderr):
        problem = "osv-scanner couldn't finish"
    return findings, problem


def versions_not_fixed(path: str) -> Finding:
    return Finding(
        kind="hygiene", title=f"Exact versions aren't fixed in {path}", tool="osv-scanner",
        rule="versions-not-fixed", key=path, severity="low", path=path,
        reason="The next install can bring in versions that nobody has checked",
    )


def is_pinned(finding: Finding, asked: Asked) -> bool:
    pinned = asked.pinned.get(normal(finding.package))
    return pinned is not None and version_key(pinned) == version_key(finding.version)


def describe_gap(asked: Asked, site_packages: Path, environment: str) -> str | None:
    """Say which packages a file asks for that its environment doesn't hold."""
    installed = {normal(entry.split("==", 1)[0]) for entry in installed_versions(site_packages)}
    missing = sorted(asked.names - installed)
    if missing:
        rest = f" and {len(missing) - 5} more" if len(missing) > 5 else ""
        return f"{', '.join(missing[:5])}{rest} not installed in {environment}"
    if asked.unclear:
        return f"it doesn't name every package plainly, so only what is installed in {environment} was checked"
    return None


def check_dependencies(project: Path) -> CheckResult:
    project = project.resolve()
    files = list(project_files(project))
    manifests = find_manifests(project, files)

    # osv-scanner doesn't recognise files such as requirements/base.txt or requirements.in by itself.
    usual = [file for file in manifests.fixed if "requirements" in file.stem and file.suffix == ".txt"]
    unusual = [f"requirements.txt:{file}" for file in manifests.fixed if file not in usual]
    extra = [argument for file in unusual for argument in ("-L", file)]
    report, result = scan(project, ["-r", str(project), *extra])

    outcome = CheckResult()
    problem = why_failed("osv-scanner", result, GOOD_CODES)
    if not problem and OTHER_ERROR.search(result.stderr):
        problem = "osv-scanner couldn't finish, so some vulnerabilities may be missing"
    if problem:
        outcome.complete = False
        outcome.not_checked.append(f"Dependencies: {problem}")
        if result.status != "ok":
            return outcome

    packages_in = {relative(Path(name), project): int(number) for name, number in SCANNED.findall(result.stderr)}
    unresolved = {without_drive(name) for name in UNRESOLVED.findall(result.stderr)}
    loose = {relative(file, project): asked for file, asked in manifests.loose.items()}
    # In a loose file, osv-scanner guesses every version that isn't exact.
    outcome.findings = [
        finding for finding in read_osv(report, project)
        if finding.path not in loose or is_pinned(finding, loose[finding.path])
    ]

    for file in [*manifests.lockfiles, *manifests.fixed, *manifests.poms]:
        path = relative(file, project)
        if path not in packages_in:
            outcome.not_checked.append(f"Dependencies in {path}: osv-scanner couldn't read the file")
            continue
        if file in manifests.poms:
            outcome.checked.update(pinned_in(path, name) for name in manifests.poms[file])
            continue
        outcome.checked.add(path)
        if without_drive(file.as_posix()) not in unresolved:
            outcome.checked.add(brought_in_by(path))
        else:
            outcome.not_checked.append(f"Packages brought in by {path}: osv-scanner couldn't work out which ones")
    outcome.checked.update(relative(file, project) for file in manifests.covered)

    if manifests.poms:
        outcome.not_checked.append(
            "Java packages that others bring in, or that have no version of their own, in "
            f"{some_of([relative(file, project) for file in manifests.poms])}: looking them up would contact "
            "servers that the project chooses"
        )

    for file in manifests.dotnet:
        path = relative(file, project)
        if packages_in.get(path):
            outcome.checked.add(path)
        else:
            outcome.not_checked.append(f"Dependencies in {path}: osv-scanner found no exact versions in it")

    environments: dict[Path, str | None] = {}
    for file, asked in manifests.loose.items():
        path = relative(file, project)
        if path in packages_in:
            outcome.checked.update(pinned_in(path, name) for name in asked.pinned)
        is_python = is_requirements_file(file) or file.name in PYTHON_MANIFESTS
        site_packages = find_site_packages(project, file) if is_python else None
        if file.name == "Podfile":
            outcome.not_checked.append(f"Dependencies in {path}: osv-scanner doesn't cover CocoaPods")
            continue
        if site_packages is None:
            outcome.not_checked.append(f"Dependencies in {path}: exact versions aren't fixed")
            outcome.findings.append(versions_not_fixed(path))
            continue
        if site_packages not in environments:
            found, problem = scan_environment(project, site_packages, path)
            environments[site_packages] = problem
            outcome.findings += found
        gap = environments[site_packages]
        if gap:
            outcome.complete = False
        else:
            gap = describe_gap(asked, site_packages, relative(site_packages, project).split("/")[0])
        if gap:
            outcome.not_checked.append(f"Dependencies in {path}: {gap}")
        else:
            outcome.checked.update((path, brought_in_by(path)))
    if not outcome.complete:
        outcome.checked.clear()
    return outcome
