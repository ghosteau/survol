"""What a finding is, how it is ranked to begin with, and where results are saved."""

import hashlib
import json
import os
import re
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field, fields
from datetime import date
from pathlib import Path

from tools import run_tool
from versions import highest, normal

TIERS = ("urgent", "mild", "low")
RESULTS_FOLDER = ".survol"
RESULTS_FILE = "findings.json"
CHOICES_FILE = "choices.json"

SEVERITY_TIERS = {
    "malicious": "urgent", "critical": "urgent", "high": "urgent", "error": "urgent",
    "medium": "mild", "moderate": "mild", "warning": "mild",
    "low": "low", "info": "low", "note": "low",
}

# A password in a path with one of these words is often made up.
TEST_WORDS = {"test", "tests", "testing", "testdata", "e2e", "spec", "specs", "fixture", "fixtures", "mock", "mocks"}
EXAMPLE_WORDS = {"example", "examples", "sample", "samples", "doc", "docs", "documentation", "readme", "md", "rst"}
PATH_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+")
SHORTEST_SECRET = 4
LONG_WORD = 1000  # characters: probably a whole file written on one line
PRIVATE_KEY = re.compile(
    r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY.*?-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----", re.DOTALL
)


class ResultsFolderError(Exception):
    """The results folder leads somewhere outside the project."""


@dataclass
class Finding:
    kind: str  # "dependency", "secret", "code" or "hygiene"
    title: str
    tool: str
    rule: str
    key: str  # what makes it this finding; only ever hashed into the ID, never saved
    severity: str  # the scanner's own word or score
    path: str = ""  # relative to the project, with "/"
    line: int | None = None
    cell: int | None = None
    weakness: str = ""  # the general kind of mistake, such as CWE-95
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    vulnerabilities: list[dict] = field(default_factory=list)  # ids, summary, severity, fixed_version
    indirect: bool = False  # a dependency that another package brought in
    environment: str = ""  # the installed packages it was found in, instead of a file
    in_files: bool = True  # for a secret: in a file that git doesn't ignore
    in_history: bool = False
    other_places: list[str] = field(default_factory=list)
    history: list[dict] = field(default_factory=list)  # path, line, commit, date: the oldest commit for each path
    ignored_places: list[str] = field(default_factory=list)  # "path:line" in files that git ignores, which use it too
    id: str = ""
    start_tier: str = ""
    tier: str = ""
    reason: str = ""
    tier_set_by: str = "scanner"  # "scanner", "claude" or "you"
    plain_title: str = ""  # Claude's wording, shown instead of the scanner's


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    complete: bool = True  # False when the scanner didn't run, or not fully
    checked: set[str] = field(default_factory=set)  # what the scanner really read, see `proofs`
    facts: list[str] = field(default_factory=list)  # about the project, useful for ranking


def some_of(names: list[str], shown: int = 3) -> str:
    rest = len(names) - shown
    return ", ".join(names[:shown]) + (f" and {rest} more" if rest > 0 else "")


def brought_in_by(path: str) -> str:
    return f"packages brought in by {path}"


def pinned_in(path: str, package: str) -> str:
    return f"{normal(package)} in {path}"


def proofs(finding: Finding) -> set[str]:
    """What a check must have read before a missing finding means that it is gone. Any one is enough."""
    tool = finding.tool.split(", ")[0]
    if tool.startswith("GitHub") or finding.kind == "secret" or finding.rule == "secret-in-ignored-file":
        return {tool}
    if finding.indirect:
        return {brought_in_by(finding.path)}
    if finding.kind == "dependency":
        return {finding.path, pinned_in(finding.path, finding.package)}
    return {finding.path}


def tidy_path(path: str) -> str:
    return unicodedata.normalize("NFC", path.replace("\\", "/")).removeprefix("./")


def fingerprint(finding: Finding) -> str:
    # One leaked key is one problem, wherever it was found and whichever rule found it.
    if finding.kind == "secret":
        parts = [finding.kind, finding.key]
    else:
        parts = [finding.kind, finding.rule, tidy_path(finding.path), finding.key]
    return hashlib.sha256("\0".join(parts).encode(errors="surrogatepass")).hexdigest()


def finding_id(finding: Finding, length: int = 6) -> str:
    return "SV-" + fingerprint(finding)[:length]


def starting_tier(kind: str, severity: str) -> str:
    if kind == "secret":
        return "urgent"
    if kind == "hygiene":
        return "low"
    try:
        score = float(severity)
    except ValueError:
        # Unknown severities start as mild, so that they aren't buried.
        return SEVERITY_TIERS.get(severity.lower(), "mild")
    return "urgent" if score >= 7 else "mild" if score >= 4 else "low"


def worst(kind: str, severities: list[str]) -> str:
    return min(severities, key=lambda severity: TIERS.index(starting_tier(kind, severity)))


def package_title(finding: Finding) -> str:
    count = len(finding.vulnerabilities)
    holes = "1 known vulnerability" if count == 1 else f"{count} known vulnerabilities"
    origin = " (brought in by another package)" if finding.indirect else ""
    name = f"{finding.package} {finding.version}".strip()
    return f"{name}{origin} has {holes}"


def join_vulnerabilities(first: list[dict], second: list[dict]) -> list[dict]:
    joined = [dict(hole) for hole in first]
    for hole in second:
        same = next((known for known in joined if set(known["ids"]) & set(hole["ids"])), None)
        if same is None:
            joined.append(dict(hole))
        else:
            same["ids"] = same["ids"] + [i for i in hole["ids"] if i not in same["ids"]]
            same["severity"] = worst("dependency", [same["severity"], hole["severity"]])
            same["fixed_version"] = highest([same["fixed_version"], hole["fixed_version"]])
    return joined


def is_generic(finding: Finding) -> bool:
    """Was this secret recognised by the words around it, and not by a provider's own format?"""
    return finding.rule.startswith("generic-")


def join_places(first: Finding, second: Finding) -> None:
    """Show where a secret leaks now, or else where it leaked, or else the ignored file that holds it."""
    def rank(finding: Finding) -> int:
        return 0 if finding.in_files else 1 if finding.in_history else 2

    files = [path for f in (first, second) if f.in_files for path in (f.path, *f.other_places)]
    if rank(second) < rank(first):
        first.path, first.line = second.path, second.line
    first.other_places = [path for path in dict.fromkeys(files) if path != first.path]
    known = {sighting["path"] for sighting in first.history}
    first.history += [sighting for sighting in second.history if sighting["path"] not in known]
    # One line for each file: a log can hold a key in a million lines.
    named = {place.rpartition(":")[0] for place in first.ignored_places}
    first.ignored_places += [place for place in second.ignored_places if place.rpartition(":")[0] not in named]
    if is_generic(first) and not is_generic(second):
        first.rule, first.title = second.rule, second.title


def join(first: Finding, second: Finding) -> None:
    """Fold a second sighting of the same problem into the first."""
    if first.kind == "secret":
        join_places(first, second)
    first.in_files = first.in_files or second.in_files
    first.in_history = first.in_history or second.in_history
    first.severity = worst(first.kind, [first.severity, second.severity])
    first.vulnerabilities = join_vulnerabilities(first.vulnerabilities, second.vulnerabilities)
    first.fixed_version = highest([first.fixed_version, second.fixed_version])
    versions = first.version.split(", ") if first.version else []
    first.version = ", ".join(versions + [v for v in [second.version] if v and v not in versions])
    first.environment = first.environment or second.environment
    if second.tool not in first.tool.split(", "):
        first.tool += f", {second.tool}"


def merge(findings: list[Finding]) -> list[Finding]:
    """Join repeats, then give every finding its ID and starting tier."""
    known: dict[str, Finding] = {}
    for finding in findings:
        finding.path = tidy_path(finding.path)
        if finding.kind == "dependency":
            finding.key = finding.package.lower()
        same = known.setdefault(fingerprint(finding), finding)
        if same is not finding:
            join(same, finding)
    short = Counter(finding_id(finding) for finding in known.values())
    for finding in known.values():
        finding.id = finding_id(finding)
        if short[finding.id] > 1:  # two different problems, so give both a longer ID
            finding.id = finding_id(finding, length=16)
        if finding.kind == "dependency":
            finding.title = package_title(finding)
        finding.start_tier = finding.tier = starting_tier(finding.kind, finding.severity)
    return by_tier(sorted(known.values(), key=lambda f: (not f.ignored_places, f.path, f.line or 0, f.id)))


def has_full_fix(finding: Finding) -> bool:
    """Does the fixed version solve every one of its vulnerabilities?"""
    return bool(finding.fixed_version) and all(hole["fixed_version"] for hole in finding.vulnerabilities)


def words_of(path: str) -> set[str]:
    return {word.lower() for word in PATH_WORD.findall(path)}


def looks_made_up(path: str) -> bool:
    return bool((TEST_WORDS | EXAMPLE_WORDS) & words_of(path))


def rank_secrets(findings: list[Finding]) -> None:
    """Rank leaked secrets by where they are, so that nobody has to read one to judge it."""
    for finding in findings:
        if finding.kind != "secret":
            continue
        paths = [finding.path, *finding.other_places, *(sighting["path"] for sighting in finding.history)]
        what = "password" if "password" in finding.rule else "key"
        if finding.ignored_places or not is_generic(finding) or not all(map(looks_made_up, paths)):
            exact = "" if is_generic(finding) else f" ({finding.rule})"
            finding.plain_title = f"Leaked {what}{exact}{' that is still in use' if finding.ignored_places else ''}"
            finding.reason = ("It was committed, and git keeps every version of a file" if finding.in_history
                              else "It is in a file that git doesn't ignore")
            if finding.ignored_places:
                finding.reason += f". {some_of(finding.ignored_places)} still uses it"
        elif all(TEST_WORDS & words_of(path) for path in paths):
            finding.tier, finding.plain_title = "low", f"{what.capitalize()} written in a test"
            finding.reason = "Only tests hold it, so it is probably made up. Judged by the place, without reading it"
        else:
            finding.tier, finding.plain_title = "mild", f"{what.capitalize()} written in an example or documentation"
            finding.reason = ("Probably made up, but check that it was never real. "
                              "Judged by the place, without reading it")
        if finding.tool.startswith("GitHub"):
            finding.plain_title = ""  # its own title names the provider


def possible_values(text: str) -> Iterator[str]:
    """Every part of a text that could be a password or a key."""
    for key in PRIVATE_KEY.findall(text):
        yield from (key, key.replace("\n", "\r\n"))
    # One at a time: all of them together can take more memory than there is.
    for word in (match[0] for match in re.finditer(r"\S+", text)):
        if len(word) > LONG_WORD:  # every start with every end would take long, and one could fit an ID by chance
            for quote in "\"'`":
                yield from (match[0].rstrip("\\") for match in re.finditer(f"[^{quote}]+", word))
            continue
        starts = [0, *(match.end() for match in re.finditer(r"[\"'`(<\[{=:,;@&|]", word))]
        ends = [len(word), *(match.start() for match in re.finditer(r"[\"'`)>\]},;.:@!?&|\\]", word))]
        yield from (word[start:end] for start in starts for end in ends if end - start >= SHORTEST_SECRET)


def is_leaked(value: str, secrets: list[Finding]) -> bool:
    """Is this the value of one of these secrets? Compares hashes, because the values aren't kept."""
    key = hashlib.sha256(value.encode(errors="surrogatepass")).hexdigest()  # what betterleaks reports
    leaked = tuple(finding.id.removeprefix("SV-") for finding in secrets)
    return fingerprint(Finding("secret", "", "", "", key, "")).startswith(leaked)


def repeats_a_secret(text: str, findings: list[Finding]) -> bool:
    """Does this text hold the value of a leaked secret?"""
    secrets = [finding for finding in findings if finding.kind == "secret"]
    return bool(secrets) and any(is_leaked(value, secrets) for value in possible_values(text))


def by_tier(findings: list[Finding]) -> list[Finding]:
    """Most urgent first. Findings in the same tier keep their order."""
    return sorted(findings, key=lambda finding: TIERS.index(finding.tier))


def results_folder(project: Path) -> Path:
    return project.resolve() / RESULTS_FOLDER


def write_result(project: Path, name: str, text: str) -> Path:
    """Write one file in the results folder, never through a link to somewhere else."""
    folder = results_folder(project)
    folder.mkdir(exist_ok=True)
    if folder.resolve() != folder:
        raise ResultsFolderError(f"{RESULTS_FOLDER} leads outside the project, so nothing was saved.")
    for file_name, content in ((".gitignore", "*\n"), (name, text)):
        handle, temporary = tempfile.mkstemp(dir=folder)
        # File names on Linux needn't be valid text.
        with open(handle, "w", encoding="utf-8", errors="backslashreplace", newline="\n") as file:
            file.write(content)
        os.replace(temporary, folder / file_name)
    return folder / name


def save(project: Path, findings: list[Finding], not_checked: list[str], scanned: date | None = None) -> None:
    """`scanned` is the day of a new scan. Without it, the day that was saved before stays."""
    day = scanned or scan_day(project)
    saved = [{k: v for k, v in asdict(finding).items() if k != "key"} for finding in findings]
    content = {"format": 1, "scanned": str(day) if day else None, "findings": saved, "not_checked": not_checked}
    write_result(project, RESULTS_FILE, json.dumps(content, indent=2, ensure_ascii=False) + "\n")


def why_untrusted(project: Path) -> str | None:
    """Results that came with the project could have been written to hide something."""
    if not (project / ".git").exists():
        return None
    tracked = run_tool(["git", "ls-files", "--", f":(icase){RESULTS_FOLDER}"], project)
    if tracked.status != "ok" or tracked.code != 0:
        return f"git couldn't say whether {RESULTS_FOLDER} came with the project"
    if tracked.stdout.strip():
        return f"{RESULTS_FOLDER} is committed to git, and results that come with a project can't be trusted"
    return None


def read_result(project: Path, name: str) -> dict | None:
    """Read one file from the results folder, or None if it can't be trusted."""
    file = results_folder(project) / name
    if file.resolve() != file or not file.is_file() or why_untrusted(project):
        return None
    try:
        content = json.loads(file.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return None
    return content if isinstance(content, dict) else None


def load(project: Path) -> tuple[list[Finding], list[str]] | None:
    """Read saved results, or None if there are none that can be used."""
    names = {f.name for f in fields(Finding)}
    try:
        content = read_result(project, RESULTS_FILE) or {}
        findings = [
            Finding(**{k: v for k, v in entry.items() if k in names}, key="")
            for entry in content["findings"]
        ]
        if any(finding.tier not in TIERS for finding in findings):
            return None
        return findings, list(content["not_checked"])
    except (KeyError, TypeError, AttributeError):
        return None


def scan_day(project: Path) -> date | None:
    """When the saved results were found, or None if that isn't known."""
    try:
        return date.fromisoformat((read_result(project, RESULTS_FILE) or {}).get("scanned"))
    except (TypeError, ValueError):
        return None


def load_choices(project: Path) -> dict[str, dict]:
    """The tiers you set yourself, by finding ID."""
    choices = read_result(project, CHOICES_FILE) or {}
    return {
        identifier: choice for identifier, choice in choices.items()
        if isinstance(choice, dict) and choice.get("tier") in TIERS
        and isinstance(choice.get("reason"), str) and isinstance(choice.get("vulnerabilities"), list)
    }


def save_choice(project: Path, finding: Finding, changed: date | None = None) -> None:
    """`changed` is the day you replaced a leaked secret."""
    choices = load_choices(project)
    choices[finding.id] = {
        "tier": finding.tier, "reason": finding.reason,
        "vulnerabilities": [i for hole in finding.vulnerabilities for i in hole["ids"]],
        **({"changed": str(changed)} if changed else {}),
    }
    write_result(project, CHOICES_FILE, json.dumps(choices, indent=2, ensure_ascii=False) + "\n")
