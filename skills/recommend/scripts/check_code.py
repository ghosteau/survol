"""Finds risky code, using semgrep with its online rules and Survol's own."""

import ast
import json
import re
import tempfile
import warnings
from collections import Counter
from pathlib import Path

from files import project_files, read_text, relative
from findings import CheckResult, Finding, some_of, worst
from notebooks import CellMap, NotebookError, extract_notebook
from pytorch import pytorch_facts
from tools import run_tool, why_failed

OWN_RULES = Path(__file__).resolve().parents[1] / "rules" / "ml.yaml"

# semgrep's general rules, and the extra ones it has for some files.
GENERAL_RULES = "p/default"
EXTRA_RULES = {
    ".py": "p/python",
    ".js": "p/javascript", ".jsx": "p/javascript", ".mjs": "p/javascript", ".cjs": "p/javascript",
    ".ts": "p/typescript", ".tsx": "p/typescript",
}
REPLACED_RULES = (
    "generic.secrets.",  # secrets have their own check
    "trailofbits.python.pickles-in-pytorch.",  # flags torch.load with the safe setting on too, and torch.save
)
# A setting that is missing, where the default is already good. There is nothing to judge, so Survol ranks it.
GOOD_BY_DEFAULT = {
    "package_managers.dependabot.dependabot-missing-cooldown.dependabot-missing-cooldown": (
        "Dependabot has no waiting time of its own",
        "GitHub already waits 3 days before it suggests a new version. A longer wait gives others more time to "
        "notice a bad one",
    ),
}
COVERED = {*EXTRA_RULES, ".java", ".go", ".rb", ".php", ".cs", ".kt", ".kts", ".scala", ".sol", ".tf"}
# semgrep also lists many of these as scanned, but hardly any of its rules look at them.
BARELY_COVERED = {
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++", ".hxx": "C++",
    ".m": "Objective-C or MATLAB", ".mm": "Objective-C", ".rs": "Rust", ".swift": "Swift", ".zig": "Zig",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".bat": "Windows batch", ".cmd": "Windows batch",
    ".ps1": "PowerShell", ".psm1": "PowerShell", ".pl": "Perl", ".pm": "Perl", ".lua": "Lua", ".sql": "SQL",
    ".r": "R", ".jl": "Julia", ".lean": "Lean", ".hs": "Haskell", ".ml": "OCaml", ".clj": "Clojure",
    ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".dart": "Dart", ".groovy": "Groovy",
    ".vb": "Visual Basic", ".fs": "F#", ".pyw": "Python in .pyw files", ".pyx": "Cython",
    ".mts": "TypeScript in .mts files", ".cts": "TypeScript in .cts files",
    ".vue": "Vue", ".svelte": "Svelte", ".astro": "Astro", ".html": "HTML", ".htm": "HTML",
    ".erb": "ERB templates", ".ejs": "EJS templates", ".jsp": "JSP", ".cshtml": "Razor", ".razor": "Razor",
}


def count(number: int, word: str) -> str:
    return f"{number} {word}" if number == 1 else f"{number} {word}s"


def is_valid_python(file: Path) -> bool:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            ast.parse(read_text(file))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
    return True


def is_wanted(match: dict) -> bool:
    """Leave out rules that aren't about security, and the ones that Survol has something better for."""
    category = match["extra"].get("metadata", {}).get("category", "security")
    return category == "security" and not match["check_id"].startswith(REPLACED_RULES)


def describe(rule: str, metadata: dict) -> tuple[str, str, str]:
    """A rule's name, title and weakness, built only from text that ships with the rule."""
    weakness = metadata.get("cwe") or ""
    number = re.match(r"CWE-\d+", weakness[0] if isinstance(weakness, list) else weakness)
    weakness = number.group() if number else ""
    short_name = rule.rsplit(".", 1)[-1]
    if "title" in metadata:  # one of Survol's own; semgrep puts its folder in front of the name
        return short_name, metadata["title"], weakness
    title = short_name.replace("-", " ").replace("_", " ").capitalize()
    return rule, f"{title} ({weakness})" if weakness else title, weakness


def join_same_weakness(findings: list[Finding]) -> list[Finding]:
    """Several rules often describe one mistake. Keep one finding per weakness and line."""
    groups: dict[tuple, list[Finding]] = {}
    for number, finding in enumerate(findings):
        groups.setdefault((finding.path, finding.cell, finding.line, finding.weakness or number), []).append(finding)
    joined = []
    for group in groups.values():
        severity = worst("code", [finding.severity for finding in group])
        # Survol's own rules have no dots in their name, and the clearest title.
        best = min(group, key=lambda f: ("." in f.rule, f.severity != severity, f.rule))
        best.severity = severity
        joined.append(best)
    return joined


def read_semgrep(report: dict, project: Path, cells: Path, notebooks: dict[str, tuple[str, CellMap]]) -> list[Finding]:
    """`notebooks` maps each extracted file's name to its notebook and cells."""
    findings = []
    seen = Counter()
    lines: dict[Path, list[str]] = {}
    for match in filter(is_wanted, report.get("results", [])):
        file = project / match["path"].replace("\\", "/")
        line, cell = match["start"]["line"], None
        # semgrep hides the line itself without a login. It is only used to build the ID.
        if file not in lines:
            lines[file] = read_text(file).splitlines() if file.is_file() else []
        text = lines[file][line - 1].strip() if line <= len(lines[file]) else ""
        if file.parent == cells:
            path, cell_map = notebooks[file.name]
            cell, line = cell_map.locate(line)
        else:
            path = relative(file, project)
        if path is None:
            continue
        rule, title, weakness = describe(match["check_id"], match["extra"].get("metadata", {}))
        seen[rule, path, text] += 1
        findings.append(Finding(
            kind="code", title=title, tool="semgrep", rule=rule, key=f"{text}#{seen[rule, path, text]}",
            severity=match["extra"]["severity"], path=path, line=line, cell=cell,
            weakness=weakness,
        ))
        if rule in GOOD_BY_DEFAULT:
            findings[-1].severity = "INFO"
            findings[-1].plain_title, findings[-1].reason = GOOD_BY_DEFAULT[rule]
    return join_same_weakness(findings)


def barely_covered_languages(files: list[Path]) -> list[str]:
    counts = Counter(BARELY_COVERED[file.suffix.lower()] for file in files if file.suffix.lower() in BARELY_COVERED)
    if not counts:
        return []
    names = ", ".join(f"{language} ({count(n, 'file')})" for language, n in counts.most_common())
    return [f"Risky code in {names}: there are few or no rules for it"]


def run_semgrep(project: Path, rules: list[str], targets: list[str], folder: Path) -> tuple[dict, str | None]:
    configs = [argument for rule in rules for argument in ("--config", rule)]
    # --disable-nosem: a comment in the project mustn't hide a finding
    result = run_tool(
        ["semgrep", "scan", "--json", "--metrics=off", "--disable-nosem", *configs, *targets], project,
        # Two scans at the same time would trip over the settings file that semgrep keeps in the home folder.
        settings={"SEMGREP_SETTINGS_FILE": str(folder / "settings.yml")},
    )
    try:
        report = json.loads(result.stdout or "{}")
    except ValueError:
        report = {}
    return report, why_failed("semgrep", result, (0,))


def check_code(project: Path) -> CheckResult:
    project = project.resolve()
    files = list(project_files(project))
    code = {relative(file, project): file for file in files if file.suffix.lower() in COVERED}
    outcome = CheckResult(not_checked=barely_covered_languages(files))

    with tempfile.TemporaryDirectory(prefix="survol-") as temporary:
        folder = Path(temporary).resolve()
        cells = folder / "cells"
        cells.mkdir()
        notebooks: dict[str, tuple[str, CellMap]] = {}
        for number, file in enumerate(f for f in files if f.suffix == ".ipynb"):
            path = relative(file, project)
            try:
                cell_map = extract_notebook(file, cells / f"{number}.py")
            except NotebookError as problem:
                outcome.not_checked.append(f"Risky code in {path}: {problem}")
                continue
            notebooks[f"{number}.py"] = (path, cell_map)
            if cell_map.left_out:
                outcome.not_checked.append(
                    f"Risky code in {path}: {count(cell_map.left_out, 'cell')} in another language"
                )
        extra = {EXTRA_RULES[f.suffix.lower()] for f in code.values() if f.suffix.lower() in EXTRA_RULES}
        online = [GENERAL_RULES, *sorted(extra | ({"p/python"} if notebooks else set()))]
        targets = [".", *([str(cells)] if notebooks else [])]
        report, problem = run_semgrep(project, [str(OWN_RULES), *online], targets, folder)
        if problem and "exit code" in problem:
            report, problem = run_semgrep(project, [str(OWN_RULES)], targets, folder)
            if not problem:
                outcome.complete = False
                outcome.not_checked.append("Common risks in code: semgrep couldn't use its online rules")
        if problem:
            outcome.complete = False
            outcome.not_checked.append(f"Risky code: {problem}")
            return outcome

        outcome.findings = read_semgrep(report, project, cells, notebooks)
        if any(finding.rule == "torch-load-may-run-code" for finding in outcome.findings):
            outcome.facts = pytorch_facts(project, files)
        report_gaps(outcome, report, project, cells, code, notebooks)
    return outcome


def report_gaps(outcome: CheckResult, report: dict, project: Path, cells: Path,
                code: dict[str, Path], notebooks: dict[str, tuple[str, CellMap]]) -> None:
    """Name every file that semgrep skipped or could only partly read."""

    def name(path: str) -> str | None:
        file = project / path.replace("\\", "/")
        return notebooks[file.name][0] if file.parent == cells else relative(file, project)

    scanned = {name(path) for path in report.get("paths", {}).get("scanned", [])}
    skipped = sorted((set(code) | {path for path, _ in notebooks.values()}) - scanned)
    if skipped:
        outcome.not_checked.append(
            f"Risky code in {count(len(skipped), 'file')} that semgrep skips, "
            f"such as tests and very large files: {some_of(skipped)}"
        )

    partly = {name(error["path"]) for error in report.get("errors", []) if error.get("path")}
    partly |= {path for path, file in code.items() if file.suffix == ".py" and not is_valid_python(file)}
    partly |= {path for file_name, (path, _) in notebooks.items() if not is_valid_python(cells / file_name)}
    partly = sorted(path for path in partly - set(skipped) if path)
    if partly:
        outcome.not_checked.append(
            f"Risky code in parts of {count(len(partly), 'file')} that couldn't be fully read: {some_of(partly)}"
        )
    if outcome.complete:
        outcome.checked = {path for path in scanned if path} - set(partly)
