"""Reads the alerts that GitHub already has for this project."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from findings import CheckResult, Finding
from tools import ToolResult, run_tool

# GitHub sends the secret itself with a secret alert, so only these fields are let through.
SECRET_FIELDS = ".[] | {number, type: .secret_type_display_name, path: .first_location_detected.path}"


def read_dependabot(alert: dict) -> Finding:
    package = alert["dependency"]["package"]["name"]
    advisory = alert["security_advisory"]
    fix = (alert["security_vulnerability"].get("first_patched_version") or {}).get("identifier", "")
    return Finding(
        kind="dependency", title="", tool="GitHub Dependabot", rule="vulnerable-package", key=package,
        severity=advisory["severity"], path=alert["dependency"].get("manifest_path") or "",
        package=package, fixed_version=fix,
        vulnerabilities=[{
            "ids": [i for i in (advisory.get("cve_id"), advisory["ghsa_id"]) if i],
            "summary": advisory.get("summary", ""), "severity": advisory["severity"], "fixed_version": fix,
        }],
    )


def read_code_scanning(alert: dict) -> Finding:
    rule = alert["rule"]
    location = (alert.get("most_recent_instance") or {}).get("location") or {}
    return Finding(
        kind="code", title=rule.get("description") or rule["id"], tool="GitHub code scanning", rule=rule["id"],
        key=f"alert {alert['number']}", severity=rule.get("security_severity_level") or rule.get("severity") or "",
        path=location.get("path") or "", line=location.get("start_line"),
    )


def read_secret_scanning(alert: dict) -> Finding:
    return Finding(
        kind="secret", title=f"Leaked secret reported by GitHub ({alert['type']})", tool="GitHub secret scanning",
        rule="secret-scanning", key=f"alert {alert['number']}", severity="", path=alert.get("path") or "",
    )


ALERTS = {
    "dependabot": ("Dependabot", ".[]", read_dependabot),
    "code-scanning": ("code scanning", ".[]", read_code_scanning),
    "secret-scanning": ("secret scanning", SECRET_FIELDS, read_secret_scanning),
}


def why_unlinked(result: ToolResult) -> str | None:
    if result.status == "missing":
        return "gh isn't installed"
    if result.code == 4:
        return "gh isn't signed in"
    if result.status != "ok" or result.code != 0:
        return "this project isn't linked to GitHub, or GitHub can't be reached"
    return None


def check_github(project: Path) -> CheckResult:
    link = run_tool(["gh", "repo", "view", "--json", "nameWithOwner,visibility"], project, timeout=60)
    problem = why_unlinked(link)
    if problem:
        return CheckResult(not_checked=[f"GitHub alerts: {problem}"], complete=False)
    repository = json.loads(link.stdout)

    def fetch(kind: str) -> ToolResult:
        address = f"repos/{repository['nameWithOwner']}/{kind}/alerts?state=open&per_page=100"
        return run_tool(["gh", "api", address, "--paginate", "--jq", ALERTS[kind][1]], project, timeout=120)

    with ThreadPoolExecutor() as pool:
        results = list(pool.map(fetch, ALERTS))

    visibility = repository["visibility"].lower()
    readers = "anyone can read it" if visibility == "public" else "strangers can't read it"
    outcome = CheckResult(facts=[f"The GitHub repository is {visibility}, so {readers}"])
    for (name, _, read), result in zip(ALERTS.values(), results):
        if result.status != "ok" or result.code != 0:
            outcome.complete = False
            outcome.not_checked.append(f"GitHub {name} alerts: off or not available")
            continue
        outcome.findings += [read(json.loads(line)) for line in result.stdout.splitlines() if line.strip()]
        outcome.checked.add(f"GitHub {name}")
    return outcome
