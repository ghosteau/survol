"""Compares package names and version numbers without needing any package."""

import re


def normal(name: str) -> str:
    """Python treats A.b, a-b and A_B as one package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(version: str) -> tuple[int, ...]:
    release = re.match(r"\d+(\.\d+)*", version.lstrip("vV="))
    numbers = [int(part) for part in release.group().split(".")] if release else [0]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def highest(versions: list[str]) -> str:
    return max((version for version in versions if version), key=version_key, default="")


def smallest_fix(version: str, events: list[dict]) -> str:
    """The first fixed version on the branch that `version` belongs to."""
    current = version_key(version)
    later_fixes = []
    introduced = (0,)
    for event in events:
        if "introduced" in event:
            introduced = version_key(event["introduced"])
        elif "fixed" in event and version_key(event["fixed"]) > current:
            if introduced <= current:
                return event["fixed"]
            later_fixes.append(event["fixed"])
    return min(later_fixes, key=version_key, default="")
