"""Checks that every skill and both manifests follow this repo's rules.

Run it from anywhere:  python scripts/check_skills.py
"""

import json
import re
import sys
from pathlib import Path

MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_LINES = 500

NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
FRONTMATTER = re.compile(r"\A---\n(.*?)\n---(?:\n|\Z)", re.DOTALL)
# Characters that mean something special to YAML at the start of a plain value.
YAML_SPECIAL = tuple("[]{}>|*&!%#`@,?:-")


def is_valid_name(name: str) -> bool:
    return len(name) <= MAX_NAME and NAME.fullmatch(name) is not None


def read_frontmatter(text: str) -> dict[str, str] | None:
    """Return the top-level `key: value` pairs, or None if there is no frontmatter."""
    match = FRONTMATTER.match(text)
    if match is None:
        return None
    fields = {}
    for line in match.group(1).split("\n"):
        key, separator, value = line.partition(":")
        if separator and key and not key[0].isspace() and not key.startswith("#"):
            fields[key] = value.strip()
    return fields


def is_quoted(value: str) -> bool:
    return len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'"


def needs_quotes(value: str) -> bool:
    if is_quoted(value):
        return False
    return ": " in value or " #" in value or value.startswith(YAML_SPECIAL)


def check_skill(folder: Path, root: Path, readme: str) -> list[str]:
    skill = folder / "SKILL.md"
    where = skill.relative_to(root).as_posix()
    if not skill.is_file():
        return [f"{folder.relative_to(root).as_posix()}: has no SKILL.md"]

    text = skill.read_text(encoding="utf-8")
    fields = read_frontmatter(text)
    if fields is None:
        return [f"{where}: has no frontmatter between --- lines at the top"]

    problems = []
    name = fields.get("name", "").strip("\"'")
    if name != folder.name:
        problems.append(f"{where}: name '{name}' must match its folder '{folder.name}'")
    elif not is_valid_name(name):
        problems.append(
            f"{where}: name must be lowercase letters, digits and single hyphens, "
            f"at most {MAX_NAME} characters"
        )

    raw = fields.get("description", "")
    description = raw[1:-1] if is_quoted(raw) else raw
    if not description:
        problems.append(f"{where}: needs a description on the same line as the key")
    elif needs_quotes(raw):
        problems.append(f"{where}: quote the description, YAML misreads it as written")
    elif len(description) > MAX_DESCRIPTION:
        problems.append(f"{where}: description is over {MAX_DESCRIPTION} characters")

    if len(text.splitlines()) >= MAX_LINES:
        problems.append(f"{where}: must stay under {MAX_LINES} lines, move detail to references/")
    if where not in readme:
        problems.append(f"{where}: is not linked from README.md")
    return problems


def check_versions(root: Path) -> list[str]:
    manifests = root / ".claude-plugin"
    plugin = json.loads((manifests / "plugin.json").read_text(encoding="utf-8"))
    marketplace = json.loads((manifests / "marketplace.json").read_text(encoding="utf-8"))
    return [
        f"plugin.json says version {plugin['version']} but marketplace.json says {entry.get('version')}"
        for entry in marketplace["plugins"]
        if entry["name"] == plugin["name"] and entry.get("version") != plugin["version"]
    ]


def find_problems(root: Path) -> list[str]:
    readme = (root / "README.md").read_text(encoding="utf-8")
    problems = check_versions(root)
    skills = root / "skills"
    if skills.is_dir():
        for folder in sorted(path for path in skills.iterdir() if path.is_dir()):
            problems += check_skill(folder, root, readme)
    return problems


def main() -> int:
    problems = find_problems(Path(__file__).resolve().parents[1])
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("All skills follow the rules.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
