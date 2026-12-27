# Survol

*Survol* is French for "flying over". It is a [Claude Code](https://code.claude.com/docs/en/overview) plugin that looks over a code project, tells you what is unsafe and how much it matters to you, and helps you fix it.

> [!NOTE]
> Survol is being built. All three skills work and are being tried out. The first released version will be 0.1.0.

## Why

As AI gets better, software gets written faster, and so do attacks on it. Tools that keep that software safe matter more every month. Survol aims to be an open-source skill set that patches bugs and security holes, checks encryption, investigates networks, and surveys whatever else an application, a project or a company needs in order to be safe.

Security scanners are good at finding problems. They are less good at telling you which of 40 warnings matters, explaining it in normal language, or walking you through the fix. Survol does that part, for people who write real software but aren't security specialists.

## Planned for 0.1.0

| Skill | What it does |
|---|---|
| [`/survol:recommend`](skills/recommend/SKILL.md) (ready to try) | Scan a project and rank the problems as urgent, mild or low, with a reason for each |
| [`/survol:explain`](skills/explain/SKILL.md) (ready to try) | Explain a finding, the whole scan or a security term in plain language |
| [`/survol:patch`](skills/patch/SKILL.md) (ready to try) | Fix one finding, after your yes, and prove that the fix worked. Guides you through replacing a leaked password or key |

Later skills are in the [roadmap](ROADMAP.md).

Without the scanners, `recommend` still runs and tells you what it couldn't check. [How to install them](skills/recommend/references/installing-scanners.md).

## Principles

- **It says what it didn't check.** A missing scanner is never reported as good news.
- **It never hides a finding.** If it ranks something lower than the scanner did, it shows both and says why.
- **It never shows a secret.** Leaked keys are masked before Claude sees them.
- **It asks before changing anything**, and warns before it runs any code of yours.
- **It doesn't take orders from the code it scans.**

## How it works

Survol runs established free scanners ([osv-scanner](https://github.com/google/osv-scanner), [betterleaks](https://github.com/betterleaks/betterleaks) and [semgrep](https://github.com/semgrep/semgrep)) and adds GitHub's own alerts where they are on. Claude then judges the results in the context of your project.

The full reasoning is in the [design](docs/design/2026-12-24-first-version.md), and the [plan](docs/plans/2026-12-24-first-version.md) says how it gets built.

## Working on Survol

You need Python 3.10 or later, and no other packages.

```bash
python scripts/check_skills.py
python -m unittest discover -s tests -v
claude plugin validate . --strict
```

To try your copy on a project, start Claude Code in that project with `claude --plugin-dir <path to survol>`.

The rules for changes are in [AGENTS.md](AGENTS.md).

## Credits

Inspired by [claude-red](https://github.com/SnailSploit/claude-red) for the idea, and by [Matt Pocock's skills](https://github.com/mattpocock/skills) for the way skills are written and organised.

## Licence

[MIT](LICENSE)
