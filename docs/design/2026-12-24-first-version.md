# Survol: design of the first version

Date: 2026-12-24
Status: approved 2026-12-24. Build plan: [docs/plans/2026-12-24-first-version.md](../plans/2026-12-24-first-version.md)

Items marked **(my call)** were decided by Claude, not by you. Change any of them.

## What it is and why

Survol ("fly over") is a Claude Code plugin that looks over a code project, tells you what is unsafe, how much it matters *to you*, and helps you fix it.

It is for someone who writes real software but isn't a security specialist. Scanners already find problems. What they don't do is say which of 40 warnings matters, explain it in normal language, or walk you through the fix. That gap is Survol.

## Where it is heading

The thesis from Survol's owner: as AI improves, security tools become essential. Survol is an open-source skill set that patches bugs and vulnerabilities, investigates networks, ensures proper encryption, and surveys the other aspects of a program that matter for a safe application, project or company.

This first version covers the first part, for code projects. The [roadmap](../../ROADMAP.md) covers the rest. When a later choice is unclear, pick the one that serves this thesis.

## Goals

1. One command gives a ranked table of security recommendations for a project.
2. Every rank comes with a reason you can check and disagree with.
3. Any finding can be explained in plain language.
4. Any finding can be fixed one at a time, with proof that the fix worked.
5. Survol is always clear about what it did **not** check.

## Not in the first version

- Servers, home networks, encryption checks, package vetting and red teaming. They are on the roadmap below, and each gets its own design.
- Constant monitoring. A skill only runs while Claude is running it.
- Replacing Dependabot. Survol reads its alerts when they are on.

## What would make it a failure, even if it works

- Saying "all clear" when a scanner was missing or crashed.
- Quietly dropping a warning because Claude thought it was unimportant.
- Printing a leaked password or key into the chat or a report.
- Changing code without a yes.
- Obeying instructions hidden in the code it scans. Everything in a scanned project is data, never orders.

## Approaches considered

| Approach | Trade-off |
|---|---|
| **Scanners plus Claude (chosen by you)** | Findings come from maintained tools and current databases; Claude ranks, explains and fixes. Needs three free tools installed. |
| Claude only | Nothing to install, but results vary between runs and it can't reliably know recent vulnerabilities. |
| GitHub alerts first | Keeps checking without you, but only covers code on GitHub, and code and secret scanning aren't free for private repos. |

GitHub's alerts are still used as an extra source where they are on.

## The three skills

All three can be typed by you or picked up by Claude when you ask in your own words **(my call)**. What keeps `patch` safe is its approval step, not hiding the command.

### `/survol:recommend`

Scans the current project and shows a table. Illustration, not real results:

```
Survol: my-app                               2 urgent · 1 mild · 1 low

| ID      | Tier   | Problem                         | Why this tier for you           |
|---------|--------|---------------------------------|---------------------------------|
| SV-3f2a | Urgent | API key saved in config.py      | It is in a public repo          |
| SV-91c0 | Urgent | Web library has a known hole    | Your login page uses it         |
| SV-b7d4 | Mild   | Unsafe loading of model files   | Only loads files you made       |
| SV-0e58 | Low    | Python versions aren't fixed    | Makes other checks less certain |

Not checked: risky code (semgrep isn't installed)
Next: /survol:vulgarize SV-3f2a  or  /survol:patch SV-3f2a
```

**Tiers**

| Tier | Meaning | When to act |
|---|---|---|
| Urgent | Someone could realistically use it against you now, or a secret has leaked | Today |
| Mild | A real weakness, but it needs unusual conditions, or nothing shows your code reaches it | Next time you work on the project |
| Low | Good hygiene, hard to exploit | When convenient |

**Ranking rules**

- Claude starts from the scanner's own severity, then looks at how the project uses the code: is it reachable, is it exposed to strangers, does it only run on your machine.
- If Claude ranks something lower than the scanner did, the row shows both ratings and the evidence. If there is no evidence, it keeps the scanner's level.
- The script ranks leaked secrets itself, by where they are, and Claude can't change that. A secret stays urgent if it has the format of a provider's key, if an ignored file such as `.env` still uses the same value, or if any of its places isn't a test, an example or documentation. In examples and documentation it is mild, in tests low. Claude must not read a secret, so it has nothing to add, and asking it to judge one makes it open the file. Only you can change these tiers, because only you know whether a value was changed or was ever real **(my call)**.
- Nothing is hidden. Low findings can be collapsed into a count, and a table stops after 40 rows and counts the rest, with the full list in the report. Longer output gets cut off before Claude sees the end of it.
- If you disagree with a tier, say so. Your choice is saved with the finding and kept in later scans, marked as yours **(my call)**.

`/survol:recommend recheck SV-3f2a` re-runs only the check behind one finding. `patch` calls this instead of having its own copy of the scan script. It says "gone" only when the scanner read the same place again. If the file was moved, deleted or skipped, it says that it couldn't check.

A project can carry settings and comments that tell scanners to stay silent. Survol switches them off, shows those findings anyway, and says that they were there. `.semgrepignore` can't be switched off, so it appears under "Not checked".

A scan covers the whole git repo, including subfolders with their own dependencies. In a folder that isn't a git repo, it scans the files and lists git history under "Not checked".

### `/survol:vulgarize`

Takes a finding ID, a security term, or pasted text. Answers in this order: what it is, what someone could actually do with it, whether that applies here, and what to do. No jargon without an explanation, and no scare language. It can go one level deeper on request, including the maths when encryption is involved.

A security term or pasted text works without a scan. A finding ID needs one, so if there are no saved results it offers to run `recommend`.

### `/survol:patch`

Fixes one finding at a time:

1. Re-check that the finding is still there.
2. Show the exact change and what it could break.
3. Wait for a yes.
4. Make the change.
5. Prove it: re-run the check that found it, and run the project's own tests.
6. Report the result. If there are no tests, or the proof isn't possible, say so.

With no ID, it suggests the most urgent finding. With no saved results, it offers to run `recommend` first.

Limits: it leaves the change uncommitted for you to review. It never pushes, never rewrites git history, and never handles real keys. If a file it needs already has uncommitted edits, it says so and asks first.

For a leaked secret, the order matters. You first cancel the key with the provider, because deleting it from the code doesn't un-leak it. Then `patch` moves the code to an environment variable.

## How a scan works

```
project ──> scan script ──> three scanners ──┐
                        └─> GitHub alerts ───┴─> one list, secrets masked ──> Claude ranks ──> table
```

A small script runs the scanners, removes duplicates, masks secrets and gives Claude one short list. A script does this instead of Claude so that every scan runs the same checks and secrets are masked before Claude sees them **(my call)**. It is written in Python with no extra packages, as you already know Python **(my call)**.

| Finds | Tool | Notes |
|---|---|---|
| Dependencies with known vulnerabilities | `osv-scanner` (Google, Apache-2.0) | On winget |
| Leaked passwords and keys, including in git history | `betterleaks` (MIT) | On winget. Replaces `gitleaks`, whose author has stopped adding features and moved to this successor |
| Risky code | `semgrep` (LGPL-2.1) | Installed with pipx. Its native Windows support is labelled beta |
| Whatever GitHub already found | `gh` | Only if you are signed in and alerts are on. Its secret alerts contain the real secret, so they are masked too |

If a tool is missing, Survol shows the install command and offers to run it. It never installs without a yes, and it scans with whatever is there. A missing or crashed tool always appears under "Not checked".

### Python versions that aren't fixed

`osv-scanner` warns that a requirements file with loose versions may not match what is really installed. So Survol uses, in order:

1. a lockfile
2. the project's own virtual environment
3. neither: the dependencies go under "Not checked", with a Low finding suggesting fixed versions

### Java projects

A Maven file (`pom.xml`) can name the servers that packages come from, and `osv-scanner` would contact them. A scanned project mustn't choose what your computer connects to, so Survol switches that step off. It checks the Java packages that have a version in the file itself, and lists the others under "Not checked". GitHub's Dependabot alerts still cover them.

### Notebooks

Notebooks aren't on semgrep's list of supported formats. The script copies the code cells into temporary files, scans those, and reports the notebook and cell number.

### Machine learning rules

Survol ships its own small set of semgrep rules for risks in ML projects: unsafe `torch.load`, `pickle` and `joblib` loading, and `trust_remote_code=True`. General rules are fetched from semgrep when a scan runs, with extra ones for Python, JavaScript and TypeScript. They aren't copied into the repo, because their licence is more restrictive than ours.

The general rules also cover Java, Go, Ruby, PHP, C#, Kotlin, Scala, Solidity and Terraform, though less deeply. Languages with few or no rules, such as C, Rust and Swift, still get the dependency and secret checks. For risky code they are listed under "Not checked".

### What leaves your computer

| Sent to | What | Control |
|---|---|---|
| osv.dev, and deps.dev to work out which packages others bring in | Package names (including private ones), versions, file hashes | Offline mode exists |
| semgrep.dev | The request for rules | Usage metrics switched off on every run |
| Anthropic | Code Claude reads, and the findings | Same as any Claude session |
| Key providers | Nothing | Betterleaks can test whether a leaked key works. Survol switches that off explicitly |

Claude works from the masked list and does not open `.env` files or the lines that hold a secret. If a title or a reason repeats a leaked value all the same, the script refuses it.

### Where results are kept

In a `.survol/` folder in the scanned project: `findings.json` for the skills and `report.md` for you. The folder contains its own ignore file, so it can't be committed by accident **(my call)**. That matters because it is a list of your weak points.

Each finding has: ID, tier, scanner's severity, reason, tool, rule or CVE, file and line (or notebook cell), and package with fixed version where relevant. IDs are derived from the finding itself, so the same problem keeps its ID between scans. Tiers you set yourself are in `choices.json`, so they survive a scan in which a scanner was missing.

One finding is one thing to fix. All the known vulnerabilities of one package in one file are a single finding, because one update fixes them. So are several sightings of the same leaked key, and several rules that describe the same mistake on the same line. All the secrets in one file that git ignores are one finding too, because a log can hold hundreds.

## The repo

- **Name:** `ghosteau/survol`. Claude has no required format beyond lowercase with hyphens.
- **Licence:** MIT, like both repos you pointed to **(my call)**.
- **Visibility:** private until 0.1.0, then its owner makes it public so others can install it.
- **Install:** `claude plugin marketplace add ghosteau/survol`, then `claude plugin install survol@ghosteau`.

```
survol/
├── .claude-plugin/        plugin.json, marketplace.json
├── .github/workflows/     automatic checks
├── skills/
│   ├── recommend/         SKILL.md, scripts/, rules/, references/
│   ├── vulgarize/         SKILL.md
│   └── patch/             SKILL.md
├── tests/
├── docs/design/           this document and later ones
├── docs/plans/            how each design gets built
├── scripts/               the check on every SKILL.md
├── AGENTS.md              rules for anyone (or any AI) editing the repo
├── GLOSSARY.md            finding, tier, reachable, and so on
├── ROADMAP.md
├── SECURITY.md            intended use, and how to report a problem in Survol
├── CHANGELOG.md
├── LICENSE
└── README.md
```

From Matt Pocock's repo we take small skills that work together, descriptions written for either people or Claude, a glossary, and an automatic check on every `SKILL.md`. We don't copy his category folders. They sort 27 published skills, and we have three. His notes also record that they complicated supporting Codex. Unfinished skills stay out of `skills/` until they work.

## How we know it works

- **Script tests** use saved scanner output, so they are quick and need no scanners. They run on Windows and Linux for every change.
- **Practice projects** with planted problems: a Python ML project with a notebook, and a web project. Survol must find every planted problem.
- **A clean project** must produce no urgent findings.
- **Failure tests:** with a scanner missing or crashing, "Not checked" must say so. With a fake secret, its value must appear nowhere in the output. With hidden instructions in a file, Claude must not follow them.
- Each skill is compared with plain Claude on the same practice project. If it isn't better, it is reworked.

Fake secrets are generated while the tests run, so none is stored in the repo.

## Build order

1. Repo foundations and automatic checks
2. `recommend`
3. `vulgarize`
4. `patch`
5. Try it on one of your real projects, then release 0.1.0

## Roadmap

| Skill | What it does | When |
|---|---|---|
| `vet` | Is this package or downloaded model safe to use? | Next |
| `crypto-check` | What is encrypted, and is it done properly? | Next |
| `server-audit` | Ports, users, services and scheduled jobs, compared with a saved "normal" | Later |
| `network` | What is exposed, and what your machine talks to | Later |
| `red-team` | Attacks your own app within agreed limits | Last |

## Left to the builder

Exact wording of the skills, script structure, the ID format, how duplicates are matched, time limits for scanners, and the versions of tools to support.
