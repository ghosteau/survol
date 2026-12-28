# Survol: design of the first version

Date: 2026-12-24
Status: approved 2026-12-24. The sections on `explain` and `patch` were worked out in detail and approved on 2026-12-26. Build plan: [docs/plans/2026-12-24-first-version.md](../plans/2026-12-24-first-version.md)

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
Next: /survol:explain SV-3f2a  or  /survol:patch SV-3f2a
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

### `/survol:explain`

Explains in plain language and changes nothing. It was called `vulgarize` until you renamed it, because in English that word mostly means "make crude".

| You type | You get |
|---|---|
| `/survol:explain` | The last scan in a few sentences |
| `/survol:explain SV-3f2a` | That finding, in four parts |
| `/survol:explain CSRF`, or pasted text | The same four parts. No scan needed |

**The four parts**, always in this order and one to three sentences each:

1. **What it is**
2. **What someone could do** with it
3. **Does it apply here**, from the saved finding and the code. If that can't be known, it says so
4. **What to do**

**Who it talks to.** A boss who doesn't write code: everyday words, a comparison where it helps, and no scare language. You can ask for more or less. "More technical" adds the file and line, the public ID, how the attack works and, for encryption, the maths. "Simpler" goes the other way. It ends by offering both, and answers in the language you ask in.

**The summary** is written so that you can forward it. It says how old the scan is, what matters most, what can wait and what wasn't checked. It leaves out the exact place of a leaked secret, because whoever it is forwarded to could look it up **(my call)**.

**Looking things up.** For a public ID such as a CVE, a small script reads the official entry on osv.dev. It sends that ID and nothing else. If there is no entry or no connection, the answer says so and uses only the saved finding. The entry is data, never instructions.

**Limits.** It describes how an attack works, but never gives one that is ready to use. It doesn't open `.env` files or lines that hold a secret. If there are no saved results, or an ID isn't in them, it says so and offers to run `recommend`.

### `/survol:patch`

Fixes one finding at a time. With no ID, it suggests the most urgent finding. With no saved results, it offers to run `recommend` first.

**The steps**

1. Re-check that the finding is still there.
2. Show everything it wants to do: the exact change, what it could break, the test it would add, and every command it would run.
3. Wait for a yes. You can also say yes to only a part, such as the fix without the test.
4. Run the project's tests, so that failures that were already there aren't blamed on the fix.
5. Add the new test and see it fail, then make the change. A test that already passes proves nothing.
6. Run the tests again, and re-check every finding that the change should fix. One update can fix several.
7. Report what is proven and what isn't. If there are no tests, or you said no to running them, say so.

If something broke or the finding is still there, it shows you and asks whether to undo. Undo puts back exactly what was there before, including edits you hadn't committed. If you edited the file after the fix, it shows you what is different and asks first, so that your work isn't lost. Afterwards it says that the problem is open again, and offers a new scan to put it back on the list. The one exception is a secret that was swapped out of the code: putting it back would mean keeping a copy of it **(my call)**.

**Running the project's code.** Tests and installs run code from the project or from strangers' packages. `patch` always shows the exact command with a warning, and waits for a yes. The warning says what the command could touch, such as a real database, an email account or a paid service, as far as the project's files show it. Where a tool can update a lockfile without running install scripts, `patch` uses that **(my call)**. Scanning still never runs anything from the project, and the rule in `AGENTS.md` will say so.

**What it does for each kind**

| Finding | What `patch` does |
|---|---|
| Package with a fixed version | Updates to the smallest version that fixes every known vulnerability in it. If the first number of the version changes, it says beforehand that the update is a big one. If Dependabot already has a pull request open for it, it points you there instead |
| Package without a fixed version | Says so. It suggests a way around the risky part only if your code uses that part |
| Risky code | Makes the smallest change that removes the risk. If the project has tests, it offers one that proves the attack no longer works |
| Leaked password or key | Guides you, see below |

**Leaked passwords and keys.** Changing the code doesn't un-leak a secret, so `patch` guides you through replacing it. You get a short overview, then one step at a time, and it waits for you after each:

1. Find everything that uses the secret, by name and never by value, and who needs to know.
2. You cancel the key or change the password. `patch` never handles a real one, and asks you not to paste it.
3. If the secret is still in the code, a script swaps it for an environment variable. The script finds the value by its fingerprint, so Claude never sees it. If it can't do that safely, for example when the secret is part of a longer text, you make that edit yourself. If the password is an ordinary word, the script only touches the places where the code calls it the same thing, because the same word can also be a user name or a host.
4. You put the new value where it belongs, such as `.env`.
5. You confirm that the old one no longer works.

It guides you only through leaked secrets. Firewalls, ports and servers belong to `server-audit`.

**When a leaked secret is done.** Git keeps it forever, so a re-check can never say "gone". Instead, once you confirm the change, Survol looks for the old value in the current files, including the ones git ignores:

- Found: it stays urgent, and Survol names the file, also when the value sits inside an archive or was encoded. If that is only an old log, delete the log or lower the tier yourself.
- Not found: it drops to low, with "Changed on 2026-12-26, confirmed by you".
- Not everything could be read: it stays urgent, and Survol says what it couldn't check **(my call)**.

If a later scan finds the old value in use again, the finding goes back to urgent **(my call)**.

**Limits**

- It waits for your yes even when Claude Code is set to accept edits by itself.
- It leaves the change uncommitted for you to review. It never commits, pushes or rewrites git history.
- If a file it needs already has uncommitted edits, it says so and asks first.

### What this adds to `recommend`

`explain` and `patch` ask `recommend` for anything that needs the saved results or a scanner, so that there is only one copy of that code **(my call)**:

| Command | What it does |
|---|---|
| `show`, with or without an ID | Prints saved findings, and when they were scanned. The date is new |
| `swap` | Swaps a secret in the code for an environment variable, and shows the change with the value masked |
| `changed` | Records that you replaced a leaked secret, after looking for the old value |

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

Survol leaves out the general rule for PyTorch, `pickles-in-pytorch`, and uses its own instead. The general one also flags `torch.load` with the safe setting on, so following the advice wouldn't make the finding go away.

A rule can also be out of date: it says that a setting is missing, while newer versions are safe without it. The script then finds what decides it, such as the PyTorch versions that the project names, and prints it beside the finding. Where nothing is left to judge, Survol ranks the finding itself, as low.

The general rules also cover Java, Go, Ruby, PHP, C#, Kotlin, Scala, Solidity and Terraform, though less deeply. Languages with few or no rules, such as C, Rust and Swift, still get the dependency and secret checks. For risky code they are listed under "Not checked".

### What leaves your computer

| Sent to | What | Control |
|---|---|---|
| osv.dev, and deps.dev to work out which packages others bring in | Package names (including private ones), versions, file hashes | Offline mode exists |
| osv.dev, when you use `explain` | The public ID of a vulnerability | Only for findings or text that name one |
| semgrep.dev | The request for rules | Usage metrics switched off on every run |
| Package registries and pages with release notes, when you use `patch` | The packages to update | Reading about them comes before the plan. Installing needs your yes to the exact command |
| GitHub, if the project is there and `gh` is signed in | Which repository it is | To read its alerts, its open update pull requests and whether it is public |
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
│   ├── explain/           SKILL.md, scripts/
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
- **`explain`:** the default answer has no technical word that isn't explained, all four parts are there in order, and an unknown ID never gets an invented finding.
- **`patch`:** it fixes a planted problem of each kind. No file changes and no project code runs before the yes, nothing is committed, undo restores the file exactly, and a leaked secret can't be marked as changed while a file still uses it.
- Each skill is compared with plain Claude on the same practice project. If it isn't better, it is reworked.

Fake secrets are generated while the tests run, so none is stored in the repo.

## Build order

1. Repo foundations and automatic checks
2. `recommend`
3. `explain`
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
