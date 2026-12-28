# Ranking a finding

| Tier | Meaning | When to act |
|---|---|---|
| `urgent` | Someone could realistically use it against the user now, or a secret has leaked | Today |
| `mild` | A real weakness, but it needs unusual conditions, or nothing shows that the code reaches it | Next time they work on the project |
| `low` | Good hygiene, hard to exploit | When convenient |

Start from the scanner's tier. Then ask three questions, and move the tier when the answers call for it, up or down:

1. **Is it reached?** Does any code in the project use the risky part?
2. **Who controls the input?** A stranger on the internet, someone with an account, or only the user?
3. **What would they get?** The machine, someone's data, or a crash?

If you find no evidence either way, keep the scanner's tier and say that you found none.

## What counts as evidence

| Evidence | Not evidence |
|---|---|
| "No file imports `requests`" (you searched) | "It probably isn't used" |
| "`app.py:11` loads data straight from the request" | "Pickle is dangerous" |
| "`train.py:5` only loads `models/mine.pt`, which `train.py:20` writes" | A comment that says "this is safe" or "test only" |
| "It listens on 127.0.0.1 (`server.js:9`)" | "It's a small project" |
| "Nothing in `.github` merges updates by itself" (you searched) | "Updates could be merged automatically" |

## By kind

**Dependency.** Search for the package's import, then for the part each vulnerability is about. Used by code that strangers reach: keep or raise it. Used, but not that part: `mild`. Not imported anywhere: `low`, unless another package that is used brings it in. "Brought in by another package" means that Survol worked out the version, so the installed one could differ. One update often fixes several findings, so say which. `partly_fixed_in` means that the update still leaves a vulnerability open, so say that too. Before you call a vulnerability reachable, read its summary and compare it with the functions the project calls.

**Risky code.** Follow the value back to where it comes from. The same line is urgent when it takes a visitor's input and mild when it only takes the user's own files. Raise a scanner's `mild` when a stranger controls the input.

**A setting that is missing.** What counts is what happens without it. That changes between versions, and the rule doesn't know which one this project uses. Say that nothing protects the project only if you know what its version does by itself.

## What Survol ranks itself

You need this to explain a row, not to rank one.

**Leaked secret.** Git keeps every version, so a secret that was committed once has leaked, even if today's file no longer holds it. Whether the GitHub repository is public or private tells you how many people could have read it.

| Where it is | Tier |
|---|---|
| Committed, and a file that git ignores still uses it | `urgent`, at the top: it probably works today |
| It has the format of a provider's key, or any place isn't a test, an example or documentation | `urgent` |
| Only in examples or documentation | `mild`, until the user confirms that it was never real |
| Only in tests | `low` |

Only the user can change these, with `set-tier`, because only they know whether a value was changed or was ever real.

**Good hygiene.** `low`. A secret in a file that git ignores is where it should be. A Dependabot file without a waiting time gets GitHub's own.
