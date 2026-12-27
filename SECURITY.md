# Security

## Intended use

Survol is for projects and systems that you own or have permission to test. It is a helper, not a guarantee: a scan with no findings doesn't mean a project is safe.

## What leaves your computer

| Sent to | What |
|---|---|
| osv.dev and deps.dev, both run by Google | Package names and versions, including private ones, and file hashes |
| osv.dev, when you use `explain` | The public IDs of a vulnerability, such as a CVE number |
| Package registries and pages with release notes, when you use `patch` | The names and versions of the packages to update. Reading about them comes before the plan. Installing waits for your yes to the exact command |
| semgrep.dev | The request for rules. Usage metrics are switched off |
| GitHub, if the project is there and `gh` is signed in | Which repository it is, to read its alerts, its open update pull requests and whether it is public |
| Anthropic | The code Claude reads and the findings, as in any Claude session |

Leaked keys are masked before Claude sees them, and are never tested against the service they belong to.

A scanned project can't choose what Survol contacts. For Java projects this means that packages brought in by other packages aren't looked up. They are listed under "Not checked".

## Reporting a problem in Survol

Please don't open a public issue for a security problem. Use **Security > Report a vulnerability** on the GitHub page instead. That option will be switched on when the repo becomes public.

Useful reports include a way to make Survol show a secret, hide a finding, run code from a scanned project, contact a server that the project picks, or follow instructions hidden in one.
