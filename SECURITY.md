# Security

## Intended use

Survol is for projects and systems that you own or have permission to test. It is a helper, not a guarantee: a scan with no findings doesn't mean a project is safe.

## What leaves your computer

| Sent to | What |
|---|---|
| osv.dev, and deps.dev for Java projects | Package names, versions and file hashes |
| semgrep.dev | The request for rules. Usage metrics are switched off |
| Anthropic | The code Claude reads and the findings, as in any Claude session |

Leaked keys are masked before Claude sees them, and are never tested against the service they belong to.

## Reporting a problem in Survol

Please don't open a public issue for a security problem. Use **Security > Report a vulnerability** on the GitHub page instead. That option will be switched on when the repo becomes public.

Useful reports include a way to make Survol show a secret, hide a finding, run code from a scanned project, or follow instructions hidden in one.
