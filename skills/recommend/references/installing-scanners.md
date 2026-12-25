# Installing the scanners

All of them are free. Survol works with whichever are there, and lists the rest under "Not checked".

| Scanner | Finds | Windows | macOS |
|---|---|---|---|
| osv-scanner | Dependencies with known vulnerabilities | `winget install Google.OSVScanner` | `brew install osv-scanner` |
| betterleaks | Leaked passwords and keys | `winget install Betterleaks.Betterleaks` | `brew install betterleaks` |
| semgrep | Risky code | `pipx install semgrep` or `uv tool install semgrep` | the same |
| gh | GitHub's own alerts | `winget install GitHub.cli`, then `gh auth login` | `brew install gh`, then `gh auth login` |

On Linux, use the project's install page: [osv-scanner](https://google.github.io/osv-scanner/installation/), [betterleaks](https://github.com/betterleaks/betterleaks#installation), [gh](https://github.com/cli/cli#installation). semgrep installs as above.

## Things to know

- **semgrep needs `pipx` or `uv`.** Both keep it away from the user's other Python packages. Don't install semgrep or pipx with `pip install --user`: it can replace versions that other programs rely on. If neither is there, `winget install astral-sh.uv` or `brew install uv` is the simplest way in.
- **betterleaks:** use the packages above, not the ones on npm. In December 2026 GitHub listed two of its macOS npm packages as malware ([GHSA-5cr9-vm24-6jcj](https://github.com/advisories/GHSA-5cr9-vm24-6jcj), [GHSA-g6rw-rh6x-qfc3](https://github.com/advisories/GHSA-g6rw-rh6x-qfc3)). Its author says that is a mistake and has [appealed](https://github.com/github/advisory-database/issues/12684).
- **A new program may not be found** until the terminal, or the Claude app, is restarted.
- The user signs in to GitHub themselves. `gh auth login` asks for things only they should type.
