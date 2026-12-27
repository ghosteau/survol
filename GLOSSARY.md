# Glossary

The words Survol uses, and what each one means here.

| Word | Meaning |
|---|---|
| **Finding** | One problem in one project, with an ID such as `SV-3f2a91` |
| **Tier** | How soon to act on a finding: urgent, mild or low |
| **Urgent** | Someone could realistically use it against you now, or a secret has leaked. Act today |
| **Mild** | A real weakness that needs unusual conditions, or that nothing shows your code reaches. Act next time you work on the project |
| **Low** | Good hygiene, hard to exploit. Act when convenient |
| **Starting tier** | The tier that follows from the scanner's own severity, before Claude looks at your project |
| **Not checked** | What a scan couldn't look at, and why |
| **Recheck** | Running again only the check behind one finding |
| **Reachable** | Your project really uses the vulnerable part, so an attacker could get to it |
| **Dependency** | Code written by someone else that your project uses |
| **Lockfile** | A file listing the exact version of every dependency, such as `package-lock.json` |
| **Secret** | A password, key or token that gives access to something |
| **Leaked** | Saved somewhere others can read it, including old versions in git history |
| **Environment variable** | A named value that a program reads from outside its code, so that a secret doesn't have to be written in the code |
| **CVE, GHSA** | Public ID numbers for known vulnerabilities |
| **Scanner** | A program that looks for one kind of problem |
| **Red team** | People who attack a system with permission, to find its weak points first |
