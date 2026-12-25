# Roadmap

Each of these gets its own design before it is built.

| Skill | What it does | When |
|---|---|---|
| `recommend` | Scans a project and ranks its problems | 0.1.0 |
| `vulgarize` | Explains a finding in plain language | 0.1.0 |
| `patch` | Fixes one finding and proves it | 0.1.0 |
| `vet` | Is this package or downloaded model safe to use? | Next |
| `crypto-check` | What is encrypted, and is it done properly? | Next |
| `server-audit` | Ports, users, services and scheduled jobs, compared with a saved "normal" | Later |
| `network` | What is exposed, and what your machine talks to | Later |
| `red-team` | Attacks your own app within agreed limits | Last |

## Limits to keep in mind

A skill works only while Claude is running it. `server-audit` and `network` can compare snapshots and run on a schedule, but they can't watch constantly.
