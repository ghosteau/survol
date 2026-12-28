# Changelog

## 0.1.1

- `recommend` no longer warns about `torch.load` with the safe setting on, or about `torch.save`.
- `recommend` finds the PyTorch versions that a project names before it ranks a `torch.load` without that setting. From 2.6 on, PyTorch is safe without it, so the finding is low.
- `recommend` finds `torch.load` with a `pickle_module` separately, because that can run hidden code on every version.
- `recommend` ranks a Dependabot file without a waiting time as low, because GitHub waits 3 days by itself.
- `recommend` describes an attack in words, and no longer writes one out.

## 0.1.0

The first version.

- `recommend`: scans a code project with osv-scanner, betterleaks, semgrep and GitHub's alerts, and ranks what they find.
- `explain`: explains a finding, a whole scan or a security term to someone who doesn't write code.
- `patch`: fixes one finding after your yes, or guides you through replacing a leaked password or key.
