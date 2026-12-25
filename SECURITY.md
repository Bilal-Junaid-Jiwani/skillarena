# Security policy

skillarena is a security tool, so reports about its own detection gaps are
welcome and treated seriously.

## Reporting a vulnerability or a missed detection

- Open a GitHub issue with a minimal, inert example skill (text only — never
  attach live malware or real credentials), or
- use GitHub's private vulnerability reporting on this repository if the
  report itself would put users at risk.

Please include: the skillarena version (`skillarena --version`), the rule
you expected to fire (or the false positive you hit), and the smallest
example that reproduces it.

## Scope

In scope: scan rules that miss known malicious patterns, false positives on
benign skills, hash/staleness bypasses, badge forgery, and any way a scanned
skill could make skillarena execute or fetch something (it must never do
either).

Out of scope: the safety of third-party skills themselves. A clean scan is
a gate, not a guarantee.

## Response

Reports are acknowledged on the issue thread. Rule changes are changelogged
with the version that ships them.
