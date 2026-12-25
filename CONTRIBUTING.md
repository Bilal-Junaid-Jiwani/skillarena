# Contributing

Thanks for helping make agent skills safer to install.

## Ground rules

- **Never execute candidate malicious commands to test detection.** Scan
  rules are pure string/AST checks; test fixtures are inert text. This is a
  hard rule, including in test code and CI.
- Stdlib-only core. Zero runtime dependencies is a feature.
- Deterministic scoring. No LLM in the score path, no hidden weighting —
  methodology changes go in `docs/methodology.md` and the changelog.
- Honest claims only. A clean scan is a gate, not a guarantee; docs and
  README must keep saying so.

## Development

```bash
git clone https://github.com/Bilal-Junaid-Jiwani/skillarena
cd skillarena
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m skillarena scan examples/bad-skill
PYTHONPATH=src python3 -m skillarena score examples/good-skill
```

## Adding a scan rule

1. Add the rule in `src/skillarena/scan.py` with a stable rule ID
   (`SA-SEC-0NN`), severity, defanged evidence, and a fix hint.
2. Add a malicious fixture case and a benign near-miss case in tests —
   false positives matter as much as misses.
3. Update the rule list in the README, docs, and changelog.

## Releases

Semver, never reuse a version. The install-check workflow must be green on
the release tag before any PyPI upload.
