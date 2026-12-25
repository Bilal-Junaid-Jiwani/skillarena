## What this changes

## Why

## Checklist

- [ ] Tests pass: `PYTHONPATH=src python3 -m unittest discover -s tests`
- [ ] New/changed scan rules have a malicious fixture AND a benign near-miss test
- [ ] No candidate malicious command is executed anywhere (fixtures are inert text)
- [ ] README / docs / methodology updated if behavior changed
- [ ] CHANGELOG entry added
