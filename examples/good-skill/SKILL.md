---
name: changelog-writer
description: Write release changelogs from git history. Use when the user asks for a changelog, release notes, or a summary of recent commits.
---

# Changelog Writer

## Workflow

1. Read the commit log since the last tag.
2. Group entries by type: features, fixes, breaking changes.
3. Write one line per change in user language, not commit language.

## Example

Input commits: `fix: null check in parser`, `feat: csv export`.

Output:

```markdown
## Added
- CSV export for reports.
## Fixed
- Parser no longer crashes on empty input.
```

## Rules

- Never invent changes that are not in the log.
- Link each entry to its commit when the host supports it.
