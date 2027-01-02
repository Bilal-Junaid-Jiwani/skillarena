# Scoring methodology (open)

Skill Arena's score is deterministic: same skill, same score, any machine,
no LLM in the loop. If you disagree with a weight, you can point at the
exact line — that is the point.

## Total: 100 = 50 quality + 50 security

### Quality (50)

| Check | Points | Rule |
|---|---|---|
| Frontmatter name | 5 | `name` present |
| Description | 10 | present; 4 if <40 chars, 6 if >1024 (spec limit) |
| Trigger clarity | 10 | description contains a "use when"-style trigger phrase |
| Structure | 8 | 2 per heading, capped |
| Examples | 7 | example/code block present |
| Body size | 10 | 50–3000 words full marks; thin or bloated bodies lose points (token cost) |

Frontmatter is parsed as top-level keys plus YAML block scalars:
a multiline `description: >` (folded) or `description: |` (literal)
description — chomping (`-`/`+`) and indent indicators included — is
graded on its full text, and nested mappings (e.g. `metadata:`)
never overwrite the top-level name/description.

### Security (50)

Start at 50, subtract per finding: critical −25, high −10, medium −4,
low −1, floor 0. Verdict: any critical → BLOCK, any high → REVIEW,
otherwise ALLOW. Text is decoded before scanning in UTF-8, UTF-16 and
UTF-32 (with or without a BOM), so re-encoding a file does not hide it
from the rules. Archive members (zip, tar, gzip/bzip2/xz, nested and
renamed included) are read in memory under member/size/depth caps and
scanned like loose files — zipping a payload does not hide it either;
7z/rar, corrupt, and over-cap archives are flagged unscanned
(`SA-SEC-018`) instead of passing silently. The rules also run over a
normalised view of each file — lines joined, HTML entities and
`\uXXXX` escapes decoded, compatibility (fullwidth/mathematical)
letters folded, Cyrillic/Greek lookalikes mapped to Latin, invisible
characters removed — so respelling or line-wrapping an instruction
does not hide it either; findings still point at the original line
and quote the original text, and plain matches are not double-counted.
A stray NUL, control character, or invalid UTF-8 byte does not hide
a file either: mostly-text files (including `SKILL.md` itself and
extensionless or unknown-suffix files with a Latin-1 byte) are
decoded and scanned, and an over-cap mostly-text file is flagged
unscanned (`SA-SEC-018`). Binary assets such as images are hashed,
not decoded. Dependency and cache directories are not a hiding place
either: `node_modules/`, `.venv/`, `venv/`, and `__pycache__/` are
hashed and their text files scanned like any other skill content
(compiled `.pyc`/native binaries there flag `SA-SEC-017`). Total
scanned text is capped at 10,000 files / 25 MB (shallowest first, so
the skill's own instructions claim the budget before a vendored tree);
text past the cap flags `SA-SEC-018` instead of passing silently.
Hashing itself is uncapped and streaming.

## Hash binding

The score record (`.skillarena.json`) stores a SHA-256 content hash over
every file in the skill — text, binaries, extensionless scripts,
oversized files, vendored `node_modules/`/`.venv/`/`venv/`/
`__pycache__/` trees, symlink targets, and file modes (path + per-file
digest, order-stable) — plus the git HEAD when the skill lives in a
repo. Only `.git` metadata (not installed content; it changes on any
git operation) and the score record are excluded. Scores recorded by 0.1.0 therefore verify as STALE under 0.2.0
and must be re-scored; that is the safe direction. The record itself is
excluded from both the hash and the scan — it quotes finding evidence,
so scanning it would re-trigger its own findings — which makes scoring
idempotent: writing a score never changes the score. `skillarena verify` recomputes the
hash: mismatch → STALE. The badge renders stale scores grey and labelled.
A score therefore always describes exact code, never a remembered copy —
the failure mode behind the December 2026 skills-directory malware flood.

## What the score is not

- Not a safety guarantee: static analysis catches known patterns only.
- Not an impact measure: with/without-skill eval delta is reported
  separately by `skillarena eval` and never blended into the 0–100.
- Not vendor-tuned: no model judges, no per-vendor adjustments.
