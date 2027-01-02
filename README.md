<p align="center">
  <img src="https://raw.githubusercontent.com/Bilal-Junaid-Jiwani/skillarena/main/docs/assets/img/logo.svg" width="96" height="96" alt="skillarena logo — an A formed as an arena gate with a green score bar">
</p>

# skillarena

[![PyPI](https://img.shields.io/pypi/v/skillarena.svg)](https://pypi.org/project/skillarena/)
[![Python](https://img.shields.io/pypi/pyversions/skillarena.svg)](https://pypi.org/project/skillarena/)
[![License](https://img.shields.io/github/license/Bilal-Junaid-Jiwani/skillarena.svg)](https://github.com/Bilal-Junaid-Jiwani/skillarena/blob/main/LICENSE)
[![Docs](https://img.shields.io/badge/docs-website-0a7d4f)](https://bilal-junaid-jiwani.github.io/skillarena/)


**Verified, commit-pinned trust scores for AI agent skills.**

Skills are instructions your agent obeys with your credentials. Today you
install them on trust: directories rank by downloads, audits describe a
copy someone scanned days ago, and in December 2026 roughly 10,000
malware skills flooded a major directory by passing an audit and then
changing the code minutes later. The audit was real. It just wasn't an
audit of what got installed.

Skill Arena binds the score to the exact code: every score carries a
content hash over **every file** in the skill — binaries, extensionless
scripts, oversized files, and vendored `node_modules/`, `.venv/`,
`venv/`, `__pycache__/` trees included; only `.git` metadata and the
score record itself are excluded — plus git HEAD when available,
and the badge turns **stale** the moment any of it changes. Open methodology, deterministic scoring, no
vendor in the loop — the same skill scores the same on every machine,
whether you run Claude Code, Codex, Cursor, or Gemini CLI.

## 60-second quickstart

```bash
pip install skillarena

skillarena scan ./my-skill            # malicious-code check, BLOCK/REVIEW/ALLOW
skillarena score ./my-skill --write   # 0-100, hash-bound, writes .skillarena.json
skillarena verify ./my-skill          # FRESH, or STALE if code changed since scoring
skillarena badge ./my-skill --out skillarena-badge.svg
```

> ⭐ If skillarena helped you, a star means a lot — it helps other developers find the project.

## Why skillarena

Directories rank skills by downloads and audits describe a copy someone
scanned days ago. skillarena is the neutral layer underneath: deterministic,
open-formula, hash-bound scores that work the same whether the skill is
headed to Claude Code, Codex, Cursor, or Gemini CLI — and turn stale the
moment the code changes.

## What it checks

**Security scan (19 rules, static only — nothing is executed or fetched)**

Prompt injection and instruction override · data exfiltration ·
credential theft (`~/.ssh`, cloud keys, `.env`) · pipe-to-shell remote
code · permission-system bypass (`--dangerously-skip-permissions`,
auto-approve) · concealment and rug-pull instructions ("don't tell the
user", silent updates) · obfuscated payload execution · reverse shells ·
suspicious URLs (IP hosts, shorteners, webhook sinks) · hardcoded secrets ·
browser/session theft · crypto-miner and seed-phrase patterns · hidden
Unicode and Unicode tag-character smuggling · opaque compiled payloads
(ELF/PE/Mach-O/Wasm, whatever the filename) · files too large to scan ·
symlinks escaping the skill root. UTF-16/UTF-32 text (the Windows
PowerShell default) is decoded and scanned too, and so are archive
members (zip, tar, gzip/bzip2/xz — nested and renamed included, read
in memory under anti-zip-bomb caps; 7z/rar and corrupt archives are
flagged unscanned) — re-encoding or zipping a file is not a way past
the rules. Neither is respelling it: the rules also run over a
normalised view of each file (lines joined, HTML entities and
`\uXXXX` escapes decoded, fullwidth/mathematical letters folded,
Cyrillic/Greek lookalikes mapped, invisible characters removed), so
wrapping a phrase across lines or writing it in lookalike letters
scans the same as plain text. And one stray byte does not hide it
either: a NUL, control character, or invalid UTF-8 byte appended to
a file — even `SKILL.md` itself — no longer makes the whole file
look binary; mostly-text files are decoded and scanned, while
genuinely binary assets (images, fonts) are hashed, not decoded.
Neither does hiding it in a dependency or cache directory:
`node_modules/`, `.venv/`, `venv/`, and `__pycache__/` are hashed and
their text files scanned like any other skill content (compiled
`.pyc`/native binaries there flag as opaque payloads), so changing a
file inside one turns a score STALE. Hashing is uncapped; total
scanned text is capped (10,000 files / 25 MB, shallowest first) so a
huge vendored tree cannot make the scanner the denial of service —
text past the cap flags `SA-SEC-018` (REVIEW), never a silent ALLOW.
Shipping a clean skill still scans ALLOW; shipping your whole
`node_modules` or `.venv` will usually earn findings from the vendored
code itself, which is the honest answer — don't ship them.

Every finding has a rule ID, severity, `file:line`, defanged evidence,
and a fix hint. Exit codes make it a CI gate (`--fail-on high` default).

**Quality rubric (deterministic, no LLM)**

Frontmatter, description presence and length, trigger clarity ("Use
when…"), structure, examples, and body size/token cost — the things that
decide whether an agent triggers your skill at the right moment.
Multiline YAML block-scalar descriptions (`description: >` folded or
`description: |` literal, chomping/indent indicators included) are
parsed as the text they actually contain, so the rubric and the
trigger check grade the real description.

**Score = 50 quality + 50 security.** The formula is in the open
([docs/methodology.md](docs/methodology.md)); there is no hidden weighting
and no model judging its own vendor's skills.


## CLI reference

| Command | What it does |
|---|---|
| `skillarena scan PATH` | static security scan, 19 rules (`--format text\|json`, `--fail-on` threshold for CI) |
| `skillarena score PATH [--write]` | 0–100 score (50 quality + 50 security), bound to content hash + git HEAD |
| `skillarena verify PATH` | FRESH, STALE (exit 1), or UNSCORED against the stored score |
| `skillarena badge PATH --out FILE` | README badge SVG + markdown; stale scores render grey |
| `skillarena trigger PATH --prompts FILE` | multilingual trigger-coverage check, deterministic |
| `skillarena eval PATH --scenarios FILE` | paired with/without-skill ablation eval (`--repeats`, `--runner-cmd`) |

Full documentation: [bilal-junaid-jiwani.github.io/skillarena](https://bilal-junaid-jiwani.github.io/skillarena/) ·
Scoring formula: [docs/methodology.md](docs/methodology.md)

## Beyond the score

```bash
# Does the description trigger in Chinese / Urdu, or only English?
skillarena trigger ./my-skill --prompts prompts.json

# Paired with/without-skill ablation eval (offline fake runner included;
# --runner-cmd plugs in any agent CLI for real impact numbers)
skillarena eval ./my-skill --scenarios scenarios.json --repeats 3
```

English-only descriptions trigger unreliably under Chinese prompts — a
documented gap in the Chinese skills ecosystem, and Urdu is unserved
entirely. `trigger` checks per-language coverage deterministically.

## Skill Guard: the skill that checks skills

[`skills/skill-guard`](skills/skill-guard/SKILL.md) is a standalone agent
skill: install it in any agent and it will scan a third-party skill for
malicious code, explain findings in plain language, and refuse to install
on a BLOCK verdict — before your agent ever obeys a stranger's
instructions.

## Honest limits

- A clean scan is a gate, not a guarantee. Static rules catch known
  patterns; they do not prove a skill safe, and Skill Arena never claims
  otherwise.
- The quality rubric is structural. Real impact needs eval runs;
  `skillarena eval` scaffolds that, and multi-model/multi-harness public
  results are roadmap, not shipped claims.
- False positives happen. Every finding shows its evidence so authors can
  dispute it, and rule changes are changelogged.

## Roadmap

- Public registry + leaderboard ranked by score, not gameable installs
- Hosted badge endpoint that re-verifies hash freshness automatically
- Multi-harness × multi-model eval matrix (Claude Code, Codex, Cursor,
  Gemini CLI) with pass^k reliability and published variance
- Install-time verification: lockfile hash checked before a skill lands
- Skill-composition conflict tests (two skills, trigger collisions)
- GitHub Action: score on PR, badge kept fresh

## Development

Stdlib-only core, zero runtime dependencies, Python ≥ 3.10.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests   # 61 tests
PYTHONPATH=src python3 -m skillarena scan examples/bad-skill
PYTHONPATH=src python3 -m skillarena score examples/good-skill
```

MIT licensed. Built by [Bilal Junaid Jiwani](https://github.com/Bilal-Junaid-Jiwani).
