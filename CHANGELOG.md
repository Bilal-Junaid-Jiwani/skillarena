# Changelog

## [0.3.0] - 2026-12-28

Archive scan evasion fix. Archive files were hashed, so the score
bound to them — but their members were never rule-checked: the same
instructions that scanned **BLOCK** as plain text scanned **ALLOW**
inside a `.zip` or `.tar.gz`, under any filename. Zipping a payload was
a complete bypass of all 19 rules, exactly like re-encoding it was
before 0.2.2.

- Archive members are now scanned like loose files: zip (including
  jar/war/ear and renamed archives, detected by magic bytes), tar
  (plain/gzip/bzip2/xz), and single-file gzip/bzip2/xz. Nested
  archives are opened too, and findings point inside the archive
  (`payload.zip!notes.txt:1`). Members are read in memory only —
  nothing is extracted to disk or executed.
- Anti-zip-bomb caps: archive size, member count, total uncompressed
  bytes, per-member size, and nesting depth are all bounded; anything
  over a cap is flagged `SA-SEC-018` (unscanned) instead of passing
  silently.
- Opaque members (ELF/PE/Wasm/…) are flagged `SA-SEC-017`, archive
  symlinks escaping the archive `SA-SEC-019`, and 7z/rar or
  corrupt/encrypted archives `SA-SEC-018` — hashed but not scanned,
  never a silent ALLOW.
- Score impact, honestly: the content hash is unchanged (it already
  covered the archive file byte for byte), so existing score records
  still verify FRESH — but a skill hiding findings in an archive will
  now score lower on rescore. Re-score to refresh.
- 7 new tests (39 total), inert fixtures only.

## [0.2.2] - 2026-12-27

Wide-encoding scan evasion fix. UTF-16 is the Windows PowerShell
default, but its NUL bytes made files look binary to the scanner, so
they were hashed yet never rule-checked: the same instructions that
scanned **BLOCK** in UTF-8 scanned **ALLOW** re-encoded as UTF-16 or
UTF-32. Re-encoding a file was a complete bypass of all 19 rules.

- UTF-16 and UTF-32 text — with or without a byte-order mark — is now
  decoded and scanned like UTF-8. BOM-less wide text is recognised by
  its NUL placement and a printable-text check, so binary assets such
  as images are still hashed without being decoded or flagged.
- A `SKILL.md` saved in UTF-16/32 now has its frontmatter parsed
  instead of scoring as nameless and description-less.
- An oversized UTF-16/32 file is flagged `SA-SEC-018` (unscanned)
  instead of passing silently.
- Score impact, honestly: the content hash is unchanged, so existing
  score records still verify FRESH — but a skill hiding findings in
  wide-encoded text will now score lower on rescore, and a clean
  wide-encoded `SKILL.md` may gain quality points its frontmatter
  always deserved. Re-score to refresh.
- 4 new tests (32 total), inert fixtures only.

## [0.2.1] - 2026-12-26

Score-record handling fix. The score record was excluded from the
content hash but not from the scan, and it quotes finding evidence
verbatim — so `score --write` changed the score: on a two-finding
skill the findings tripled (the record re-triggered its own evidence,
twice) and the total dropped 61 → 46 on rescore, while `verify` still
said **FRESH**. Scoring is now idempotent.

- `.skillarena.json` is excluded from the security scan as well as the
  content hash. Writing a score no longer changes the score or the
  finding list.
- A score record that is valid JSON but not an object (hand-edited or
  truncated by another tool) now verifies as UNSCORED instead of
  crashing `verify`/`badge` with an AttributeError traceback.
- 2 new tests (28 total), inert fixtures only.

## [0.2.0] - 2026-12-25

Hash-binding hardening. In 0.1.0 the content hash covered only recognised
text files under 1 MB, so adding a binary payload or an extensionless
script after scoring still verified **FRESH** and scanned **ALLOW** — the
exact rug-pull this tool exists to catch.

- The content hash now covers **every file** in the skill (path, kind,
  mode, size, per-file SHA-256), streamed so oversized files are hashed
  without being loaded. Scores recorded by 0.1.0 verify as STALE and
  must be re-scored.
- Extensionless scripts and other decodable text files are scanned, not
  skipped for lacking a known suffix.
- Three new rules (19 total): `SA-SEC-017` opaque executable payload
  (ELF/PE/Mach-O/Wasm magic or compiled suffix, any filename),
  `SA-SEC-018` file too large or unreadable to scan, `SA-SEC-019`
  symlink escaping the skill root (symlinks are recorded, never followed).
- CLI: a nonexistent skill path, missing prompts/scenarios file, or
  malformed JSON is now a clean usage error (exit 2) instead of a
  traceback — or, worse, an ALLOW verdict for a path that does not exist.
- 7 new tests (26 total), inert fixtures only.

## 0.1.0 — 2026-12-25

First release. The verified trust layer for AI agent skills, built around
one idea: **a score must describe the exact code you would install.**

- `skillarena scan` — static security scan (16 rules): prompt injection,
  data exfiltration, credential theft, pipe-to-shell, permission bypass,
  concealment/rug-pull instructions, obfuscated payloads, reverse shells,
  suspicious URLs, hardcoded secrets, hidden Unicode and Unicode tag
  smuggling. Findings carry rule ID, severity, file:line, defanged
  evidence, and a fix hint. Verdicts: BLOCK / REVIEW / ALLOW. CI exit codes.
- `skillarena score` — deterministic 0–100 score (50 quality rubric +
  50 security), bound to a content hash and git HEAD when available.
  `--write` records `.skillarena.json`.
- `skillarena verify` — reports FRESH or STALE; a score whose code changed
  no longer describes the skill.
- `skillarena badge` — README badge SVG + markdown; stale scores render
  grey and say "stale".
- `skillarena trigger` — multilingual (en/zh/ur/…) trigger-coverage check
  against sample prompts, no LLM required.
- `skillarena eval` — paired with/without-skill ablation runner with
  deterministic assertion grading, pass^k, and an offline fake runner;
  `--runner-cmd` plugs in any agent CLI.
- `skills/skill-guard` — a standalone agent skill that teaches any agent
  to check a skill for malicious code before installing it.
- Stdlib-only core, zero runtime dependencies, nothing executed or fetched
  during a scan.
