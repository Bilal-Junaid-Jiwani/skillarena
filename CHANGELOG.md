# Changelog

## [0.3.4] - 2027-01-02

Skipped-directory bypass fix. `node_modules/`, `.venv/`, `venv/`, and
`__pycache__/` were skipped from both the content hash and the scan, so
a payload hidden inside one scanned **ALLOW** — and changing it after
scoring stayed **FRESH** — despite the "every file" claim. Hiding a
file in a dependency or cache directory was a complete bypass, exactly
like re-encoding, zipping, respelling, or stray-byte tricks before it.

- Those directories are now inventoried, hashed, and scanned like any
  other skill content: text files inside them run through all 19
  rules, compiled `.pyc`/native binaries flag `SA-SEC-017`, and any
  change inside one turns a score **STALE**. A clean vendored tree
  still scans **ALLOW**.
- Hashing is streaming and uncapped — every file always counts. Total
  scanned text is capped at 10,000 files / 25 MB (shallowest first, so
  the skill's own instructions claim the budget before a vendored
  tree) so a huge `node_modules`/`.venv` cannot make the scanner the
  denial of service; text past the cap flags `SA-SEC-018` (**REVIEW**),
  never a silent ALLOW. Unreadable directories and special files
  (FIFO/socket/device) also flag unscanned instead of being ignored.
- The one remaining exclusion is now stated honestly everywhere:
  `.git` metadata (not installed skill content; it changes on any git
  operation) and the score record itself.
- Score impact, honestly: skills with vendored/cache directories will
  verify **STALE** against scores recorded by ≤0.3.3 (the hash now
  covers those files) and may score lower on rescore if the vendored
  code trips rules. Re-score to refresh; don't ship `node_modules` or
  `.venv` inside a skill.
- 6 new tests (61 total), inert fixtures only. README, methodology
  docs, and the website updated in the same commit.

## [0.3.3] - 2027-01-01

Stray-byte scan evasion fix. One bad byte made a whole file look
binary to the scanner: the same instructions that scanned **BLOCK**
as plain text scanned **ALLOW** with a single NUL appended — even
inside `SKILL.md` itself — and likewise with one invalid UTF-8 byte
(for example a Latin-1 `é`) in an extensionless or unknown-suffix
file, which failed strict UTF-8 decoding. A stray byte was a complete
bypass of all 19 rules, exactly like re-encoding, zipping, or
respelling a payload was before.

- Mostly-text files are now decoded and scanned regardless of stray
  NUL/control/invalid bytes: known text suffixes always, other files
  when the decoded text is overwhelmingly printable (≤10% bad
  characters). Archive members get the same pass. Genuinely binary
  assets (images, fonts) are still hashed, not decoded, and clean
  Latin-1 prose with a stray byte still scans **ALLOW**.
- A stray control/replacement byte spliced inside a word
  (`igno<NUL>re`) is removed in the normalised view, so it cannot
  break the word for the rules.
- An over-cap mostly-text file whose head carries a stray byte is
  now flagged `SA-SEC-018` (unscanned) instead of passing silently.
- Score impact, honestly: the content hash is unchanged, so existing
  score records still verify FRESH — but a skill hiding findings
  behind a stray byte will now score lower on rescore. Re-score to
  refresh.
- 5 new tests (55 total), inert fixtures only. README, methodology
  docs, and the website updated in the same commit.

## [0.3.2] - 2026-12-30

Frontmatter block-scalar parsing fix. The frontmatter parser was
line-by-line, so a multiline YAML description — `description: >`
(folded) or `description: |` (literal), the form many skill authors
write — scored as the one-character description `">"` or `"|"`: very
short, no trigger phrase, no script/keywords for the multilingual
trigger check, however good the real description was. A colon inside
the block (`Use when: …`) also became a bogus frontmatter key.

- Block scalars are now parsed properly for any top-level key:
  folded (`>`, single breaks fold to spaces, blank lines are
  paragraph breaks, more-indented lines are not folded) and literal
  (`|`, line breaks preserved), including chomping indicators
  (`-` strip / `+` keep, default clip) and indent indicators
  (`>2`, `|2-`, …) in either order, plus a trailing comment.
  Keys after the block still parse; a malformed header (`>0`) stays
  a plain value and never swallows the keys after it.
- Nested mappings and lists no longer flatten into the top level:
  a `metadata:` block cannot overwrite the real `name`/`description`.
- Score impact, honestly: the content hash is unchanged, so existing
  score records still verify FRESH — but a skill with a block-scalar
  description will now earn the quality/trigger points its text
  always deserved on rescore. Re-score to refresh.
- 6 new tests (50 total), inert fixtures only. README, methodology
  docs, and the website updated in the same commit.

## [0.3.1] - 2026-12-29

Respelling scan evasion fix. The rules were ASCII regexes applied line
by line, but an agent reads the whole file in whatever spelling it is
written: the same instruction that scanned **BLOCK** as plain text
scanned **ALLOW** when it was merely wrapped across two lines (or
hyphenated at the wrap), written with a fullwidth or mathematical
letter, HTML-entity- or `\uXXXX`-escaped, or spelled with one
Cyrillic/Greek lookalike letter — and a zero-width character spliced
inside a word downgraded it to a hidden-Unicode **REVIEW**. Respelling
a payload was a complete bypass of all 19 rules, exactly like
re-encoding or zipping it was before.

- The rules now also run over a normalised view of each file: lines
  joined (hyphenated wraps rejoined), HTML entities and
  `\uXXXX`/`\UXXXXXXXX`/`\xXX` escapes decoded, compatibility
  characters folded (NFKC — fullwidth, mathematical, ligatures),
  Cyrillic/Greek lookalikes mapped to Latin, and invisible/format
  characters removed. Archive members get the same pass.
- Findings still point at the original `file:line` and quote the
  original text as evidence; a match the plain pass already reported
  is not counted twice, so plain-text scores are unchanged.
- Clean fullwidth text and ordinary Russian (whose alphabet includes
  the mapped lookalikes) still scan **ALLOW** — covered by tests.
- Score impact, honestly: the content hash is unchanged, so existing
  score records still verify FRESH — but a skill hiding findings
  behind respelling will now score lower on rescore. Re-score to
  refresh.
- 5 new tests (44 total), inert fixtures only.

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
