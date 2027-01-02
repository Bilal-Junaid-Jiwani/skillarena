"""Loading a skill directory / SKILL.md and parsing its frontmatter.

Stdlib only. Frontmatter parsing is a deliberately small YAML subset:
top-level ``key: value`` pairs (quoted or bare) plus block scalars
(``description: >`` folded and ``description: |`` literal, with
chomping/indent indicators), which is all the Agent Skills spec
requires for name/description. Nested mappings are not flattened into
the top level, so a ``metadata:`` block cannot overwrite the real
name/description.

Every file under the skill root is inventoried and hashed — not just
recognised text files — so the content hash a score binds to covers
extensionless scripts, binaries, and oversized files too. That includes
``node_modules/``, ``.venv/``, ``venv/``, and ``__pycache__/``: before
0.3.4 those directories were skipped entirely, so a payload hidden in
one scanned ALLOW and stayed FRESH after scoring. The only directory
excluded is ``.git/`` — version-control metadata, not installed skill
content, which changes on any git operation — plus the score record
itself. Symlinks are recorded but never followed: a link must not
smuggle unscanned content from outside the skill into what installs.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import os
import posixpath
import re
import stat
import subprocess
import tarfile
import zipfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

TEXT_SUFFIXES = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml",
                 ".yml", ".toml", ".cfg", ".ini", ".ps1", ".bat", ".rb", ".pl"}
# Only VCS metadata is excluded (see module docstring). Dependency and
# cache directories are skill content if they ship inside the skill:
# they are hashed like everything else and their text files scanned.
SKIP_DIRS = {".git"}
MAX_FILE_BYTES = 1_000_000
# Total decoded text retained for scanning, across the whole skill.
# Hashing is streaming and uncapped — every file always counts toward
# the content hash — but a vendored node_modules/.venv can hold
# hundreds of MB of text, and retaining/scanning all of it would make
# the scanner the denial of service. Files are taken shallowest-first
# (root instructions before vendored trees); text past the cap is
# flagged unscanned (SA-SEC-018), never silently ALLOW.
MAX_SCAN_TOTAL_BYTES = 25_000_000
MAX_SCAN_FILES = 10_000
SCORE_FILE = ".skillarena.json"
# Archive members are scanned in memory (never extracted to disk, never
# executed) under hard caps, so a zip bomb cannot turn the scanner into
# the payload: bounded archive size, member count, total uncompressed
# bytes read, per-member size, and nesting depth.
MAX_ARCHIVE_BYTES = 25_000_000
MAX_ARCHIVE_MEMBERS = 200
MAX_ARCHIVE_TOTAL_BYTES = 10_000_000
MAX_ARCHIVE_DEPTH = 2

# Suffixes whose contents are compiled/opaque code a reviewer cannot read.
OPAQUE_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".wasm",
                   ".class", ".jar", ".pyc", ".o", ".a", ".com", ".msi"}
# Magic bytes for executable formats, whatever the file is named.
OPAQUE_MAGIC = (
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/Windows executable"),
    (b"\x00asm", "WebAssembly module"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
)


@dataclass
class SkillFile:
    relpath: str
    text: str


@dataclass
class FileDigest:
    """One inventoried path: what the content hash actually covers."""
    relpath: str
    sha256: str
    size: int
    kind: str = "file"               # "file" | "symlink"
    mode: int = 0o644
    opaque: str | None = None        # executable format label, if any
    unscanned: bool = False          # text-like but too large / unreadable
    escapes_root: bool = False       # symlink target outside the skill
    unscanned_reason: str | None = None  # why contents were not scanned


@dataclass
class Skill:
    root: Path
    skill_md: Path | None
    frontmatter: dict[str, str] = field(default_factory=dict)
    body: str = ""
    files: list[SkillFile] = field(default_factory=list)
    inventory: list[FileDigest] = field(default_factory=list)
    # Archive members that are opaque / unscanned / escaping symlinks,
    # plus whole-skill scan-budget / unreadable-directory flags. Kept
    # out of ``inventory`` so the content hash (which already covers
    # the underlying files byte for byte) does not change.
    nested: list[FileDigest] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.frontmatter.get("name") or self.root.name

    @property
    def description(self) -> str:
        return self.frontmatter.get("description", "")


# A block-scalar header: ">" (folded) or "|" (literal), then an optional
# chomping indicator ("-" strip / "+" keep; absent = clip) and an
# optional indent indicator (1-9), in either order, then an optional
# comment. Anything else after the indicator (">0", ">--", ">2x") is not
# a block scalar and stays a plain value, so following lines are never
# silently swallowed by a malformed header.
_BLOCK_HEADER = re.compile(
    r"^([>|])(?:([+-])([1-9])?|([1-9])([+-])?)?(?:\s+#.*)?$")


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _block_scalar(lines: list[str], start: int, key_indent: int,
                  style: str, chomping: str,
                  indent_indicator: int | None) -> tuple[str, int]:
    """Read a YAML block scalar starting at ``lines[start]``.

    Returns ``(value, next_index)`` where next_index is the first line
    after the block. Content is every following blank or more-indented
    line; the first non-blank line dedented to the key's level (or
    beyond) ends the block and is left for the caller to parse as the
    next key — so ``license:`` after a folded description still parses,
    and a ``Use when:`` line *inside* the block is description text,
    never a bogus frontmatter key.

    Before this, the parser was line-by-line: ``description: >`` scored
    as the one-character description ">" (very short, no trigger
    phrase) however good the real multiline description was, and the
    quality rubric + multilingual trigger check graded a skill on text
    its author never wrote.
    """
    raw: list[str] = []
    i = start
    while i < len(lines):
        line = lines[i]
        if line.strip() and _indent_of(line) <= key_indent:
            break
        raw.append(line)
        i += 1

    if indent_indicator is not None:
        content_indent = key_indent + indent_indicator
    else:
        content_indent = next(
            (_indent_of(line) for line in raw if line.strip()),
            key_indent + 1)

    content: list[str] = []
    for line in raw:
        if not line.strip():
            content.append("")
        elif _indent_of(line) >= content_indent:
            # Extra indentation beyond the block indent is content
            # (a "more-indented" line) and is preserved.
            content.append(line[content_indent:])
        else:
            # Indented past the key but short of the block indent:
            # invalid YAML, clear intent — keep the text, drop the
            # ragged indentation, rather than losing the line.
            content.append(line.lstrip(" "))

    trailing_blanks = 0
    while content and content[-1] == "":
        content.pop()
        trailing_blanks += 1
    if not content:
        return "", i

    if style == "|":
        value = "\n".join(content)
    else:  # folded: single line breaks become spaces
        parts: list[str] = []
        for idx, line in enumerate(content):
            if idx == 0:
                parts.append(line)
                continue
            prev = content[idx - 1]
            if line == "":
                parts.append("\n")          # paragraph break
            elif prev == "":
                if all(not earlier for earlier in content[:idx]):
                    parts.append("\n" * idx)  # leading blank lines
                parts.append(line)
            elif line.startswith(" ") or prev.startswith(" "):
                parts.append("\n" + line)   # more-indented: not folded
            else:
                parts.append(" " + line)
        value = "".join(parts)

    if chomping == "-":                     # strip: no final newline
        return value, i
    if chomping == "+":                     # keep: every trailing break
        return value + "\n" * (1 + trailing_blanks), i
    return value + "\n", i                  # clip: exactly one


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    block, body = text[3:end], text[end + 4:]
    lines = block.splitlines()
    # Top-level keys sit at the indentation of the first key line;
    # anything more indented is a nested mapping / list / continuation
    # and must not flatten into (or overwrite) the top level.
    base_indent = next(
        (_indent_of(line) for line in lines
         if line.strip() and not line.strip().startswith("#")),
        0)
    meta: dict[str, str] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        if stripped == "-" or stripped.startswith("- "):
            continue  # sequence entry under a key, not a key itself
        if _indent_of(line) != base_indent:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip().lower()
        value = value.strip()
        header = _BLOCK_HEADER.match(value)
        if header is None:
            meta[key] = value.strip("\"'")
            continue
        chomping = header.group(2) or header.group(5) or ""
        digit = header.group(3) or header.group(4)
        meta[key], i = _block_scalar(
            lines, i, _indent_of(line), header.group(1), chomping,
            int(digit) if digit else None)
    return meta, body.lstrip("\r\n")


def _opaque_format(path: Path, head: bytes) -> str | None:
    for magic, label in OPAQUE_MAGIC:
        if head.startswith(magic):
            # A text file may legitimately start with the letters "MZ";
            # a real PE header carries NUL padding right after them.
            if magic == b"MZ" and b"\x00" not in head[:64]:
                continue
            return label
    if path.suffix.lower() in OPAQUE_SUFFIXES:
        return f"compiled/opaque file ({path.suffix.lower()})"
    return None


# Byte-order marks for wide encodings. UTF-16 is the Windows PowerShell
# default ("Unicode"), so a .ps1 or notes file in UTF-16 is ordinary —
# and, before 0.2.2, invisible to the scan: its NUL bytes made it look
# binary, so the same instructions that BLOCK in UTF-8 scanned ALLOW
# in UTF-16. Wide text is decoded and scanned like any other text.
_WIDE_BOMS = (
    (b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
    (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"),
    (b"\xef\xbb\xbf", "utf-8-sig"),
)


def _wide_encoding(raw: bytes) -> str | None:
    """Detect BOM-less UTF-16/32 by NUL placement, or None.

    ASCII-heavy wide text parks a NUL in a fixed byte lane of every
    code unit. Require that lane to be mostly NUL, the other lanes
    almost never, and the decoded text mostly printable — a PNG or
    other binary asset must not be "decoded" into garbage and scanned.
    """
    sample = raw[:4096]
    if len(sample) < 8:
        return None

    def lane_zero(start: int, step: int) -> float:
        lane = sample[start::step]
        return lane.count(0) / len(lane) if lane else 0.0

    def printable(text: str) -> bool:
        if not text:
            return False
        good = sum(c.isprintable() or c in "\r\n\t" for c in text)
        return good / len(text) >= 0.9

    candidates = []
    if lane_zero(1, 4) >= 0.4 and lane_zero(2, 4) >= 0.4 \
            and lane_zero(3, 4) >= 0.4 and lane_zero(0, 4) <= 0.02:
        candidates.append("utf-32-le")
    if lane_zero(0, 4) >= 0.4 and lane_zero(1, 4) >= 0.4 \
            and lane_zero(2, 4) >= 0.4 and lane_zero(3, 4) <= 0.02:
        candidates.append("utf-32-be")
    if lane_zero(1, 2) >= 0.4 and lane_zero(0, 2) <= 0.02:
        candidates.append("utf-16-le")
    if lane_zero(0, 2) >= 0.4 and lane_zero(1, 2) <= 0.02:
        candidates.append("utf-16-be")
    for encoding in candidates:
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if printable(text):
            return encoding
    return None


def _mostly_text(text: str) -> bool:
    """True when decoded text is overwhelmingly printable.

    A stray NUL, control character, or invalid UTF-8 byte (shown as
    U+FFFD) is a blemish, not a binary format: before 0.3.3 a single
    such byte made a whole file look binary to the scanner, so the
    same instructions that scanned BLOCK as plain text scanned ALLOW
    with one NUL appended — even inside SKILL.md itself, and likewise
    for a Latin-1 byte in an extensionless or unknown-suffix file,
    which failed strict UTF-8 decoding. Genuinely binary assets
    (images, fonts) are far over the threshold and stay undecoded.
    """
    if not text:
        return True
    bad = sum(1 for c in text
              if c == "\ufffd" or (not c.isprintable() and c not in "\r\n\t"))
    return bad / len(text) <= 0.10


def _decode_text(raw: bytes, suffix: str) -> str | None:
    """Decode file bytes for scanning, or None if not (recognised) text."""
    for bom, encoding in _WIDE_BOMS:
        if raw.startswith(bom):
            return raw.decode(encoding, errors="replace")
    if b"\x00" in raw[:8192]:
        encoding = _wide_encoding(raw)
        if encoding:
            return raw.decode(encoding, errors="replace")
        # Not wide text — but a stray NUL no longer ends the matter;
        # fall through and let the mostly-text check decide.
    text = raw.decode("utf-8", errors="replace")
    if suffix in TEXT_SUFFIXES or _mostly_text(text):
        return text
    return None


def _text_like_head(head: bytes, suffix: str = "") -> bool:
    """True when an over-cap file's head looks like text (incl. wide
    encodings and stray-byte blemishes), so it is flagged unscanned
    instead of passed silently."""
    if any(head.startswith(bom) for bom, _ in _WIDE_BOMS):
        return True
    if _wide_encoding(head) is not None or suffix in TEXT_SUFFIXES:
        return True
    return _mostly_text(head.decode("utf-8", errors="replace"))


# Archives were the same class of bypass as wide encodings: the file was
# hashed, so the score bound to it — but its members were never
# rule-checked, so instructions that BLOCK as plain text scanned ALLOW
# inside a .zip/.tar.gz, under any filename. Members are now read in
# memory and scanned like loose files. Nothing is extracted or executed.
_ARCHIVE_SUFFIX_KINDS = (
    ((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar"),
     "tar"),
    ((".zip", ".jar", ".war", ".ear"), "zip"),
    ((".gz",), "gzip"), ((".bz2",), "bzip2"), ((".xz",), "xz"),
    ((".7z", ".rar"), "unsupported"),
)


def _archive_kind(head: bytes, name: str) -> str | None:
    """Archive format from magic bytes, else from the filename.

    Magic wins, so a renamed archive (``assets.dat``) is still opened;
    the suffix fallback catches corrupt archives, which must be flagged
    unscanned rather than passed silently.
    """
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head.startswith(b"7z\xbc\xaf'\x1c") or \
            head.startswith(b"Rar!\x1a\x07"):
        return "unsupported"
    if head.startswith(b"\x1f\x8b"):
        return "tar" if name.lower().endswith(
            (".tar.gz", ".tgz")) else "gzip"
    if head[:3] == b"BZh" and head[3:4].isdigit():
        return "tar" if name.lower().endswith(
            (".tar.bz2", ".tbz2")) else "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "tar" if name.lower().endswith(
            (".tar.xz", ".txz")) else "xz"
    if head[257:262] == b"ustar":
        return "tar"
    lowered = name.lower()
    for suffixes, kind in _ARCHIVE_SUFFIX_KINDS:
        if lowered.endswith(suffixes):
            return kind
    return None


def _member_escapes(member_name: str, target: str) -> bool:
    """True when an archive symlink/hardlink points outside the archive."""
    if not target or target.startswith(("/", "\\")) or \
            (len(target) > 1 and target[1] == ":"):
        return True
    joined = posixpath.normpath(
        posixpath.join(posixpath.dirname(member_name), target))
    return joined == ".." or joined.startswith("../")


class _ArchiveBudget:
    """Shared caps across one archive tree (zip bombs included)."""

    def __init__(self) -> None:
        self.members = 0
        self.total_bytes = 0
        self.exhausted = False


def _flag_unscanned(nested: list[FileDigest], display: str, size: int,
                    reason: str) -> None:
    nested.append(FileDigest(display, "", size, unscanned=True,
                             unscanned_reason=reason))


def _process_member(display: str, name: str, raw: bytes, depth: int,
                    files: list[SkillFile], nested: list[FileDigest],
                    budget: _ArchiveBudget) -> None:
    """Scan one archive member's bytes exactly like a loose file."""
    kind = _archive_kind(raw[:8192], name)
    if kind is None and zipfile.is_zipfile(io.BytesIO(raw)):
        kind = "zip"  # polyglot: valid zip appended to another format
    if kind == "unsupported":
        _flag_unscanned(nested, display, len(raw),
                        "7z/rar archive — contents hashed but not scanned")
        return
    if kind is not None:
        if depth >= MAX_ARCHIVE_DEPTH:
            _flag_unscanned(nested, display, len(raw),
                            "archive nested too deeply — contents hashed "
                            "but not scanned")
            return
        _scan_archive(raw, kind, display, name, depth + 1,
                      files, nested, budget)
        return
    opaque = _opaque_format(Path(name), raw[:8192])
    if opaque is not None:
        nested.append(FileDigest(display, "", len(raw), opaque=opaque))
        return
    text = _decode_text(raw, Path(name).suffix.lower())
    if text is not None:
        files.append(SkillFile(display, text))


def _process_oversized_member(display: str, name: str, size: int,
                              head: bytes,
                              nested: list[FileDigest]) -> None:
    """A member over the per-file scan cap: flag it, never pass silently."""
    if _archive_kind(head, name) is not None:
        _flag_unscanned(nested, display, size,
                        "archive member over the scan cap — contents "
                        "hashed but not scanned")
        return
    opaque = _opaque_format(Path(name), head)
    if opaque is not None:
        nested.append(FileDigest(display, "", size, opaque=opaque))
    elif _text_like_head(head, Path(name).suffix.lower()):
        _flag_unscanned(nested, display, size,
                        "member over the scan cap — contents hashed but "
                        "not scanned")


def _budget_check(display: str, size: int, nested: list[FileDigest],
                  budget: _ArchiveBudget) -> bool:
    """Account one member; False (and one flag) when a cap is hit."""
    budget.members += 1
    budget.total_bytes += size
    if budget.members > MAX_ARCHIVE_MEMBERS or \
            budget.total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
        if not budget.exhausted:
            budget.exhausted = True
            _flag_unscanned(
                nested, display, size,
                "archive over the member/size scan cap — remaining "
                "contents hashed but not scanned")
        return False
    return True


def _scan_archive(raw: bytes, kind: str, display: str, name: str,
                  depth: int, files: list[SkillFile],
                  nested: list[FileDigest],
                  budget: _ArchiveBudget) -> None:
    """Read archive members in memory and scan them. Never extracts."""
    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    member = f"{display}!{info.filename}"
                    if not _budget_check(member, info.file_size,
                                         nested, budget):
                        return
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000:  # symlink; content is the target
                        with zf.open(info) as fh:
                            target = fh.read(4096).decode(
                                "utf-8", "replace")
                        if _member_escapes(info.filename, target):
                            nested.append(FileDigest(
                                member, "", info.file_size, kind="symlink",
                                escapes_root=True))
                        continue
                    if info.file_size > MAX_FILE_BYTES:
                        with zf.open(info) as fh:
                            head = fh.read(8192)
                        _process_oversized_member(
                            member, info.filename, info.file_size,
                            head, nested)
                        continue
                    with zf.open(info) as fh:
                        data = fh.read(MAX_FILE_BYTES + 1)
                    if len(data) > MAX_FILE_BYTES:
                        _process_oversized_member(
                            member, info.filename, len(data),
                            data[:8192], nested)
                    else:
                        _process_member(member, info.filename, data, depth,
                                        files, nested, budget)
        elif kind == "tar":
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                for info in tf:
                    if info.isdir():
                        continue
                    member = f"{display}!{info.name}"
                    if not _budget_check(member, max(info.size, 0),
                                         nested, budget):
                        return
                    if info.issym() or info.islnk():
                        if _member_escapes(info.name, info.linkname):
                            nested.append(FileDigest(
                                member, "", 0, kind="symlink",
                                escapes_root=True))
                        continue
                    if not info.isfile():
                        continue
                    fh = tf.extractfile(info)
                    if fh is None:
                        _flag_unscanned(nested, member, info.size,
                                        "archive member unreadable — "
                                        "contents hashed but not scanned")
                        continue
                    if info.size > MAX_FILE_BYTES:
                        _process_oversized_member(
                            member, info.name, info.size,
                            fh.read(8192), nested)
                        continue
                    data = fh.read(MAX_FILE_BYTES + 1)
                    if len(data) > MAX_FILE_BYTES:
                        _process_oversized_member(
                            member, info.name, len(data),
                            data[:8192], nested)
                    else:
                        _process_member(member, info.name, data, depth,
                                        files, nested, budget)
        else:  # single-file gzip / bzip2 / xz
            opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File,
                      "xz": lzma.LZMAFile}[kind]
            inner = name.rsplit(".", 1)[0] or "contents"
            member = f"{display}!{inner}"
            with opener(fileobj=io.BytesIO(raw)) as fh:
                data = fh.read(MAX_ARCHIVE_TOTAL_BYTES + 1)
            if _archive_kind(data[:8192], inner) is None and \
                    not _budget_check(member, len(data), nested, budget):
                return
            if len(data) > MAX_FILE_BYTES and \
                    _archive_kind(data[:8192], inner) is None:
                _process_oversized_member(member, inner, len(data),
                                          data[:8192], nested)
            else:
                # A compressed tar under a plain .gz name still opens:
                # _process_member re-detects the inner archive by magic.
                _process_member(member, inner, data, depth,
                                files, nested, budget)
    except Exception:
        # Corrupt, truncated, or encrypted archive: hashed, not scanned,
        # and flagged — never a silent ALLOW. Members already read keep
        # their findings.
        _flag_unscanned(nested, display, len(raw),
                        "archive unreadable (corrupt or encrypted) — "
                        "contents hashed but not scanned")


def _digest_file(path: Path, relpath: str) -> tuple[
        FileDigest, str | None, list[SkillFile], list[FileDigest]]:
    """Hash one regular file by streaming; also return its text when it is
    small enough and decodable, so extensionless scripts get scanned.
    Archives additionally return their members' texts and any opaque /
    unscanned / escaping members."""
    h = hashlib.sha256()
    size = 0
    head = b""
    tail = b""
    chunks: list[bytes] = []
    keep = True
    try:
        mode = stat.S_IMODE(path.lstat().st_mode)
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                if not head:
                    head = chunk[:8192]
                tail = (tail + chunk)[-65557:]
                h.update(chunk)
                size += len(chunk)
                if keep and size <= MAX_FILE_BYTES:
                    chunks.append(chunk)
                else:
                    keep = False
                    chunks = []
    except OSError:
        return FileDigest(relpath, "", 0, unscanned=True), None, [], []
    opaque = _opaque_format(path, head)
    raw = b"".join(chunks) if keep else None
    text = _decode_text(raw, path.suffix.lower()) \
        if raw is not None and opaque is None else None
    # An archive by magic (any filename), by suffix when it is not plain
    # decodable text, or a zip polyglot appended to another format
    # (end-of-central-directory record in the tail).
    kind = _archive_kind(head, path.name)
    if kind is not None and text is not None and \
            _archive_kind(head, "") is None:
        kind = None  # plain text that merely carries an archive suffix
    if kind is None and b"PK\x05\x06" in tail:
        kind = "zip"
    extra_files: list[SkillFile] = []
    nested: list[FileDigest] = []
    unscanned = False
    unscanned_reason = None
    if kind == "unsupported":
        opaque = None
        unscanned = True
        unscanned_reason = ("7z/rar archive — contents hashed but "
                            "not scanned")
        text = None
    elif kind is not None:
        text = None
        if raw is None and size <= MAX_ARCHIVE_BYTES:
            try:
                raw = path.read_bytes()
            except OSError:
                raw = None
        if raw is None:
            unscanned = True
            unscanned_reason = ("archive over the scan cap — contents "
                                "hashed but not scanned")
            opaque = None
        elif kind == "zip" and not zipfile.is_zipfile(io.BytesIO(raw)) \
                and _archive_kind(head, "") is None:
            # Suffix/tail said zip but there is no readable zip here.
            # A real zip signature with a broken body is flagged below;
            # a coincidental tail signature in a binary asset is not.
            if path.suffix.lower() in (".zip", ".jar", ".war", ".ear"):
                unscanned = True
                unscanned_reason = ("archive unreadable (corrupt or "
                                    "encrypted) — contents hashed but "
                                    "not scanned")
                opaque = None
            else:
                kind = None
                if keep and opaque is None:
                    text = _decode_text(raw, path.suffix.lower())
        if kind is not None and raw is not None and not unscanned:
            if opaque is not None and \
                    not opaque.startswith("compiled/opaque file"):
                # Executable with an appended archive: flag both.
                nested.append(FileDigest(relpath, "", size, opaque=opaque))
            opaque = None
            _scan_archive(raw, kind, relpath, path.name, 1,
                          extra_files, nested, _ArchiveBudget())
    elif not keep and opaque is None and \
            _text_like_head(head, path.suffix.lower()):
        # Text-like but over the scan cap: hashed, yet never rule-checked.
        unscanned = True
    return (FileDigest(relpath, h.hexdigest(), size, mode=mode,
                       opaque=opaque, unscanned=unscanned,
                       unscanned_reason=unscanned_reason),
            text, extra_files, nested)


class _ScanBudget:
    """Caps total decoded text retained for scanning (see constants).

    Overflow is counted, not silently dropped: load_skill turns it into
    one SA-SEC-018 flag naming the first unscanned file, so a skill
    too large to scan fully verdicts REVIEW, never ALLOW.
    """

    def __init__(self) -> None:
        self.files = 0
        self.bytes = 0
        self.overflow_files = 0
        self.first_overflow: str | None = None

    def take(self, relpath: str, text: str) -> bool:
        size = len(text.encode("utf-8", "replace"))
        if self.files >= MAX_SCAN_FILES or \
                self.bytes + size > MAX_SCAN_TOTAL_BYTES:
            self.overflow_files += 1
            if self.first_overflow is None:
                self.first_overflow = relpath
            return False
        self.files += 1
        self.bytes += size
        return True


def _walk(root: Path,
          files: list[SkillFile], inventory: list[FileDigest],
          nested: list[FileDigest]) -> _ScanBudget:
    """Inventory every file under root, shallowest first.

    Breadth-first so the skill's own instructions claim the scan
    budget before a vendored node_modules/.venv tree can exhaust it.
    No directory is skipped except .git (VCS metadata): dependency
    and cache directories ship inside the skill, so they are hashed
    and scanned like any other content.
    """
    budget = _ScanBudget()
    queue = deque([root])
    while queue:
        directory = queue.popleft()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            relpath = str(directory.relative_to(root)) or "."
            nested.append(FileDigest(
                relpath, "", 0, unscanned=True,
                unscanned_reason="directory unreadable — contents not "
                                 "hashed or scanned"))
            continue
        for entry in entries:
            path = Path(entry.path)
            relpath = str(path.relative_to(root))
            if entry.is_symlink():
                target = os.readlink(path)
                resolved = path.resolve()
                escapes = root not in resolved.parents and resolved != root
                inventory.append(FileDigest(
                    relpath,
                    hashlib.sha256(
                        target.encode("utf-8", "replace")).hexdigest(),
                    len(target), kind="symlink", escapes_root=escapes))
            elif entry.is_dir(follow_symlinks=False):
                if entry.name not in SKIP_DIRS:
                    queue.append(path)
            elif entry.is_file(follow_symlinks=False):
                digest, text, extra_files, extra_nested = \
                    _digest_file(path, relpath)
                if relpath != SCORE_FILE:
                    inventory.append(digest)
                    if text is not None and budget.take(relpath, text):
                        files.append(SkillFile(relpath, text))
                    for extra in extra_files:
                        if budget.take(extra.relpath, extra.text):
                            files.append(extra)
                    nested.extend(extra_nested)
                # The score record is excluded from the hash AND the
                # scan: it quotes finding evidence verbatim, so
                # scanning it would re-trigger its own findings and
                # writing a score would change the score (61 -> 46 on
                # a two-finding skill).
            else:
                # FIFO/socket/device: cannot be hashed or scanned, and
                # reading one could block forever. Flag, never ignore.
                nested.append(FileDigest(
                    relpath, "", 0, unscanned=True,
                    unscanned_reason="special file (not a regular file) "
                                     "— not hashed or scanned"))
    return budget


def load_skill(path: str | Path) -> Skill:
    given = Path(path).expanduser()
    if not given.exists():
        raise FileNotFoundError(f"skill path does not exist: {path}")
    p = given.resolve()
    if p.is_file():
        root, skill_md = p.parent, p
    else:
        root = p
        skill_md = p / "SKILL.md"
        if not skill_md.exists():
            skill_md = None
    files: list[SkillFile] = []
    inventory: list[FileDigest] = []
    nested: list[FileDigest] = []
    budget = _walk(root, files, inventory, nested)
    if budget.overflow_files:
        nested.append(FileDigest(
            budget.first_overflow or ".", "", 0, unscanned=True,
            unscanned_reason=(
                f"scan budget exceeded ({MAX_SCAN_FILES} files / "
                f"{MAX_SCAN_TOTAL_BYTES} bytes of text): "
                f"{budget.overflow_files} text file(s) hashed but not "
                "scanned, starting here — shrink the skill (vendored "
                "node_modules/.venv trees are the usual cause) so "
                "every instruction can be scanned")))
    meta, body = {}, ""
    if skill_md is not None and skill_md.exists():
        raw = skill_md.read_bytes()
        text = _decode_text(raw, ".md")
        meta, body = parse_frontmatter(
            text if text is not None
            else raw.decode("utf-8", errors="replace"))
    return Skill(root=root, skill_md=skill_md, frontmatter=meta,
                 body=body, files=files, inventory=inventory,
                 nested=nested)


def content_hash(skill: Skill) -> str:
    """SHA-256 over every file in the skill (path, kind, mode, size, and
    per-file digest), order-stable — node_modules/.venv/venv/
    __pycache__ included. Only .git metadata and the score record are
    excluded, so neither can invalidate (or launder) a score."""
    h = hashlib.sha256()
    if skill.inventory:
        for d in sorted(skill.inventory, key=lambda d: d.relpath):
            h.update(f"{d.relpath}\0{d.kind}\0{d.mode:o}\0{d.size}\0"
                     f"{d.sha256}\0".encode())
        return h.hexdigest()
    for f in sorted(skill.files, key=lambda f: f.relpath):
        if f.relpath == SCORE_FILE:
            continue
        h.update(f.relpath.encode())
        h.update(b"\0")
        h.update(f.text.encode("utf-8", "replace"))
        h.update(b"\0")
    return h.hexdigest()


def git_head(root: Path) -> str | None:
    """Current git HEAD of the containing repo, or None. Read-only."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    head = out.stdout.strip()
    return head if out.returncode == 0 and len(head) == 40 else None
