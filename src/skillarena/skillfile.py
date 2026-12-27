"""Loading a skill directory / SKILL.md and parsing its frontmatter.

Stdlib only. Frontmatter parsing is a deliberately small YAML subset:
top-level ``key: value`` pairs (quoted or bare), which is all the Agent
Skills spec requires for name/description.

Every file under the skill root is inventoried and hashed — not just
recognised text files — so the content hash a score binds to covers
extensionless scripts, binaries, and oversized files too. Symlinks are
recorded but never followed: a link must not smuggle unscanned content
from outside the skill into what gets installed.
"""
from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

TEXT_SUFFIXES = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml",
                 ".yml", ".toml", ".cfg", ".ini", ".ps1", ".bat", ".rb", ".pl"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILE_BYTES = 1_000_000
SCORE_FILE = ".skillarena.json"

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


@dataclass
class Skill:
    root: Path
    skill_md: Path | None
    frontmatter: dict[str, str] = field(default_factory=dict)
    body: str = ""
    files: list[SkillFile] = field(default_factory=list)
    inventory: list[FileDigest] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.frontmatter.get("name") or self.root.name

    @property
    def description(self) -> str:
        return self.frontmatter.get("description", "")


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    block, body = text[3:end], text[end + 4:]
    meta: dict[str, str] = {}
    for line in block.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        meta[key.strip().lower()] = value.strip().strip("\"'")
    return meta, body.lstrip("\n")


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


def _decode_text(raw: bytes, suffix: str) -> str | None:
    """Decode file bytes for scanning, or None if not (recognised) text."""
    for bom, encoding in _WIDE_BOMS:
        if raw.startswith(bom):
            return raw.decode(encoding, errors="replace")
    if b"\x00" in raw[:8192]:
        encoding = _wide_encoding(raw)
        return raw.decode(encoding, errors="replace") if encoding else None
    if suffix in TEXT_SUFFIXES:
        return raw.decode("utf-8", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _text_like_head(head: bytes) -> bool:
    """True when an over-cap file's head looks like text (incl. wide
    encodings), so it is flagged unscanned instead of passed silently."""
    if any(head.startswith(bom) for bom, _ in _WIDE_BOMS):
        return True
    return b"\x00" not in head or _wide_encoding(head) is not None


def _digest_file(path: Path, relpath: str) -> tuple[FileDigest, str | None]:
    """Hash one regular file by streaming; also return its text when it is
    small enough and decodable, so extensionless scripts get scanned."""
    h = hashlib.sha256()
    size = 0
    head = b""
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
                h.update(chunk)
                size += len(chunk)
                if keep and size <= MAX_FILE_BYTES:
                    chunks.append(chunk)
                else:
                    keep = False
                    chunks = []
    except OSError:
        return FileDigest(relpath, "", 0, unscanned=True), None
    opaque = _opaque_format(path, head)
    text: str | None = None
    unscanned = False
    if keep and opaque is None:
        text = _decode_text(b"".join(chunks), path.suffix.lower())
    elif not keep and opaque is None and _text_like_head(head):
        # Text-like but over the scan cap: hashed, yet never rule-checked.
        unscanned = True
    return (FileDigest(relpath, h.hexdigest(), size, mode=mode,
                       opaque=opaque, unscanned=unscanned), text)


def _walk(root: Path, directory: Path,
          files: list[SkillFile], inventory: list[FileDigest]) -> None:
    try:
        entries = sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError:
        return
    for entry in entries:
        path = Path(entry.path)
        relpath = str(path.relative_to(root))
        if entry.is_symlink():
            target = os.readlink(path)
            resolved = path.resolve()
            escapes = root not in resolved.parents and resolved != root
            inventory.append(FileDigest(
                relpath,
                hashlib.sha256(target.encode("utf-8", "replace")).hexdigest(),
                len(target), kind="symlink", escapes_root=escapes))
        elif entry.is_dir(follow_symlinks=False):
            if entry.name not in SKIP_DIRS:
                _walk(root, path, files, inventory)
        elif entry.is_file(follow_symlinks=False):
            digest, text = _digest_file(path, relpath)
            if relpath != SCORE_FILE:
                inventory.append(digest)
                if text is not None:
                    files.append(SkillFile(relpath, text))
            # The score record is excluded from the hash AND the scan:
            # it quotes finding evidence verbatim, so scanning it would
            # re-trigger its own findings and writing a score would
            # change the score (61 -> 46 on a two-finding skill).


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
    _walk(root, root, files, inventory)
    meta, body = {}, ""
    if skill_md is not None and skill_md.exists():
        raw = skill_md.read_bytes()
        text = _decode_text(raw, ".md")
        meta, body = parse_frontmatter(
            text if text is not None
            else raw.decode("utf-8", errors="replace"))
    return Skill(root=root, skill_md=skill_md, frontmatter=meta,
                 body=body, files=files, inventory=inventory)


def content_hash(skill: Skill) -> str:
    """SHA-256 over every file in the skill (path, kind, mode, size, and
    per-file digest), order-stable. The score record itself is excluded
    so it cannot invalidate its own score."""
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
