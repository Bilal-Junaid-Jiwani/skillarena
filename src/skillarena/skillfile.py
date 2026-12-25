"""Loading a skill directory / SKILL.md and parsing its frontmatter.

Stdlib only. Frontmatter parsing is a deliberately small YAML subset:
top-level ``key: value`` pairs (quoted or bare), which is all the Agent
Skills spec requires for name/description.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

TEXT_SUFFIXES = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml",
                 ".yml", ".toml", ".cfg", ".ini", ".ps1", ".bat", ".rb", ".pl"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILE_BYTES = 1_000_000


@dataclass
class SkillFile:
    relpath: str
    text: str


@dataclass
class Skill:
    root: Path
    skill_md: Path | None
    frontmatter: dict[str, str] = field(default_factory=dict)
    body: str = ""
    files: list[SkillFile] = field(default_factory=list)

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


def load_skill(path: str | Path) -> Skill:
    p = Path(path).expanduser().resolve()
    if p.is_file():
        root, skill_md = p.parent, p
    else:
        root = p
        skill_md = p / "SKILL.md"
        if not skill_md.exists():
            skill_md = None
    files: list[SkillFile] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                if fp.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files.append(SkillFile(str(fp.relative_to(root)), text))
    meta, body = {}, ""
    if skill_md is not None and skill_md.exists():
        meta, body = parse_frontmatter(
            skill_md.read_text(encoding="utf-8", errors="replace"))
    return Skill(root=root, skill_md=skill_md, frontmatter=meta,
                 body=body, files=files)


def content_hash(skill: Skill) -> str:
    """SHA-256 over every text file (path + content), order-stable."""
    h = hashlib.sha256()
    for f in sorted(skill.files, key=lambda f: f.relpath):
        if f.relpath == ".skillarena.json":
            continue  # the score record must not invalidate itself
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
