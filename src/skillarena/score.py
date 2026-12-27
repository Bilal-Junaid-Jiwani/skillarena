"""Arena score: 50 quality + 50 security, bound to a content/commit hash.

The methodology is open and deterministic — same skill, same score, on any
machine, with no model in the loop. Eval impact (with/without ablation) is
reported separately by `skillarena eval` and never silently folded in.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .scan import Finding, scan_skill, security_points, verdict
from .skillfile import Skill, content_hash, git_head

SCORE_FILE = ".skillarena.json"
TRIGGER_WORDS = ("use when", "use this", "when the user", "trigger",
                 "whenever", "for tasks", "helps with")


@dataclass
class Check:
    name: str
    points: int
    max_points: int
    note: str


@dataclass
class Score:
    skill: str
    total: int
    quality: int
    security: int
    verdict: str
    content_hash: str
    git_head: str | None
    checks: list[Check] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "skill": self.skill, "score": self.total,
            "quality": self.quality, "security": self.security,
            "verdict": self.verdict, "content_hash": self.content_hash,
            "git_head": self.git_head,
            "checks": [c.__dict__ for c in self.checks],
            "findings": [f.to_dict() for f in self.findings],
            "methodology": "skillarena 0.2.2: 50 quality rubric + 50 security scan, deterministic, no LLM; content hash covers every file",
        }


def quality_checks(skill: Skill) -> list[Check]:
    checks: list[Check] = []
    desc = skill.description
    body = skill.body

    checks.append(Check("frontmatter name", 5 if skill.frontmatter.get("name") else 0, 5,
                        "name present" if skill.frontmatter.get("name") else "missing name in frontmatter"))
    if not desc:
        checks.append(Check("description present", 0, 10, "missing description — agents cannot trigger this skill"))
    elif len(desc) < 40:
        checks.append(Check("description present", 4, 10, f"description very short ({len(desc)} chars)"))
    elif len(desc) > 1024:
        checks.append(Check("description present", 6, 10, f"description over spec limit ({len(desc)}/1024 chars)"))
    else:
        checks.append(Check("description present", 10, 10, f"{len(desc)} chars"))
    trig = any(w in desc.lower() for w in TRIGGER_WORDS)
    checks.append(Check("trigger clarity", 10 if trig else 0, 10,
                        "description says when to use it" if trig
                        else "add 'Use when …' so agents trigger it at the right time"))
    headings = len(re.findall(r"^#{1,3} ", body, re.M))
    checks.append(Check("structure", min(8, headings * 2), 8,
                        f"{headings} heading(s)"))
    has_example = bool(re.search(r"(?i)example|```", body))
    checks.append(Check("examples", 7 if has_example else 0, 7,
                        "worked example present" if has_example else "no example found"))
    words = len(body.split())
    if words == 0:
        pts, note = 0, "empty body"
    elif words < 50:
        pts, note = 3, f"thin body ({words} words)"
    elif words <= 3000:
        pts, note = 10, f"{words} words"
    else:
        pts, note = 5, f"very long body ({words} words ≈ {words * 4 // 3} tokens loaded per trigger)"
    checks.append(Check("body size / token cost", pts, 10, note))
    return checks


def score_skill(skill: Skill) -> Score:
    findings = scan_skill(skill)
    checks = quality_checks(skill)
    quality = sum(c.points for c in checks)
    security = security_points(findings)
    return Score(
        skill=skill.name, total=quality + security, quality=quality,
        security=security, verdict=verdict(findings),
        content_hash=content_hash(skill), git_head=git_head(skill.root),
        checks=checks, findings=findings)


def write_score(skill: Skill, score: Score) -> Path:
    path = skill.root / SCORE_FILE
    path.write_text(json.dumps(score.to_dict(), indent=2) + "\n",
                    encoding="utf-8")
    return path


def verify(skill: Skill) -> tuple[str, dict | None]:
    """Return (status, stored) where status is FRESH, STALE, or UNSCORED."""
    path = skill.root / SCORE_FILE
    if not path.exists():
        return "UNSCORED", None
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "UNSCORED", None
    if not isinstance(stored, dict):
        # Valid JSON but not a score record (hand-edited, truncated by
        # another tool): UNSCORED, never an AttributeError traceback.
        return "UNSCORED", None
    current = content_hash(skill)
    # The score file itself is excluded from the hash and the scan
    # (see skillfile._walk), so it cannot invalidate its own score.
    return ("FRESH" if stored.get("content_hash") == current else "STALE",
            stored)
