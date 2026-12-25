"""Multilingual trigger-coverage check (deterministic, no LLM).

English-only descriptions trigger unreliably under Chinese/Urdu prompts —
documented in the Chinese skills ecosystem. This checks, per language,
whether the description carries any keyword/script signal for sample
prompts that should (and should not) trigger the skill.

Prompts file: JSON list of {"prompt": str, "lang": "en|zh|ur|...",
"should_trigger": bool}.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .skillfile import Skill

STOP = set("the a an and or to of in for on with when use this that your you "
           "is are be it as at by from".split())
SCRIPT = {
    "zh": re.compile(r"[\u4e00-\u9fff]"),
    "ur": re.compile(r"[\u0600-\u06ff]"),
    "ar": re.compile(r"[\u0600-\u06ff]"),
    "hi": re.compile(r"[\u0900-\u097f]"),
    "ja": re.compile(r"[\u3040-\u30ff]"),
    "ko": re.compile(r"[\uac00-\ud7a3]"),
    "ru": re.compile(r"[\u0400-\u04ff]"),
}


def keywords(text: str) -> set[str]:
    words = re.findall(r"[a-z][a-z0-9\-]{2,}", text.lower())
    return {w for w in words if w not in STOP}


@dataclass
class TriggerResult:
    lang: str
    should: int
    covered: int
    should_not: int
    false_hits: int
    script_in_description: bool | None

    @property
    def coverage(self) -> float:
        return self.covered / self.should if self.should else 1.0


def check_triggers(skill: Skill, prompts: list[dict]) -> list[TriggerResult]:
    desc_kw = keywords(skill.description + " " + skill.name)
    by_lang: dict[str, TriggerResult] = {}
    for item in prompts:
        lang = item.get("lang", "en")
        r = by_lang.setdefault(lang, TriggerResult(
            lang, 0, 0, 0, 0,
            bool(SCRIPT[lang].search(skill.description)) if lang in SCRIPT else None))
        overlap = bool(keywords(item.get("prompt", "")) & desc_kw)
        script_hit = bool(SCRIPT[lang].search(skill.description)) if lang in SCRIPT else False
        hit = overlap or script_hit
        if item.get("should_trigger", True):
            r.should += 1
            r.covered += int(hit)
        else:
            r.should_not += 1
            r.false_hits += int(hit)
    return [by_lang[k] for k in sorted(by_lang)]


def load_prompts(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("prompts file must be a JSON list")
    return data
