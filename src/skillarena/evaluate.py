"""Paired with/without-skill ablation eval scaffold.

Offline by default: the `fake` runner is deterministic (without-skill sees
only the prompt; with-skill also sees the skill body) so the pipeline,
grading, and delta math are testable with zero API keys. For real impact
numbers, pass --runner-cmd with any agent CLI; BYO-key multi-model runs are
on the roadmap. Assertions are deterministic substring checks — LLM-judge
grading comes later and will be reported separately, never blended.
"""
from __future__ import annotations

import json
import statistics
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .skillfile import Skill


@dataclass
class Scenario:
    name: str
    prompt: str
    assertions: list[str]  # substrings the output must contain


def load_scenarios(path: str | Path) -> list[Scenario]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [Scenario(s["name"], s["prompt"], list(s.get("assertions", [])))
            for s in data]


def fake_runner(prompt: str, skill_text: str | None) -> str:
    return (skill_text or "") + "\n" + prompt


def command_runner(template: str):
    def run(prompt: str, skill_text: str | None) -> str:
        cmd = template.replace("{prompt}", prompt).replace(
            "{skill}", skill_text or "")
        out = subprocess.run(cmd, shell=True, capture_output=True,
                             text=True, timeout=300)
        return out.stdout
    return run


def grade(output: str, assertions: list[str]) -> float:
    if not assertions:
        return 1.0
    return sum(a.lower() in output.lower() for a in assertions) / len(assertions)


def run_eval(skill: Skill, scenarios: list[Scenario], runner=fake_runner,
             repeats: int = 1) -> dict:
    rows = []
    for sc in scenarios:
        base, withs = [], []
        for _ in range(max(1, repeats)):
            base.append(grade(runner(sc.prompt, None), sc.assertions))
            withs.append(grade(runner(sc.prompt, skill.body), sc.assertions))
        rows.append({
            "scenario": sc.name,
            "without_skill": statistics.mean(base),
            "with_skill": statistics.mean(withs),
            "delta": statistics.mean(withs) - statistics.mean(base),
            "pass_k_with": all(v == 1.0 for v in withs),
        })
    n = len(rows) or 1
    return {
        "skill": skill.name, "scenarios": rows,
        "mean_without": sum(r["without_skill"] for r in rows) / n,
        "mean_with": sum(r["with_skill"] for r in rows) / n,
        "mean_delta": sum(r["delta"] for r in rows) / n,
        "note": "deterministic assertion grading; fake runner = pipeline check, not impact proof",
    }
