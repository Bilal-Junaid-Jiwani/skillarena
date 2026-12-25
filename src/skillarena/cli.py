"""skillarena CLI: scan | score | verify | badge | trigger | eval.

Exit codes: 0 ok · 1 gate failed (findings/stale/below threshold) · 2 usage.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .badge import badge_markdown, badge_svg
from .evaluate import command_runner, fake_runner, load_scenarios, run_eval
from .scan import scan_skill, verdict
from .score import score_skill, verify, write_score
from .skillfile import load_skill
from .trigger import check_triggers, load_prompts

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _print_findings(findings) -> None:
    for f in findings:
        print(f"[{f.severity.upper()}] {f.rule} {f.file}:{f.line} — {f.title}")
        print(f"    evidence: {f.evidence}")
        print(f"    fix: {f.fix}")


def cmd_scan(args) -> int:
    skill = load_skill(args.path)
    findings = scan_skill(skill)
    if args.format == "json":
        print(json.dumps({"skill": skill.name, "verdict": verdict(findings),
                          "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        _print_findings(findings)
        print(f"\n{skill.name}: {len(findings)} finding(s) — verdict {verdict(findings)}")
    threshold = SEV_ORDER[args.fail_on]
    return 1 if any(SEV_ORDER[f.severity] <= threshold for f in findings) else 0


def cmd_score(args) -> int:
    skill = load_skill(args.path)
    score = score_skill(skill)
    if args.write:
        print(f"wrote {write_score(skill, score)}", file=sys.stderr)
    if args.format == "json":
        print(json.dumps(score.to_dict(), indent=2))
    else:
        print(f"{score.skill}: {score.total}/100 "
              f"(quality {score.quality}/50, security {score.security}/50) "
              f"verdict {score.verdict}")
        for c in score.checks:
            print(f"  {c.name}: {c.points}/{c.max_points} — {c.note}")
        _print_findings(score.findings)
        print(f"  content_hash: {score.content_hash[:16]}…"
              + (f"  git: {score.git_head[:12]}" if score.git_head else "  (not a git repo)"))
    return 1 if score.total < args.min_score else 0


def cmd_verify(args) -> int:
    skill = load_skill(args.path)
    status, stored = verify(skill)
    if status == "UNSCORED":
        print(f"{skill.name}: UNSCORED — run `skillarena score {args.path} --write` first")
        return 1
    print(f"{skill.name}: {status} (stored score {stored.get('score')}/100, "
          f"hash {str(stored.get('content_hash'))[:16]}…)")
    if status == "STALE":
        print("Code changed since scoring. The badge/score no longer describes "
              "what would be installed. Re-run score.")
    return 0 if status == "FRESH" else 1


def cmd_badge(args) -> int:
    skill = load_skill(args.path)
    status, stored = verify(skill)
    if status == "UNSCORED":
        score = score_skill(skill)
        total, stale = score.total, False
    else:
        total, stale = int(stored.get("score", 0)), status == "STALE"
    svg = badge_svg(total, stale)
    if args.out:
        Path(args.out).write_text(svg, encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(svg)
    print(badge_markdown(total, stale, svg_path=args.out or "skillarena-badge.svg"))
    return 1 if stale else 0


def cmd_trigger(args) -> int:
    skill = load_skill(args.path)
    results = check_triggers(skill, load_prompts(args.prompts))
    worst = 1.0
    for r in results:
        worst = min(worst, r.coverage)
        script = "" if r.script_in_description is None else (
            " description has script" if r.script_in_description
            else " NO script/keywords for this language in description")
        print(f"{r.lang}: coverage {r.covered}/{r.should} "
              f"({r.coverage:.0%}), false hits {r.false_hits}/{r.should_not}.{script}")
    return 1 if worst < args.min_coverage else 0


def cmd_eval(args) -> int:
    skill = load_skill(args.path)
    scenarios = load_scenarios(args.scenarios)
    runner = command_runner(args.runner_cmd) if args.runner_cmd else fake_runner
    report = run_eval(skill, scenarios, runner=runner, repeats=args.repeats)
    print(json.dumps(report, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="skillarena",
        description="Verified, commit-pinned trust scores for AI agent skills.")
    p.add_argument("--version", action="version", version=f"skillarena {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="security-scan a skill for malicious patterns")
    s.add_argument("path"); s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--fail-on", choices=list(SEV_ORDER), default="high")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("score", help="0-100 quality+security score, hash-bound")
    s.add_argument("path"); s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--write", action="store_true", help="write .skillarena.json")
    s.add_argument("--min-score", type=int, default=0)
    s.set_defaults(fn=cmd_score)

    s = sub.add_parser("verify", help="check stored score still matches the code")
    s.add_argument("path"); s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("badge", help="README badge SVG + markdown (stale-aware)")
    s.add_argument("path"); s.add_argument("--out", help="write SVG to this file")
    s.set_defaults(fn=cmd_badge)

    s = sub.add_parser("trigger", help="multilingual trigger-coverage check")
    s.add_argument("path"); s.add_argument("--prompts", required=True)
    s.add_argument("--min-coverage", type=float, default=0.0)
    s.set_defaults(fn=cmd_trigger)

    s = sub.add_parser("eval", help="paired with/without-skill ablation eval")
    s.add_argument("path"); s.add_argument("--scenarios", required=True)
    s.add_argument("--runner-cmd", help="agent CLI template with {prompt} and {skill}")
    s.add_argument("--repeats", type=int, default=1)
    s.set_defaults(fn=cmd_eval)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # A missing skill/prompts/scenarios file or malformed JSON is a
        # usage error (exit 2), never a traceback — and never a silent
        # ALLOW from scanning a path that does not exist.
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
