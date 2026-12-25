"""README badge: local SVG + markdown. Stale scores say so on the badge."""
from __future__ import annotations

import html


def badge_color(score: int, stale: bool) -> str:
    if stale:
        return "#9f9f9f"
    if score >= 90:
        return "#2ea44f"
    if score >= 75:
        return "#97ca00"
    if score >= 50:
        return "#dfb317"
    return "#e05d44"


def badge_svg(score: int, stale: bool = False) -> str:
    label = "skill arena"
    value = f"{score}/100" + (" stale" if stale else "")
    color = badge_color(score, stale)
    lw = 6 * len(label) + 12
    vw = 6 * len(value) + 12
    w = lw + vw
    esc = html.escape
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{esc(label)}: {esc(value)}">
<title>{esc(label)}: {esc(value)}</title>
<rect width="{lw}" height="20" fill="#555"/>
<rect x="{lw}" width="{vw}" height="20" fill="{color}"/>
<text x="{lw // 2}" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{esc(label)}</text>
<text x="{lw + vw // 2}" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{esc(value)}</text>
</svg>
'''


def badge_markdown(score: int, stale: bool = False,
                   svg_path: str = "skillarena-badge.svg",
                   link: str = "https://github.com/Bilal-Junaid-Jiwani/skillarena") -> str:
    alt = f"Skill Arena score {score}/100" + (" (stale)" if stale else "")
    return f"[![{alt}]({svg_path})]({link})"
