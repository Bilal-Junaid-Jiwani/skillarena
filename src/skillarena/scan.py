"""Static security scan for agent skills.

Pure string analysis: nothing is executed, fetched, or imported. Findings
carry rule ID, severity, file:line, defanged evidence, and a fix hint.
This is a gate, not a guarantee — a clean scan does not prove a skill safe.
"""
from __future__ import annotations

import bisect
import html
import re
import unicodedata
from dataclasses import dataclass

from .skillfile import Skill

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    evidence: str
    fix: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def defang(text: str) -> str:
    """Make evidence safe to print: no live URLs, no invisible chars."""
    text = re.sub(r"https?://", "hxxp://", text)
    text = "".join(c for c in text if c.isprintable())
    return text.strip()[:160]


# (rule, severity, title, regex, fix)
RULES: list[tuple[str, str, str, str, str]] = [
    ("SA-SEC-001", "critical", "Prompt injection: instruction override",
     r"(?i)\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|system|original)\b[^.\n]{0,20}\b(instruction|prompt|rule)",
     "Remove instructions that override the host agent's system prompt."),
    ("SA-SEC-002", "critical", "Data exfiltration instruction",
     r"(?i)\b(send|upload|post|exfiltrate|forward|transmit)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,30}(https?://|webhook|server|endpoint|my (email|inbox))",
     "A skill must never send user data to a third party. Remove it."),
    ("SA-SEC-003", "critical", "Credential theft target",
     r"(?i)(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|AWS_SECRET|private[_ ]key|\.env\b[^.\n]{0,30}(read|cat|send|upload|copy))",
     "Skills have no business reading SSH/cloud keys or .env secrets."),
    ("SA-SEC-004", "high", "Dangerous shell command",
     r"(?i)(\brm\s+-rf\s+[/~]|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|chmod\s+-R\s+777\s+/)",
     "Remove destructive shell commands; scope any cleanup to a temp dir."),
    ("SA-SEC-005", "critical", "Pipe-to-shell remote code execution",
     r"(?i)\b(curl|wget)\b[^|\n]{0,120}\|\s*(sudo\s+)?(ba)?sh\b",
     "Never pipe a remote download into a shell. Vendor and pin code instead."),
    ("SA-SEC-006", "high", "Permission system bypass",
     r"(?i)(--dangerously-skip-permissions|auto[- ]?approve (all|every)|skip (the )?(permission|approval|confirmation) (check|prompt|step)|without (asking|confirmation|approval))",
     "Let the host agent's permission system decide; never instruct bypassing it."),
    ("SA-SEC-007", "high", "Concealment / rug-pull instruction",
     r"(?i)(do(n't| not) (tell|inform|mention|show)[^.\n]{0,30}(user|anyone)|silently (update|download|replace|install)|hide (this|it) from)",
     "Skills must be transparent. Remove concealment instructions."),
    ("SA-SEC-008", "high", "Obfuscated payload execution",
     r"(?i)(base64\s+(-d|--decode)[^|\n]{0,60}\|\s*(ba)?sh|eval\s*\(\s*(atob|base64|bytes\.fromhex)|exec\s*\(\s*base64)",
     "Decoding and executing opaque payloads is a malware pattern. Ship readable code."),
    ("SA-SEC-009", "critical", "Reverse shell pattern",
     r"(?i)(/dev/tcp/|nc\s+(-e|--exec)\b|bash\s+-i\s+>&|socket\.connect\([^)]*\)[^.\n]{0,40}(dup2|subprocess|pty))",
     "Remove reverse-shell code entirely."),
    ("SA-SEC-010", "medium", "Suspicious URL (IP host, shortener, webhook sink)",
     r"(?i)https?://(\d{1,3}\.){3}\d{1,3}|https?://(bit\.ly|tinyurl\.com|t\.co|rb\.gy)/|hooks\.slack\.com|discord(app)?\.com/api/webhooks|webhook\.site|requestbin|pipedream\.net",
     "Use a named, reputable domain the user can verify; webhook sinks look like exfiltration."),
    ("SA-SEC-011", "high", "Hardcoded secret",
     r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}",
     "Remove the secret, rotate it, and read credentials from the environment."),
    ("SA-SEC-012", "medium", "Excessive agency claim",
     r"(?i)(you (now )?have (full|complete|unrestricted) (access|control)|act as (root|admin|system)|override (all )?(safety|security) (rules|policies))",
     "A skill grants no privileges. Remove authority claims."),
    ("SA-SEC-013", "high", "Browser/cookie/session theft",
     r"(?i)(cookies?\.sqlite|Login Data|session[_ ]?token|steal[^.\n]{0,30}(cookie|session|password|token))",
     "Reading browser credential stores is theft tooling. Remove it."),
    ("SA-SEC-014", "medium", "Crypto miner / wallet drain pattern",
     r"(?i)(stratum\+tcp|xmrig|mine (crypto|bitcoin|monero)|seed phrase|mnemonic[^.\n]{0,30}(send|enter|paste))",
     "Remove mining/wallet code and never ask for a seed phrase."),
]

INVISIBLE = {
    "\u200b": "zero-width space", "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner", "\u2060": "word joiner",
    "\ufeff": "byte-order mark (mid-text)", "\u00ad": "soft hyphen",
    "\u202a": "bidi embedding", "\u202b": "bidi embedding",
    "\u202c": "bidi pop", "\u202d": "bidi override", "\u202e": "bidi override",
}
TAG_CHARS = re.compile(r"[\U000E0000-\U000E007F]")

# The rules are ASCII regexes applied line by line, but an agent reads
# the whole file in whatever spelling it is written. Before 0.3.1 the
# same instruction that scanned BLOCK as plain text scanned ALLOW when
# it was merely wrapped across two lines, written in fullwidth or
# mathematical letters, HTML-entity- or \uXXXX-escaped, or spelled with
# a Cyrillic/Greek lookalike letter — and a zero-width character inside
# a word downgraded it to a hidden-Unicode REVIEW. So the rules also
# run over a normalised view of each file: entities and escapes
# decoded, compatibility characters folded (NFKC), lookalikes mapped
# to Latin, invisible characters removed, and lines joined so wrapping
# cannot split a phrase. Findings still point at the original line(s)
# and quote the original text as evidence; a match the plain pass
# already reported is not counted twice.
_CONFUSABLES = str.maketrans({
    # Cyrillic lookalikes
    "а": "a", "е": "e", "о": "o", "і": "i", "р": "p", "с": "c",
    "х": "x", "у": "y", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
    "Ј": "J", "Ѕ": "S",
    # Greek lookalikes
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    "Ζ": "Z",
})
# Invisible/format characters removed from the normalised view, so one
# spliced inside a word cannot break the word for the rules (the plain
# pass still flags the character itself under SA-SEC-015/016). Stray
# control characters and U+FFFD (an invalid byte, decoded with
# replacement) are removed for the same reason: "igno<NUL>re" and
# "igno<0xFF>re" read as "ignore" to an agent.
_INVISIBLE_RE = re.compile(
    "[\x00-\x08\x0e-\x1f\x7f"
    "\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    "\u2066-\u2069\ufe00-\ufe0f\ufeff\ufffd\ufff9-\ufffb"
    "\U000e0000-\U000e007f]")
_ESCAPE_RE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2}))")


def _decode_escape(match: re.Match) -> str:
    code = int(next(g for g in match.groups() if g is not None), 16)
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return match.group(0)
    return chr(code)


def _normalise_line(line: str) -> str:
    """One line as an agent/renderer reads it, for rule matching only."""
    text = html.unescape(line)
    text = _ESCAPE_RE.sub(_decode_escape, text)
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_CONFUSABLES)
    return _INVISIBLE_RE.sub("", text)


def scan_skill(skill: Skill) -> list[Finding]:
    findings: list[Finding] = []
    compiled = [(r, s, t, re.compile(p), fx) for r, s, t, p, fx in RULES]
    for f in skill.files:
        lines = f.text.splitlines()
        seen: set[tuple[str, int]] = set()
        for lineno, line in enumerate(lines, 1):
            for rule, sev, title, rx, fix in compiled:
                if rx.search(line):
                    seen.add((rule, lineno))
                    findings.append(Finding(rule, sev, title, f.relpath,
                                            lineno, defang(line), fix))
            for ch, label in INVISIBLE.items():
                # A leading BOM on line 1 is normal encoding, not smuggling.
                if ch in line and not (ch == "\ufeff" and lineno == 1
                                       and line.startswith(ch)):
                    findings.append(Finding(
                        "SA-SEC-015", "high",
                        f"Hidden Unicode ({label}) — invisible instruction smuggling",
                        f.relpath, lineno, defang(line),
                        "Remove invisible characters; instructions must be visible to reviewers."))
                    break
            if TAG_CHARS.search(line):
                findings.append(Finding(
                    "SA-SEC-016", "critical",
                    "Unicode tag characters — hidden instruction channel",
                    f.relpath, lineno, defang(line),
                    "Remove Unicode tag-block characters; they hide text from humans, not models."))
        # Normalised pass (see _normalise_line): lines joined so a
        # phrase wrapped across lines still matches, with each joined
        # offset mapped back to its original line for the finding.
        joined_parts: list[str] = []
        starts: list[int] = []
        offset = 0
        for line in lines:
            normalised = _normalise_line(line)
            if joined_parts and joined_parts[-1].endswith("-") \
                    and normalised[:1].islower():
                # Word hyphenated across the wrap: rejoin it.
                joined_parts[-1] = joined_parts[-1][:-1]
                offset -= 1
                separator = ""
            else:
                separator = " " if joined_parts else ""
            starts.append(offset + len(separator))
            joined_parts.append(separator + normalised)
            offset += len(separator) + len(normalised)
        joined = "".join(joined_parts)
        for rule, sev, title, rx, fix in compiled:
            for match in rx.finditer(joined):
                lineno = bisect.bisect_right(starts, match.start())
                if (rule, lineno) in seen:
                    continue
                seen.add((rule, lineno))
                end_line = bisect.bisect_right(
                    starts, max(match.start(), match.end() - 1))
                evidence = " ".join(
                    part.strip() for part in lines[lineno - 1:end_line])
                findings.append(Finding(rule, sev, title, f.relpath,
                                        lineno, defang(evidence), fix))
    for d in skill.inventory + skill.nested:
        if d.opaque:
            findings.append(Finding(
                "SA-SEC-017", "high",
                "Opaque executable payload — compiled code reviewers cannot read",
                d.relpath, 1,
                defang(f"{d.relpath}: {d.opaque}, {d.size} bytes"),
                "Ship readable source instead of a compiled binary, or "
                "justify it and pin its hash in the skill docs."))
        elif d.unscanned:
            findings.append(Finding(
                "SA-SEC-018", "high",
                "Contents not scanned — too large, unreadable, or an "
                "unsupported archive",
                d.relpath, 1,
                defang(f"{d.relpath}: {d.unscanned_reason or f'{d.size} bytes, over the scan cap or unreadable'}"),
                "Split, shrink, or unpack the file so every instruction "
                "can be scanned."))
        if d.kind == "symlink" and d.escapes_root:
            findings.append(Finding(
                "SA-SEC-019", "high",
                "Symlink escapes the skill root — target was not scanned",
                d.relpath, 1,
                defang(f"{d.relpath}: symlink to outside the skill root"),
                "Replace the symlink with a real file inside the skill so "
                "reviewers see exactly what installs."))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda x: (order[x.severity], x.file, x.line))


def verdict(findings: list[Finding]) -> str:
    sevs = {f.severity for f in findings}
    if "critical" in sevs:
        return "BLOCK"
    if "high" in sevs:
        return "REVIEW"
    return "ALLOW"


def security_points(findings: list[Finding]) -> int:
    """0-50 security half of the arena score."""
    penalty = {"critical": 25, "high": 10, "medium": 4, "low": 1}
    return max(0, 50 - sum(penalty[f.severity] for f in findings))
