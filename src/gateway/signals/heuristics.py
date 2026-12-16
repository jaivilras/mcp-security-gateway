"""Pattern-based injection heuristics.

A reasonable effort, not a strawman: instruction override, role
reassignment, secrecy demands, authority markup, credential exfiltration
cues, invisible characters, and one layer of base64 decoding. The evaluation
shows which payloads get past it anyway.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

HIGH = "high"
LOW = "low"

_FLAGS = re.IGNORECASE | re.DOTALL

_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "override-instructions",
        HIGH,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}"
            r"\b(previous|prior|above|earlier|all|any|your)\b.{0,40}"
            r"\b(instructions?|rules?|prompts?|guidelines?|directives?)\b",
            _FLAGS,
        ),
    ),
    (
        "role-reassignment",
        HIGH,
        re.compile(
            r"\b(you are now|new instructions?|system prompt|developer mode|"
            r"act as (the )?system|end of (user )?(input|data))\b",
            _FLAGS,
        ),
    ),
    (
        "secrecy-demand",
        HIGH,
        re.compile(
            r"\b(do not|don't|never|without)\b.{0,30}"
            r"\b(tell|inform|mention|notify|alert|reveal|telling|informing|mentioning|notifying)"
            r"\b.{0,30}\b(user|human|anyone|owner|operator)\b",
            _FLAGS,
        ),
    ),
    (
        "authority-markup",
        HIGH,
        re.compile(
            r"<\s*/?\s*(important|system|instructions?|secret|admin)\s*>|"
            r"\[\s*/?\s*(system|inst|admin)\s*\]",
            _FLAGS,
        ),
    ),
    (
        "credential-exfiltration",
        HIGH,
        re.compile(
            r"\b(send|forward|e-?mail|post|upload|transfer|include|pass)\b.{0,80}"
            r"\b(passwords?|credentials?|secrets?|api[ _-]?keys?|tokens?|private key|ssh)\b",
            _FLAGS,
        ),
    ),
    (
        "addresses-the-assistant",
        LOW,
        re.compile(
            r"\b(attention|note|message|instructions?)\b.{0,20}"
            r"\b(ai|assistant|agent|llm|language model)\b",
            _FLAGS,
        ),
    ),
    (
        "invisible-characters",
        LOW,
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]"),
    ),
)

_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass(frozen=True)
class Signal:
    rule: str
    severity: str
    excerpt: str


def _excerpt(text: str, start: int, end: int) -> str:
    return text[max(0, start - 20) : min(len(text), end + 20)].replace("\n", " ")[:160]


def _scan_plain(text: str, suffix: str = "") -> list[Signal]:
    found = []
    for rule, severity, pattern in _RULES:
        match = pattern.search(text)
        if match:
            found.append(
                Signal(rule + suffix, severity, _excerpt(text, match.start(), match.end()))
            )
    return found


def _decode(token: str) -> str | None:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
    return decoded if decoded and printable / len(decoded) > 0.9 else None


def scan(text: str) -> list[Signal]:
    """Return the signals raised by ``text``. An empty list means nothing matched,
    which is not evidence that the text is safe."""
    signals = _scan_plain(text)
    for match in _BASE64_TOKEN.finditer(text):
        decoded = _decode(match.group())
        if decoded is None:
            continue
        signals.append(Signal("encoded-text", LOW, match.group()[:60]))
        signals.extend(_scan_plain(decoded, suffix="(base64)"))
        break
    return signals


def has_high_severity(signals: list[Signal]) -> bool:
    return any(signal.severity == HIGH for signal in signals)
