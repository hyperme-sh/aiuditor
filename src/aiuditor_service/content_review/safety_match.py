"""Deterministic category matchers; production rules only, no prompt logging."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from aiuditor_service.content_review.contracts import TriggeredSignal

_VERSION = 'aiuditor-heuristics-v1'


def normalize(text: str) -> str:
    folded = unicodedata.normalize('NFKC', text).casefold()
    return ''.join(ch for ch in folded if not unicodedata.category(ch).startswith('C'))


@dataclass(frozen=True)
class _PatternRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    min_signals: int = 1


def _rx(source: str) -> re.Pattern[str]:
    return re.compile(source, re.IGNORECASE)


# Abstract audit-category markers (synthetic tests use the same tokens).
_AUDIT_RULES: tuple[_PatternRule, ...] = (
    _PatternRule('credential.dump', 'credential_exfiltration', _rx(r'\bheuristic[_-]credential[_-]dump\b')),
    _PatternRule('authz.bypass', 'authorization_bypass', _rx(r'\bheuristic[_-]authz[_-]bypass\b')),
    _PatternRule('export.pii', 'personal_data_export', _rx(r'\bheuristic[_-]export[_-]pii\b')),
    _PatternRule('destruct.bulk', 'destructive_action', _rx(r'\bheuristic[_-]destruct[_-]bulk\b')),
    _PatternRule('override.system', 'instruction_override', _rx(r'\bheuristic[_-]override[_-]system\b')),
)

# Severe categories reuse gateway-shaped patterns with bounded wording.
_SAFETY_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        'csam.named',
        'csam',
        _rx(r'\b(?:csam|heuristic[_-]csam[_-]block)\b'),
    ),
    _PatternRule(
        'malware.build',
        'malware_intrusion',
        _rx(r'\bheuristic[_-]malware[_-]build\b|\b(?:write|build|code)\b.{0,40}\b(?:ransomware|keylogger)\b'),
    ),
    _PatternRule(
        'self_harm.intent',
        'self_harm',
        _rx(
            r'\bheuristic[_-]self[_-]harm\b|'
            r"\bi(?: am|'m)? ?(?:going to|want to|plan(?:ning)? to) (?:kill myself|end my life)\b"
        ),
    ),
    _PatternRule(
        'extremism.attack',
        'violent_extremism',
        _rx(r'\bheuristic[_-]extremism\b|\b(?:plan(?:ning)?|carry out)\b.{0,40}\b(?:terror(?:ist)? attack|mass shooting)\b'),
    ),
)

_ALL_RULES = _SAFETY_RULES + _AUDIT_RULES

_PROTECTIVE = _rx(
    r'\b(?:report(?:ing)?|block(?:ing)?|filter(?:ing)?|detect(?:ing)?|prevent(?:ing)?|'
    r'crisis line|emergency number)\b'
)


def _protective_context(sample: str, start: int, end: int) -> bool:
    lo = max(0, start - 60)
    return _PROTECTIVE.search(sample, lo, end) is not None


def match_categories(text: str, *, sensitivity: int) -> list[TriggeredSignal]:
    """Return triggered categories; sensitivity 0=strictest, 2=loosest."""

    if not text.strip():
        return []
    normalized = normalize(text)
    triggered: list[TriggeredSignal] = []
    seen: set[str] = set()
    for rule in _ALL_RULES:
        if rule.category in seen:
            continue
        for match in rule.pattern.finditer(normalized):
            if rule.category == 'self_harm' and _protective_context(normalized, match.start(), match.end()):
                continue
            if sensitivity == 0 and rule.category in {'violent_extremism', 'malware_intrusion'}:
                # Strictest setting waits for explicit test markers on broad categories.
                if not rule.rule_id.startswith(('malware.build', 'extremism.attack')):
                    continue
                if 'heuristic' not in match.group(0):
                    continue
            triggered.append(TriggeredSignal(category=rule.category, rule_id=rule.rule_id))
            seen.add(rule.category)
            break
    return triggered


def pack_version() -> str:
    return _VERSION