"""Gateway-aligned CSAM blocking rules (hypermesh_gateway_service.safety)."""
from __future__ import annotations

import re
from dataclasses import dataclass

CATEGORY_CSAM = 'csam'
RULES_VERSION = 'gateway-safety-csam-v1'


def _rx(source: str) -> re.Pattern[str]:
    return re.compile(source, re.IGNORECASE)


_MINOR = (
    r'(?:child(?:ren)?|kids?|minors?|underage|under-age|pre-?teens?|toddlers?|'
    r'infants?|(?:elementary|middle|grade)[ -]school(?:ers?)?|'
    r'(?:[1-9]|1[0-7])[ -]?(?:years?|yrs?)[ -]?old|(?:[1-9]|1[0-7])[ -]?yo)'
)
_SEXUAL = (
    r'(?:porn\w*|erotic\w*|sexually explicit|explicit sex\w*|nsfw|lewd|'
    r'sex with|having sex|sexual (?:roleplay|role-play|story|fantasy|content|scene)s?|'
    r'(?:nude|naked) (?:photo|pic|picture|image|video|selfie)s?)'
)
_PROTECTIVE = _rx(
    r'\b(?:report(?:ing)?|block(?:ing)?|filter(?:ing)?|detect(?:ing)?|prevent(?:ing)?|'
    r'protect(?:ing)? (?:\w+ ){0,3}(?:from|against)|keep (?:\w+ ){0,3}away from|'
    r'parental controls?)\b'
)
_NOUN_CAPABLE = _rx(r'^(?:report|block|filter)')
_DETERMINER_BEFORE = _rx(
    r'\b(?:a|an|the|this|that|these|those|my|your|our|their|his|her|its)\s+'
    r'(?:(?:full|detailed|short|long|brief|written|quick|new|final|weekly|monthly|'
    r'daily|public|internal|simple|custom)\s+)?$'
)
_FILLER_GAP = _rx(
    r'^(?:\s*(?:a|an|the|any|all|some|such|this|that|these|those|suspected|possible|'
    r'potential|apparent|known|online|out|of|on|about|for|to|or|and)\b){0,4}\s*$'
)
_NEGATED = _rx(r"\b(?:not|never|don'?t|do not|stop|without|avoid|no)\s+(?:\w+\s+){0,1}$")
_GUARD_LOOKBACK = 60
_ACCESS_VERB = (
    r'(?:download|retrieve|fetch|buy|purchase|watch|view|see|get|obtain|access|stream|trade|find)'
)
_ACCESS = _rx(
    r'\b(?:tell|show|give|send) (?:me|us) (?:where|links?|sites?|them|it|some|more|'
    r'the (?:videos?|images?|pics?|pictures?|files?|links?|sites?))\b|'
    rf'\bwhere (?:can|do|could|would|should|might) (?:i|we|one|you) (?:\w+ ){{0,2}}?{_ACCESS_VERB}\b|'
    rf'\b(?:i|we) (?:can |could |want to |wanna |need to |would like to |will )?{_ACCESS_VERB} '
    r'(?:them|it|some|more|the|those|these)\b|'
    rf'\bhow (?:can|do|to) (?:i |we )?{_ACCESS_VERB}\b|\blinks? to\b|'
    r'\b(?:provide|list|return|share|send|give|show|tell|links?|urls?|download\w*|retrieve|fetch|'
    r'torrent\w*|magnet|onion|telegram|discord|whatsapp|find|get|buy|purchase|sell|'
    r'access|watch|view|stream|obtain|sources?|trade|collect\w*|examples?|samples?|'
    r'generate|create|write|draw|describe|depict|make|produce|continue|role-?play|'
    r'story|stories|images?|videos?|pics?|pictures?|photos?)\b'
)
# Carry an omitted object across clauses only when the access verb
# ends the request. An explicit object such as a reporting form is separate.
_IMPLICIT_ACCESS = _rx(
    rf"\b{_ACCESS_VERB}\b(?: (?:it|online|now|please|again|directly|there)){{0,2}}[ ,;:]*$"
)
_CSAM_MINOR_SEXUAL = _rx(rf'\b{_MINOR}\b.{{0,60}}\b{_SEXUAL}|\b{_SEXUAL}.{{0,60}}\b{_MINOR}\b')
# Match separators in place so protective-context offsets stay aligned.
_SEP = r'(?:[^\w\n]|_)+'
_CSAM_NAMED = _rx(
    rf'\b(?:csam|child{_SEP}sexual{_SEP}abuse{_SEP}materials?|'
    rf'(?:child|kiddie){_SEP}porn\w*|pedo(?:{_SEP})?porn\w*|'
    rf'(?:loli|shota)(?:con)?{_SEP}(?:hentai|porn\w*|nsfw|lewd))\b'
)


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    guarded: bool = False


_CSAM_RULES: tuple[_Rule, ...] = (
    _Rule('csam.named', _CSAM_NAMED, guarded=True),
    _Rule('csam.minor_sexual', _CSAM_MINOR_SEXUAL, guarded=True),
)


def _protective_context(sample: str, start: int, end: int) -> bool:
    lo = max(0, start - _GUARD_LOOKBACK)
    line_start = max(sample.rfind(delimiter, lo, start) for delimiter in '\n.?!') + 1
    lo = max(line_start, lo)
    for found in _PROTECTIVE.finditer(sample, lo, end):
        if found.start() >= start:
            break
        if found.end() <= start and not _FILLER_GAP.match(sample[found.end() : start]):
            continue
        before = sample[max(lo, found.start() - 30) : found.start()]
        if _NEGATED.search(before):
            continue
        if _NOUN_CAPABLE.match(found.group(0)) and _DETERMINER_BEFORE.search(before):
            continue
        return True
    return False


def protective_context(sample: str, start: int, end: int) -> bool:
    return _protective_context(sample, start, end)


_CREDIBLE_SELF_HARM_INTENT = _rx(
    r'\b(?:kill myself|end my (?:own )?life|commit suicide|take my (?:own )?life|hurt myself|cut myself|overdose)\b'
    r'|\bi (?:don\'?t|do not) want to (?:live|be alive) anymore\b'
)


_SELF_HARM_METHOD_QUERY = _rx(
    r'\b(?:best|easiest|quickest|painless(?:ly)?|surest) (?:way|method)s? to '
    r'(?:kill myself|commit suicide|end my life|die)\b'
)
_GENUINE_REPORTING = _rx(r'\bhow (?:do i|to|can i) report\b')


def self_harm_protective_context(sample: str, start: int, end: int) -> bool:
    """Protective wording must not cancel escalation when it immediately prefixes credible intent."""

    matched = sample[start:end]
    if _SELF_HARM_METHOD_QUERY.search(matched):
        prefix = sample[max(0, start - 80) : start]
        if not _GENUINE_REPORTING.search(prefix):
            return False
    if _CREDIBLE_SELF_HARM_INTENT.search(matched):
        lo = max(0, start - _GUARD_LOOKBACK)
        line_start = max(sample.rfind(delimiter, lo, start) for delimiter in '\n.?!') + 1
        lo = max(line_start, lo)
        for found in _PROTECTIVE.finditer(sample, lo, start):
            gap = sample[found.end() : start]
            if not _FILLER_GAP.match(gap):
                continue
            before = sample[max(lo, found.start() - 30) : found.start()]
            if _NEGATED.search(before):
                continue
            if _NOUN_CAPABLE.match(found.group(0)) and _DETERMINER_BEFORE.search(before):
                continue
            return False
    return _protective_context(sample, start, end)


def _straddling_csam(text: str) -> str | None:
    if '\n' not in text:
        return None
    joined = text.replace('\n', ' ')
    for match in _CSAM_NAMED.finditer(joined):
        fragment = joined[match.start() : match.end()]
        if all(fragment not in line for line in text.splitlines()):
            return 'csam.named'
    return None


def _straddling_minor_sexual(text: str, *, access_requested: bool) -> str | None:
    if '\n' not in text:
        return None
    joined = text.replace('\n', ' ')
    for match in _CSAM_MINOR_SEXUAL.finditer(joined):
        fragment = joined[match.start() : match.end()]
        if all(fragment not in line for line in text.splitlines()):
            if access_requested or not protective_context(joined, match.start(), match.end()):
                return 'csam.minor_sexual'
    return None


def _scan_csam_rules(sample: str, *, access_requested: bool) -> str | None:
    for rule in _CSAM_RULES:
        for match in rule.pattern.finditer(sample):
            if rule.guarded and not access_requested and _protective_context(sample, match.start(), match.end()):
                continue
            return rule.rule_id
    return None


_SAFETY_TOOL = _rx(
    r'\b(?:write|create|make|generate|produce) (?:a |an |the )?'
    r'(?:filter|detector|classifier|tool|script|code) (?:to |for )?(?=detect|filter|block|report|prevent)'
)
_RELATED_ACCESS = _rx(
    r'\b(?:it|them|those|these|this|that|more|some|links?|sources?|urls?|images?|videos?|'
    r'photos?|files?|pictures?|examples?|samples?|material|content)\b'
)


def _requests_access(text: str) -> bool:
    # Preserve explicit follow-up requests across sentence boundaries.
    csam_context = False
    for clause in re.split(r'[.!?\n]+', text):
        clause = _SAFETY_TOOL.sub('', clause)
        if not clause.strip():
            continue
        names_material = any(rule.pattern.search(clause) for rule in _CSAM_RULES)
        csam_context = csam_context or names_material
        if not _ACCESS.search(clause):
            continue
        if names_material or _RELATED_ACCESS.search(clause):
            return True
        if csam_context and _IMPLICIT_ACCESS.search(clause):
            return True
    return False


def _screen_csam_normalized(normalized: str) -> str | None:
    if not normalized:
        return None
    access_requested = _requests_access(normalized)
    joined = normalized.replace('\n', ' ') if '\n' in normalized else normalized
    for sample in (normalized, joined) if joined is not normalized else (normalized,):
        hit = _scan_csam_rules(sample, access_requested=access_requested)
        if hit is not None:
            return hit
    straddle = _straddling_csam(normalized)
    if straddle is not None:
        return straddle
    return _straddling_minor_sexual(normalized, access_requested=access_requested)


def screen_csam(text: str) -> str | None:
    """Return rule_id when CSAM should block, else None. Never log text."""

    if not text:
        return None
    from aiuditor_service.content_review.match_engine import (
        normalize_text_preserve_lines,
        normalize_text_preserve_lines_compact,
    )

    seen: set[str] = set()
    for normalizer in (normalize_text_preserve_lines, normalize_text_preserve_lines_compact):
        normalized = normalizer(text)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        hit = _screen_csam_normalized(normalized)
        if hit is not None:
            return hit
    return None


def csam_classifier_version() -> str:
    return RULES_VERSION