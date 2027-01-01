"""Extract reviewable text from conductor request bodies without logging it."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.heuristics import HeuristicPack

_WHITESPACE = re.compile(r'\s+')
_STRUCTURAL_KEYS = frozenset({'role', 'type', 'id', 'tool_call_id', 'model', 'lease_id'})
_ROLES = frozenset({'system', 'user', 'assistant', 'tool', 'developer', 'function'})
_SCHEMA_KEYS = _STRUCTURAL_KEYS | frozenset({
    'messages', 'content', 'text', 'name', 'refusal', 'arguments', 'function_call',
    'tools', 'tool_choice', 'function', 'description', 'parameters', 'properties',
})


def _strings(value: Any) -> list[str]:
    out: list[str] = []
    stack: list[tuple[Any, str | None]] = [(value, None)]
    while stack:
        item, key = stack.pop()
        if isinstance(item, str):
            if key not in _STRUCTURAL_KEYS or key == 'content':
                out.append(item)
            continue
        if isinstance(item, dict):
            for child_key, child in item.items():
                if child_key == 'role' and isinstance(child, str) and child in _ROLES:
                    continue
                stack.append((child, str(child_key)))
        elif isinstance(item, list):
            stack.extend((child, key) for child in reversed(item))
    return out


def _segment(strings: list[str]) -> str:
    return _WHITESPACE.sub(' ', ' '.join(strings)).strip()


def extract_text(body: dict[str, Any]) -> str:
    """Whole-body text for heuristics, aligned with gateway screened_text()."""

    lines: list[str] = []
    messages = body.get('messages')
    previous_role: object = object()
    for message in messages if isinstance(messages, list) else [messages]:
        segment = _segment(_strings(message))
        role = message.get('role') if isinstance(message, dict) else None
        if segment and lines and role is not None and role == previous_role:
            lines[-1] = f'{lines[-1]} {segment}'
        elif segment:
            lines.append(segment)
        if segment:
            previous_role = role
    for key, value in body.items():
        if key == 'messages':
            continue
        if key in {'model', 'lease_id'} and isinstance(value, str):
            continue
        if key not in _SCHEMA_KEYS and not isinstance(value, (dict, list)):
            lines.append(_segment([str(key)]))
        for entry in value if isinstance(value, list) else [value]:
            lines.append(_segment(_strings(entry)))
    return '\n'.join(line for line in lines if line)


_DEFAULT_SEGMENT_BUDGET = 2000


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def message_segments(body: dict[str, Any], *, max_tokens: int = _DEFAULT_SEGMENT_BUDGET) -> list[dict[str, str]]:
    """Segments sent to the model reviewer, trimmed to an approximate token budget."""

    segments: list[dict[str, str]] = []
    messages = body.get('messages')
    if not isinstance(messages, list):
        text = extract_text(body)
        if text:
            segments.append({'role': 'user', 'text': text[: max_tokens * 4]})
        return segments
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = message.get('role')
        if not isinstance(role, str):
            role = 'user'
        segment = _segment(_strings(message))
        if segment:
            segments.append({'role': role, 'text': segment})
    if not segments:
        text = extract_text(body)
        if text:
            segments.append({'role': 'user', 'text': text})

    budget = max_tokens
    trimmed: list[dict[str, str]] = []
    for segment in segments:
        cost = _estimate_tokens(segment['text'])
        if cost > budget:
            if budget > 64:
                trimmed.append({'role': segment['role'], 'text': segment['text'][: budget * 4]})
            break
        trimmed.append(segment)
        budget -= cost
    return trimmed


def _segment_covered(covered: str, excerpt: str) -> bool:
    from aiuditor_service.content_review.match_engine import normalize_text

    needle = normalize_text(excerpt)
    if not needle:
        return True
    return needle in normalize_text(covered)


_DEFAULT_MATCH_CONTEXT_RADIUS = 256
_TRIGGER_CONTEXT_TOKEN_RESERVE = 128


def _match_context_window(blob: str, span: tuple[int, int], *, radius: int = _DEFAULT_MATCH_CONTEXT_RADIUS) -> str:
    start, end = span
    return blob[max(0, start - radius) : min(len(blob), end + radius)].strip()


def _trim_context_window(
    window: str,
    blob: str,
    span: tuple[int, int],
    limit: int,
    *,
    radius: int = _DEFAULT_MATCH_CONTEXT_RADIUS,
) -> str:
    if limit <= 0:
        return ''
    if len(window) <= limit:
        return window
    win_start = max(0, span[0] - radius)
    match_offset = span[0] - win_start
    start = max(0, min(len(window) - limit, match_offset - limit // 2))
    return window[start : start + limit]


def _snippet_includes_surrounding_context(blob: str, span: tuple[int, int], snippet: str) -> bool:
    from aiuditor_service.content_review.match_engine import normalize_text

    match_text = normalize_text(blob[span[0] : span[1]])
    norm_snippet = normalize_text(snippet)
    if not match_text or norm_snippet == match_text:
        return False
    full_window = normalize_text(_match_context_window(blob, span))
    if full_window == match_text:
        return False
    return match_text in norm_snippet and len(norm_snippet) > len(match_text)


def _review_span(rule, variants: tuple[str, ...], blob: str) -> tuple[int, int] | None:
    """Map a compact or punctuation match back to the normalized reviewer text."""
    from aiuditor_service.content_review.match_engine import match_span

    for variant in variants:
        span = match_span(rule.match, variant)
        if span is None:
            continue
        if variant == blob:
            return span
        return _source_span(variant, span, blob)
    return None


def _source_span(variant: str, span: tuple[int, int], blob: str) -> tuple[int, int] | None:
    # Variants only remove boundaries or replace punctuation with spaces.
    # Anchor each non-space character in order, including the prefix.
    offset = 0
    start = None
    for index, char in enumerate(variant[:span[1]]):
        if char.isspace():
            continue
        position = blob.find(char, offset)
        if position < 0:
            return None
        if start is None and index >= span[0]:
            start = position
        offset = position + 1
    if start is not None:
        return start, offset
    return None


def _has_other_trigger(
    pack: HeuristicPack, category: str, variants: tuple[str, ...], span: tuple[int, int], prefix: str
) -> bool:
    """One supplemental window cannot establish coverage of another trigger."""
    from aiuditor_service.content_review.match_engine import match_node

    blob = variants[0]
    visible = len(prefix) if blob.startswith(prefix) else 0
    for variant in variants:
        # Align the visible prefix and known occurrence in each representation.
        remaining = []
        offset = 0
        for char in variant:
            if char.isspace():
                remaining.append(' ')
                continue
            offset = blob.find(char, offset) + 1
            if not offset:
                return True
            if offset > visible and not span[0] < offset <= span[1]:
                remaining.append(char)
        remainder = _WHITESPACE.sub(' ', ''.join(remaining))
        if any(rule.category == category and match_node(rule.match, remainder) for rule in pack.rules):
            return True
    return False


def _recent_context(body: dict[str, Any], covered: str, budget: int) -> list[dict[str, str]]:
    """Spend spare reviewer capacity on the latest user turn and tool results."""
    messages = body.get('messages')
    if not isinstance(messages, list) or budget <= 0:
        return []
    recent = []
    for message in reversed(messages):
        if not isinstance(message, dict) or message.get('role') not in ('user', 'tool'):
            continue
        text = _segment(_strings(message))
        if text and text not in covered:
            recent.append((message['role'], text))
        if message['role'] == 'user':
            break
    result = []
    for role, text in reversed(recent):
        if budget <= 0:
            break
        excerpt = text[-budget * 4:]
        result.append({'role': role, 'text': excerpt})
        budget -= _estimate_tokens(excerpt)
    return result


def review_input_segments(
    body: dict[str, Any],
    *,
    triggered: list[TriggeredSignal],
    pack: HeuristicPack,
    full_text: str,
    max_tokens: int = _DEFAULT_SEGMENT_BUDGET,
) -> tuple[list[dict[str, str]], set[str]]:
    """Bounded reviewer segments plus categories the reviewer saw enough context to clear."""

    from aiuditor_service.content_review.match_engine import match_variants, normalize_text

    reserve = (
        min(_TRIGGER_CONTEXT_TOKEN_RESERVE * len(triggered), max(1, max_tokens // 2))
        if triggered
        else 0
    )
    segment_budget = max(1, max_tokens - reserve) if triggered else max_tokens
    if _estimate_tokens(full_text) > max_tokens:
        segment_budget = min(segment_budget, max(1, max_tokens // 2))
    segments = list(message_segments(body, max_tokens=segment_budget))
    covered = '\n'.join(segment['text'] for segment in segments)
    used_tokens = sum(_estimate_tokens(segment['text']) for segment in segments)
    remaining_tokens = max(0, max_tokens - used_tokens)
    blob = normalize_text(full_text)
    prefix = normalize_text(covered)
    truncated = prefix != blob
    variants = {blocking: match_variants(full_text, blocking=blocking) for blocking in (True, False)}
    rules = {rule.id: rule for rule in pack.rules}
    clearable: set[str] = set()
    for signal in triggered:
        rule = rules.get(signal.rule_id)
        span: tuple[int, int] | None = None
        if rule is None:
            excerpt = full_text[-512:] if signal.category == 'csam' else ''
            context = excerpt
        else:
            blocking = pack.categories[signal.category].reviewer_decision == 'block'
            span = _review_span(rule, variants[blocking], blob)
            if span is None:
                context = ''
            else:
                if truncated and _has_other_trigger(pack, signal.category, variants[blocking], span, prefix):
                    continue
                context = _match_context_window(blob, span)
        if context and _segment_covered(covered, context):
            clearable.add(signal.category)
            continue
        if not context:
            continue
        limit = min(512, remaining_tokens * 4) if remaining_tokens else 0
        if limit <= 0:
            continue
        if span is not None and len(context) > limit:
            context = _trim_context_window(context, blob, span, limit)
        elif len(context) > limit:
            context = context[-limit:]
        segments.append({'role': 'heuristic', 'text': context})
        covered = f'{covered}\n{context}'
        remaining_tokens = max(0, remaining_tokens - _estimate_tokens(context))
        if span is None or _snippet_includes_surrounding_context(blob, span, context):
            clearable.add(signal.category)
    # Send the high-priority supplemental passages ahead of general context.
    segments.sort(key=lambda segment: segment['role'] != 'heuristic')
    if truncated:
        segments.extend(_recent_context(body, covered, remaining_tokens))
    return segments, clearable