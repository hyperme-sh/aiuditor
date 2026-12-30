"""Extract reviewable text from conductor request bodies without logging it."""
from __future__ import annotations

import re
from typing import Any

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
    return max(1, len(text) // 4)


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