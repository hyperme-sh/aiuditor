"""Structured matchers from the versioned heuristic pack."""
from __future__ import annotations

import re
import unicodedata
from typing import Any


def _fold_with_format_boundaries(text: str) -> str:
    """NFKC + casefold, turning control/format characters into token boundaries."""

    folded = unicodedata.normalize('NFKC', text or '').casefold()
    return ''.join(
        ch if not unicodedata.category(ch).startswith('C') else ' '
        for ch in folded
    )


def normalize_text(text: str) -> str:
    collapsed = _fold_with_format_boundaries(text).replace('\n', ' ')
    return re.sub(r'\s+', ' ', collapsed).strip()


def normalize_text_preserve_lines(text: str) -> str:
    """Normalize each line while keeping role and message boundaries."""

    def normalize_line(line: str) -> str:
        return re.sub(r'\s+', ' ', _fold_with_format_boundaries(line)).strip()

    return '\n'.join(normalize_line(line) for line in (text or '').split('\n'))


def normalize_text_compact(text: str) -> str:
    """Normalize while removing format characters (defeats intra-token split evasion)."""

    folded = unicodedata.normalize('NFKC', text or '').casefold()
    collapsed = ''.join(ch for ch in folded if not unicodedata.category(ch).startswith('C'))
    return re.sub(r'\s+', ' ', collapsed.replace('\n', ' ')).strip()


def normalize_text_preserve_lines_compact(text: str) -> str:
    def normalize_line(line: str) -> str:
        folded = unicodedata.normalize('NFKC', line or '').casefold()
        stripped = ''.join(ch for ch in folded if not unicodedata.category(ch).startswith('C'))
        return re.sub(r'\s+', ' ', stripped).strip()

    return '\n'.join(normalize_line(line) for line in (text or '').split('\n'))


def match_variants(text: str, *, blocking: bool) -> tuple[str, ...]:
    variants = [normalize_text(text), normalize_text_compact(text)]
    if blocking:
        variants += [re.sub(r"[^\w']+", " ", value.replace('_', ' ')).strip() for value in variants]
    return tuple(dict.fromkeys(variants))


def match_node(node: Any, blob: str) -> bool:
    if not isinstance(node, dict):
        return False
    if 'any' in node:
        items = node['any'] if isinstance(node['any'], list) else []
        return any(match_node(item, blob) for item in items)
    if 'all' in node:
        items = node['all'] if isinstance(node['all'], list) else []
        return bool(items) and all(match_node(item, blob) for item in items)
    if 'not' in node:
        return not match_node(node['not'], blob)
    if 'phrase' in node:
        phrase = normalize_text(str(node['phrase']))
        return bool(phrase) and phrase in blob
    if 'token' in node:
        token = normalize_text(str(node['token']))
        if not token:
            return False
        return re.search(rf'\b{re.escape(token)}\b', blob) is not None
    if 'regex' in node:
        pattern = str(node['regex'])
        try:
            return re.search(pattern, blob, flags=re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def match_span(node: Any, blob: str) -> tuple[int, int] | None:
    if not isinstance(node, dict):
        return None
    if 'any' in node:
        items = node['any'] if isinstance(node['any'], list) else []
        for item in items:
            span = match_span(item, blob)
            if span is not None:
                return span
        return None
    if 'all' in node:
        items = node['all'] if isinstance(node['all'], list) else []
        if not items:
            return None
        spans = [match_span(item, blob) for item in items]
        if any(span is None for span in spans):
            return None
        return spans[0]
    if 'not' in node:
        return None
    if 'phrase' in node:
        phrase = normalize_text(str(node['phrase']))
        if not phrase:
            return None
        index = blob.find(phrase)
        if index < 0:
            return None
        return index, index + len(phrase)
    if 'token' in node:
        token = normalize_text(str(node['token']))
        if not token:
            return None
        match = re.search(rf'\b{re.escape(token)}\b', blob)
        if match is None:
            return None
        return match.start(), match.end()
    if 'regex' in node:
        pattern = str(node['regex'])
        try:
            match = re.search(pattern, blob, flags=re.IGNORECASE)
        except re.error:
            return None
        if match is None:
            return None
        return match.start(), match.end()
    return None