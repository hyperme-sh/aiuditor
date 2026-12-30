"""Structured matchers from the versioned heuristic pack."""
from __future__ import annotations

import re
import unicodedata
from typing import Any


def normalize_text(text: str) -> str:
    folded = unicodedata.normalize('NFKC', text or '').casefold()
    collapsed = ''.join(ch for ch in folded if not unicodedata.category(ch).startswith('C'))
    return re.sub(r'\s+', ' ', collapsed).strip()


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