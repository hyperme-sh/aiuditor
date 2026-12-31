"""Stable harness flag identifiers for repeated content reviews."""
from __future__ import annotations

import uuid


def deterministic_flag_id(*, scope_key: str, category: str, rule_id: str) -> uuid.UUID:
    """Derive a stable flag_id from the content-review scope key, category, and rule."""

    material = f'aiuditor:content-review-flag:{scope_key}:{category}:{rule_id}'
    return uuid.uuid5(uuid.NAMESPACE_URL, material)