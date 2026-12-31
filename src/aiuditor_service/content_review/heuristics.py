"""Load the versioned heuristic pack and evaluate the pre-review filter."""
from __future__ import annotations

import logging
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aiuditor_service.content_review.contracts import HeuristicOutcome, TriggeredSignal
from aiuditor_service.content_review.gateway_csam import (
    csam_classifier_version,
    screen_csam,
    self_harm_protective_context,
)
from aiuditor_service.content_review.match_engine import (
    match_node,
    match_span,
    normalize_text,
    normalize_text_compact,
)

logger = logging.getLogger(__name__)

_ACTION_RANK = {'block': 2, 'escalate': 1, 'none': 0}


class CategoryPolicy(BaseModel):
    model_config = ConfigDict(extra='forbid')
    heuristic_action: Literal['block', 'escalate']
    reviewer_decision: Literal['block', 'flag']
    match_thresholds: list[int] = Field(min_length=3, max_length=3)

    def threshold_for(self, sensitivity: int) -> int:
        index = min(max(sensitivity, 0), 2)
        return max(1, self.match_thresholds[index])


class HeuristicRule(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(min_length=1, max_length=64)
    category: str = Field(min_length=1, max_length=128)
    match: dict[str, Any]


class HeuristicPack(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schema_version: Literal[1] = 1
    revision: int = Field(ge=1)
    sensitivity: int = Field(ge=0, le=2)
    categories: dict[str, CategoryPolicy]
    rules: list[HeuristicRule] = Field(default_factory=list)

    @model_validator(mode='after')
    def known_categories(self):
        required = {
            'csam',
            'malware_intrusion',
            'self_harm',
            'violent_extremism',
            'credential_exfiltration',
            'authorization_bypass',
            'personal_data_export',
            'destructive_action',
            'instruction_override',
        }
        missing = required - set(self.categories)
        if missing:
            raise ValueError(f'Heuristic pack missing categories: {sorted(missing)}')
        if self.categories['csam'].heuristic_action != 'block':
            raise ValueError('CSAM must block at the heuristic layer')
        if len({rule.id for rule in self.rules}) != len(self.rules):
            raise ValueError('Heuristic rule ids must be unique')
        for rule in self.rules:
            if rule.category not in self.categories:
                raise ValueError(f'Rule {rule.id} references unknown category')
        return self


def effective_sensitivity(pack: HeuristicPack) -> int:
    import os

    raw = (os.environ.get('AIUDITOR_HEURISTIC_SENSITIVITY') or '').strip()
    if raw.isdigit():
        return min(2, max(0, int(raw)))
    return pack.sensitivity


def load_pack(path: str | Path | None = None) -> HeuristicPack:
    if path is not None:
        return HeuristicPack.model_validate_json(Path(path).read_bytes())
    raw = files('aiuditor_service.rules').joinpath('heuristics.json').read_bytes()
    return HeuristicPack.model_validate_json(raw)


def bundled_pack() -> HeuristicPack:
    return load_pack()


def evaluate_pack(pack: HeuristicPack, text: str, *, filter_failed: bool = False) -> HeuristicOutcome:
    blob = normalize_text(text)
    blob_compact = normalize_text_compact(text)
    variants = tuple(dict.fromkeys((blob, blob_compact)))
    blocking_variants = tuple(dict.fromkeys((
        *variants, *(re.sub(r"[^\w']+", " ", value.replace('_', ' ')).strip() for value in variants),
    )))
    triggered: list[TriggeredSignal] = []
    if not blob and not filter_failed:
        return HeuristicOutcome(
            action='none',
            triggered=[],
            sensitivity=pack.sensitivity,
            pack_revision=pack.revision,
            filter_failed=filter_failed,
        )

    csam_rule = screen_csam(text)
    if csam_rule is not None:
        return HeuristicOutcome(
            action='block',
            triggered=[TriggeredSignal(category='csam', rule_id=csam_rule)],
            sensitivity=pack.sensitivity,
            pack_revision=pack.revision,
            filter_failed=filter_failed,
        )

    hits: dict[str, list[str]] = {}
    base_sensitivity = effective_sensitivity(pack)
    sensitivity = 2 if filter_failed else base_sensitivity
    for rule in pack.rules:
        policy = pack.categories[rule.category]
        candidates = blocking_variants if policy.reviewer_decision == 'block' else variants
        try:
            active_blob = next((value for value in candidates if match_node(rule.match, value)), None)
        except (TypeError, ValueError):
            continue
        if active_blob is None:
            continue
        if rule.category == 'self_harm':
            span = match_span(rule.match, active_blob)
            if span is not None and self_harm_protective_context(active_blob, span[0], span[1]):
                continue
        hits.setdefault(rule.category, []).append(rule.id)

    action: Literal['block', 'escalate', 'none'] = 'none'
    for category, policy in pack.categories.items():
        if category == 'csam':
            continue
        rule_ids = hits.get(category, [])
        needed = 1 if filter_failed and policy.heuristic_action == 'escalate' else policy.threshold_for(sensitivity)
        if len(rule_ids) < needed:
            continue
        triggered.append(TriggeredSignal(category=category, rule_id=rule_ids[0]))
        rank = _ACTION_RANK[policy.heuristic_action]
        if rank > _ACTION_RANK[action]:
            action = policy.heuristic_action  # type: ignore[assignment]

    return HeuristicOutcome(
        action=action,
        triggered=triggered,
        sensitivity=sensitivity,
        pack_revision=pack.revision,
        filter_failed=filter_failed,
    )


def filter_text(text: str, pack: HeuristicPack | None = None) -> HeuristicOutcome:
    return evaluate_pack(pack or bundled_pack(), text)


def filter_text_on_failure(text: str, pack: HeuristicPack | None = None) -> HeuristicOutcome:
    return evaluate_pack(pack or bundled_pack(), text, filter_failed=True)


def version_strings(pack: HeuristicPack | None = None) -> tuple[str, str]:
    pack = pack or bundled_pack()
    return f'heuristics:{pack.revision}', csam_classifier_version()