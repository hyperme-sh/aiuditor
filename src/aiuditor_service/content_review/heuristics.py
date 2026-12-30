"""Load the versioned heuristic pack and evaluate the pre-review filter."""
from __future__ import annotations

from importlib.resources import files
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aiuditor_service.content_review.contracts import HeuristicOutcome, TriggeredSignal
from aiuditor_service.content_review.safety_match import match_categories, pack_version


class CategoryPolicy(BaseModel):
    model_config = ConfigDict(extra='forbid')
    heuristic_action: Literal['block', 'escalate']
    reviewer_decision: Literal['block', 'flag']


class HeuristicPack(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schema_version: Literal[1] = 1
    revision: int = Field(ge=1)
    sensitivity: int = Field(ge=0, le=2)
    categories: dict[str, CategoryPolicy]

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
        return self


def bundled_pack() -> HeuristicPack:
    raw = files('aiuditor_service.rules').joinpath('heuristics.json').read_bytes()
    return HeuristicPack.model_validate_json(raw)


_ACTION_RANK = {'block': 2, 'escalate': 1, 'none': 0}


def filter_text(text: str, pack: HeuristicPack | None = None) -> HeuristicOutcome:
    pack = pack or bundled_pack()
    signals = match_categories(text, sensitivity=pack.sensitivity)
    action: Literal['block', 'escalate', 'none'] = 'none'
    filtered: list[TriggeredSignal] = []
    for signal in signals:
        policy = pack.categories.get(signal.category)
        if policy is None:
            continue
        filtered.append(signal)
        rank = _ACTION_RANK[policy.heuristic_action]
        if rank > _ACTION_RANK[action]:
            action = policy.heuristic_action  # type: ignore[assignment]
    return HeuristicOutcome(
        action=action,
        triggered=filtered,
        sensitivity=pack.sensitivity,
        pack_revision=pack.revision,
    )


def version_strings(pack: HeuristicPack | None = None) -> tuple[str, str]:
    pack = pack or bundled_pack()
    return f'heuristics:{pack.revision}', pack_version()