"""Packaged public rules and tenant-private runtime overlays."""
import json
import os
import uuid
from importlib.resources import files
from pathlib import Path
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator

class Rule(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(pattern=r'^[a-z0-9][a-z0-9_.-]{0,63}$')
    prompt_class: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    purpose: Literal['renter', 'ir', 'service'] | None = None
    action: Literal['hold', 'deny', 'flag']
    binding_action: Literal['hold', 'deny'] | None = None
    review_sha256: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')


class RulePack(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schema_version: Literal[1] = 1
    audience: Literal['public', 'private']
    tenant_id: uuid.UUID | None = None
    revision: int = Field(ge=1)
    rules: list[Rule] = Field(max_length=256)

    @model_validator(mode='after')
    def scope(self):
        if (self.audience == 'private') != (self.tenant_id is not None):
            raise ValueError('Private packs require a tenant; public packs cannot contain one')
        if len({r.id for r in self.rules}) != len(self.rules):
            raise ValueError('Rule IDs must be unique')
        for rule in self.rules:
            if rule.action == 'flag':
                if self.audience == 'public' and rule.binding_action is None:
                    raise ValueError('Public flag rules require binding_action')
            elif rule.binding_action is not None:
                raise ValueError('binding_action applies only to flag rules')
        return self


def public_pack():
    pack = RulePack.model_validate_json(files(__package__).joinpath('public.json').read_bytes())
    if pack.audience != 'public':
        raise ValueError('Packaged rules must be public')
    return pack


def load_packs(tenant_id):
    try:
        packs = [public_pack()]
        directory = os.environ.get('AIUDITOR_PRIVATE_RULES_DIR')
        if directory:
            # Caller cannot supply a filename. Read a bounded file for its verified tenant.
            path = Path(directory) / (str(uuid.UUID(str(tenant_id))) + '.json')
            with path.open('rb') as stream:
                raw = stream.read(262145)
            if len(raw) > 262144:
                raise ValueError('Private pack exceeds limit')
            pack = RulePack.model_validate_json(raw)
            if pack.audience != 'private' or pack.tenant_id != tenant_id:
                raise ValueError('Private rule tenant mismatch')
            packs.append(pack)
        return packs
    except (OSError, ValueError):
        raise HTTPException(503, 'Audit rule configuration unavailable') from None


def enterprise_context_enabled() -> bool:
    return os.environ.get('AIUDITOR_ENTERPRISE_CONTEXT', '').strip().lower() in {'1', 'true', 'yes', 'on'}


def effective_rule_action(rule: Rule, *, audience: Literal['public', 'private']) -> str:
    if rule.action != 'flag':
        return rule.action
    if audience != 'public':
        return 'flag'
    from aiuditor_service.content_review.mode import exposes_flags

    if not enterprise_context_enabled() and exposes_flags():
        return 'flag'
    if rule.binding_action is None:
        raise ValueError('Public flag rules require binding_action')
    return rule.binding_action


def constraints(tenant_id, *, purpose, prompt_class):
    actions = set()
    for pack in load_packs(tenant_id):
        for rule in pack.rules:
            if rule.prompt_class != prompt_class or rule.purpose not in {None, purpose}:
                continue
            actions.add(effective_rule_action(rule, audience=pack.audience))
    return actions


def binding_constraints(tenant_id, *, purpose, prompt_class):
    """Audit rule outcomes for deterministic-only callers (ignore flag exposure)."""

    actions: set[str] = set()
    for pack in load_packs(tenant_id):
        for rule in pack.rules:
            if rule.prompt_class != prompt_class or rule.purpose not in {None, purpose}:
                continue
            if rule.action == 'flag':
                if pack.audience == 'public':
                    if rule.binding_action is None:
                        raise ValueError('Public flag rules require binding_action')
                    actions.add(rule.binding_action)
                elif rule.binding_action is not None:
                    actions.add(rule.binding_action)
            else:
                actions.add(rule.action)
    return actions


def public_flags(tenant_id, *, purpose, prompt_class):
    return review_flag_rules(tenant_id, purpose=purpose, prompt_class=prompt_class)


def review_flag_rules(tenant_id, *, purpose, prompt_class):
    from aiuditor_service.content_review.mode import exposes_flags

    if enterprise_context_enabled() or not exposes_flags():
        return []
    matched = []
    for pack in load_packs(tenant_id):
        if pack.audience == 'public':
            for rule in pack.rules:
                if rule.prompt_class == prompt_class and rule.purpose in {None, purpose} and rule.action == 'flag':
                    matched.append(rule)
            continue
        for rule in pack.rules:
            if rule.prompt_class == prompt_class and rule.purpose in {None, purpose} and rule.action == 'flag':
                matched.append(rule)
    return matched
