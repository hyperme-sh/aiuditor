"""Deterministic tenant routing policy for ai-service decision classes."""
from __future__ import annotations

import logging
import os
import uuid
from typing import Literal

from controlplane_identity.internal_token import request_has_internal_token
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from aiuditor_service.domain.models import PolicyDisposition
from aiuditor_service.policies import select_policy
from aiuditor_service.routing_contracts import (
    Candidate,
    ModelSelector,
    Refusal,
    RouteConstraint,
    RoutingPolicy,
)
from aiuditor_service.routing_review import matches

logger = logging.getLogger(__name__)

READER_TOKEN_SETTING = 'AIUDITOR_AI_SERVICE_READER_TOKEN'

DeterministicAction = Literal['allow', 'deny', 'hold', 'reroute']


def _uuid_for_log(value: uuid.UUID | None) -> str:
    if value is None:
        return 'none'
    return str(uuid.UUID(str(value).replace('\r', '').replace('\n', '')))


class PolicySubject(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tenant_id: uuid.UUID
    local_only: bool = False


class DeterministicPolicyRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    purpose: Literal['renter', 'ir', 'service'] = 'renter'
    prompt_class: str = Field(min_length=1, max_length=64, pattern=r'^[A-Za-z0-9][A-Za-z0-9_.-]*$')
    connection_id: uuid.UUID | None = None
    subject: PolicySubject
    candidates: list[Candidate] = Field(default_factory=list, max_length=128)
    event: Literal['review', 'upstream_refusal'] = 'review'
    refusal: Refusal | None = None

    @model_validator(mode='after')
    def refusal_matches_event(self):
        if self.event == 'upstream_refusal' and self.refusal is None:
            raise ValueError('upstream_refusal requires refusal')
        if self.event == 'review' and self.refusal is not None:
            raise ValueError('refusal applies only to upstream_refusal')
        if self.refusal is not None:
            refused_id = self.refusal.model.model_id
            if any(c.model_id == refused_id for c in self.candidates):
                raise ValueError('refused model must not appear in candidates')
        ids = [c.model_id for c in self.candidates]
        if len(ids) != len(set(ids)):
            raise ValueError('Candidate model IDs must be unique')
        return self


class LocalityConstraint(BaseModel):
    model_config = ConfigDict(extra='forbid')
    require_local: bool = False


class DeterministicPolicyVerdict(BaseModel):
    model_config = ConfigDict(extra='forbid')
    action: DeterministicAction
    reason: str
    route: RouteConstraint | None = None
    permitted_models: list[str] = Field(default_factory=list)
    allow_external_reroute: bool = False
    avoid_providers: list[str] = Field(default_factory=list)
    locality: LocalityConstraint = Field(default_factory=LocalityConstraint)
    policy_id: uuid.UUID | None = None


def _filter_candidates(
    candidates: list[Candidate],
    *,
    rules: RoutingPolicy,
    event: Literal['review', 'upstream_refusal'],
    require_local: bool,
    refusal: Refusal | None,
) -> list[Candidate]:
    filtered = list(candidates)
    if refusal is not None:
        filtered = [c for c in filtered if c.model_id != refusal.model.model_id]
    if require_local:
        filtered = [c for c in filtered if c.locality == 'local']
    filtered = [c for c in filtered if c.provider not in rules.avoid_providers]
    if rules.route is not None:
        if rules.route.allow_models is not None:
            filtered = [c for c in filtered if matches(c, rules.route.allow_models)]
        else:
            filtered = [c for c in filtered if not matches(c, rules.route.deny_models)]
    if event == 'upstream_refusal' and not rules.allow_external_reroute:
        filtered = [c for c in filtered if c.locality == 'local' or c.provider == 'hypermesh']
    return filtered


def evaluate_deterministic_policy(store, tenant: uuid.UUID, body: DeterministicPolicyRequest) -> DeterministicPolicyVerdict:
    if body.subject.tenant_id != tenant:
        raise HTTPException(403, 'Tenant mismatch')

    policy = select_policy(
        store,
        tenant,
        purpose=body.purpose,
        prompt_class=body.prompt_class,
        connection_id=body.connection_id,
    )
    rules = policy.routing_policy if policy and policy.routing_policy else RoutingPolicy()
    from aiuditor_service.rules import binding_constraints

    pack_actions = binding_constraints(tenant, purpose=body.purpose, prompt_class=body.prompt_class)
    require_local = body.subject.local_only
    policy_id = policy.id if policy else None

    if 'deny' in pack_actions:
        verdict = DeterministicPolicyVerdict(
            action='deny',
            reason='Audit rules deny this request',
            allow_external_reroute=rules.allow_external_reroute,
            avoid_providers=list(rules.avoid_providers),
            locality=LocalityConstraint(require_local=require_local),
            policy_id=policy_id,
        )
    elif 'hold' in pack_actions:
        verdict = DeterministicPolicyVerdict(
            action='hold',
            reason='Audit rules require operator review',
            allow_external_reroute=rules.allow_external_reroute,
            avoid_providers=list(rules.avoid_providers),
            locality=LocalityConstraint(require_local=require_local),
            policy_id=policy_id,
        )
    elif policy is None:
        verdict = DeterministicPolicyVerdict(
            action='deny',
            reason='An explicit allow policy is required',
            allow_external_reroute=rules.allow_external_reroute,
            avoid_providers=list(rules.avoid_providers),
            locality=LocalityConstraint(require_local=require_local),
            policy_id=None,
        )
    elif policy.disposition == PolicyDisposition.DENY:
        verdict = DeterministicPolicyVerdict(
            action='deny',
            reason='Tenant policy denies this request',
            allow_external_reroute=rules.allow_external_reroute,
            avoid_providers=list(rules.avoid_providers),
            locality=LocalityConstraint(require_local=require_local),
            policy_id=policy_id,
        )
    elif policy.disposition == PolicyDisposition.HOLD:
        verdict = DeterministicPolicyVerdict(
            action='hold',
            reason='Tenant policy requires operator review',
            allow_external_reroute=rules.allow_external_reroute,
            avoid_providers=list(rules.avoid_providers),
            locality=LocalityConstraint(require_local=require_local),
            policy_id=policy_id,
        )
    else:
        if not body.candidates:
            if body.event == 'upstream_refusal':
                verdict = DeterministicPolicyVerdict(
                    action='reroute',
                    reason='No reroute candidates remain after upstream refusal',
                    route=RouteConstraint(allow_models=[]),
                    permitted_models=[],
                    allow_external_reroute=rules.allow_external_reroute,
                    avoid_providers=list(rules.avoid_providers),
                    locality=LocalityConstraint(require_local=require_local),
                    policy_id=policy_id,
                )
            else:
                verdict = DeterministicPolicyVerdict(
                    action='allow',
                    reason='Tenant routing policy permits these models',
                    route=rules.route,
                    permitted_models=[],
                    allow_external_reroute=rules.allow_external_reroute,
                    avoid_providers=list(rules.avoid_providers),
                    locality=LocalityConstraint(require_local=require_local),
                    policy_id=policy_id,
                )
        else:
            filtered = _filter_candidates(
                body.candidates,
                rules=rules,
                event=body.event,
                require_local=require_local,
                refusal=body.refusal,
            )
            if not filtered:
                verdict = DeterministicPolicyVerdict(
                    action='deny',
                    reason='No candidate satisfies tenant routing policy',
                    allow_external_reroute=rules.allow_external_reroute,
                    avoid_providers=list(rules.avoid_providers),
                    locality=LocalityConstraint(require_local=require_local),
                    policy_id=policy_id,
                )
            else:
                ids = [c.model_id for c in filtered]
                route = RouteConstraint(allow_models=[ModelSelector(model_id=i) for i in ids])
                if body.event == 'upstream_refusal':
                    verdict = DeterministicPolicyVerdict(
                        action='reroute',
                        reason='Tenant routing policy permits these models',
                        route=route,
                        permitted_models=ids,
                        allow_external_reroute=rules.allow_external_reroute,
                        avoid_providers=list(rules.avoid_providers),
                        locality=LocalityConstraint(require_local=require_local),
                        policy_id=policy_id,
                    )
                else:
                    verdict = DeterministicPolicyVerdict(
                        action='allow',
                        reason='Tenant routing policy permits these models',
                        route=route,
                        permitted_models=ids,
                        allow_external_reroute=rules.allow_external_reroute,
                        avoid_providers=list(rules.avoid_providers),
                        locality=LocalityConstraint(require_local=require_local),
                        policy_id=policy_id,
                    )

    logger.info(
        'deterministic_policy tenant=%s policy_id=%s',
        _uuid_for_log(tenant),
        _uuid_for_log(verdict.policy_id),
    )
    return verdict


def require_ai_service_policy_reader(request: Request) -> uuid.UUID:
    reader = (os.environ.get(READER_TOKEN_SETTING) or '').strip()
    for env_name in (
        'AIUDITOR_AI_SERVICE_TOKEN',
        'AIUDITOR_CONDUCTOR_TOKEN',
        'AIUDITOR_ADDITIONAL_CONDUCTOR_TOKEN',
        'AIUDITOR_INTERNAL_TOKEN',
    ):
        other = (os.environ.get(env_name) or '').strip()
        if len(other) >= 32 and request_has_internal_token(request, other):
            raise HTTPException(403, 'Credential is not authorized for deterministic policy reads')
    if len(reader) < 32:
        logger.warning('%s is missing or too short', READER_TOKEN_SETTING)
        raise HTTPException(
            503,
            f'{READER_TOKEN_SETTING} is required (minimum 32 ASCII characters)',
        )
    if not request_has_internal_token(request, reader):
        raise HTTPException(401, 'ai-service policy credential required')
    header = request.headers.get('X-Tenant-ID', '').strip()
    try:
        subject_tenant = uuid.UUID(header)
    except ValueError:
        raise HTTPException(400, 'X-Tenant-ID must be a UUID') from None
    request.state.tenant_id = subject_tenant
    return subject_tenant