"""Tenant policy decisions for conductor; request bodies are never logged."""
from functools import partial
import hashlib
import json
import logging
import os
import uuid
from datetime import UTC, datetime

from fastapi import HTTPException
from controlplane_identity.internal_token import request_has_internal_token

from aiuditor_service.content_review import verification
from aiuditor_service.domain.models import PolicyDisposition
from aiuditor_service.policies import select_policy
from aiuditor_service.routing_contracts import ModelSelector, ReviewFlag, RouteConstraint, ReviewVerdict, RoutingPolicy

logger = logging.getLogger(__name__)


def matches(candidate, selectors):
    return any((s.model_id is not None and candidate.model_id == s.model_id)
               or (s.provider is not None and candidate.provider == s.provider) for s in selectors)


def _rule_flags(
    tenant,
    *,
    purpose,
    prompt_class,
    scope_key: str | None,
) -> list[ReviewFlag]:
    from aiuditor_service.content_review.explanations import flag_for_category
    from aiuditor_service.content_review.flag_ids import deterministic_flag_id
    from aiuditor_service.content_review.mode import exposes_flags
    from aiuditor_service.rules import review_flag_rules

    if not exposes_flags():
        return []
    flags: list[ReviewFlag] = []
    for rule in review_flag_rules(tenant, purpose=purpose, prompt_class=prompt_class):
        meta = flag_for_category(rule.prompt_class)
        if meta is None:
            continue
        severity, explanation = meta
        flag_id = (
            deterministic_flag_id(scope_key=scope_key, category=rule.prompt_class, rule_id=rule.id)
            if scope_key is not None
            else uuid.uuid4()
        )
        flags.append(
            ReviewFlag(
                flag_id=flag_id,
                category=rule.prompt_class,
                severity=severity,  # type: ignore[arg-type]
                explanation=explanation,
            )
        )
    return flags


def review_routing(
    store,
    tenant,
    envelope,
    *,
    scope_key: str | None = None,
    user_id: uuid.UUID | None = None,
) -> tuple[ReviewVerdict, object | None, list[ReviewFlag]]:
    policy = select_policy(store, tenant, purpose=envelope.purpose,
        prompt_class=envelope.routing.job_class,
        connection_id=envelope.connection_id)
    rules = policy.routing_policy if policy and policy.routing_policy else RoutingPolicy()
    from aiuditor_service.rules import constraints
    pack_actions = constraints(tenant, purpose=envelope.purpose, prompt_class=envelope.routing.job_class)
    if scope_key is None:
        from aiuditor_service.content_review.mode import exposes_flags, runs_content_pipeline

        if exposes_flags() or runs_content_pipeline():
            from aiuditor_service.content_review.pipeline import content_review_scope_key

            scope_key = content_review_scope_key(
                tenant_id=tenant,
                envelope=envelope,
                policy_id=policy.id if policy else None,
                user_id=user_id,
            )
    rule_flags = _rule_flags(
        tenant,
        purpose=envelope.purpose,
        prompt_class=envelope.routing.job_class,
        scope_key=scope_key,
    )
    if pack_actions & {'deny', 'hold'}:
        verdict = ReviewVerdict(action='deny', reason='Audit rules deny this request or require operator review')
    elif policy is None or policy.disposition != PolicyDisposition.ALLOW:
        verdict = ReviewVerdict(action='deny', reason='An explicit allow policy is required')
    else:
        candidates = [c for c in envelope.candidates if c.provider not in rules.avoid_providers]
        if rules.route is not None:
            if rules.route.allow_models is not None:
                candidates = [c for c in candidates if matches(c, rules.route.allow_models)]
            else:
                candidates = [c for c in candidates if not matches(c, rules.route.deny_models)]
        if envelope.event == 'upstream_refusal' and not rules.allow_external_reroute:
            candidates = [c for c in candidates if c.locality == 'local' or c.provider == 'hypermesh']
        if not candidates:
            verdict = ReviewVerdict(action='deny', reason='No candidate satisfies tenant routing policy')
        else:
            ids = [c.model_id for c in candidates]
            verdict = ReviewVerdict(action='reroute' if envelope.event == 'upstream_refusal' else 'allow',
                reason='Tenant routing policy permits these models',
                route=RouteConstraint(allow_models=[ModelSelector(model_id=i) for i in ids]),
                allowed_models=ids if envelope.event == 'upstream_refusal' else [])
    if rule_flags and verdict.action != 'deny':
        verdict.flags = rule_flags
    policy_id = policy.id if policy else None
    return verdict, policy_id, rule_flags


def review(store, tenant, envelope):
    verdict, policy_id, _ = review_routing(store, tenant, envelope)
    from aiuditor_service.content_review.mode import ContentReviewMode, content_review_mode, exposes_flags

    mode = content_review_mode()
    if mode != ContentReviewMode.OFF and verdict.action != 'deny':
        from aiuditor_service.content_review.heuristics import filter_text, filter_text_on_failure
        from aiuditor_service.content_review.pipeline import (
            _rule_ids_from_signals,
            content_review_scope_key,
            flags_from_categories,
            merge_flags,
        )
        from aiuditor_service.content_review.text import extract_text

        text = extract_text(envelope.request.body)
        try:
            heuristic = filter_text(text)
        except ValueError:
            heuristic = filter_text_on_failure(text)
        scope_key = content_review_scope_key(
            tenant_id=tenant,
            envelope=envelope,
            policy_id=policy_id,
            heuristic_sensitivity=heuristic.sensitivity,
        )
        if exposes_flags() and heuristic.action == 'block':
            verdict = ReviewVerdict(
                action='deny',
                reason='Automated content policy blocked this request',
                flags=verdict.flags,
            )
        elif exposes_flags() and heuristic.triggered:
            verdict.flags = merge_flags(
                verdict.flags,
                flags_from_categories(
                    {t.category for t in heuristic.triggered},
                    scope_key=scope_key,
                    rule_ids=_rule_ids_from_signals(heuristic.triggered),
                ),
            ) or None
    elif not exposes_flags():
        verdict.flags = None
    if exposes_flags():
        verdict = verification.enforce(verdict, None, None)
    logger.info('conductor_review %s', json.dumps({
        'tenant_id': str(tenant), 'request_id': envelope.request_id, 'event': envelope.event,
        'request_sha256': hashlib.sha256(json.dumps(envelope.request.body, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
        'policy_id': str(policy_id) if policy_id else None,
        'verdict': verdict.model_dump(mode='json', exclude_none=True)}, sort_keys=True))
    return verdict


async def review_async(request, store, tenant, envelope) -> ReviewVerdict:
    from aiuditor_service.content_review.mode import ContentReviewMode, content_review_mode, runs_content_pipeline

    rules_only = None
    mode = content_review_mode()
    local = envelope.routing.locality == 'local'
    principal = None
    if runs_content_pipeline(mode):
        principal = await verification.authenticated_principal(request, tenant, local)
    user_id = principal.member_id if principal else None
    verdict, policy_id, rule_flags = review_routing(store, tenant, envelope, user_id=user_id)
    routing_verdict = verdict
    if runs_content_pipeline() and verdict.action != 'deny':
        from aiuditor_service.content_review.pipeline import apply_content_review, build_content_review_state

        state = getattr(request.app.state, 'content_review', None)
        if state is None:
            state = build_content_review_state(persist=getattr(request.app.state, 'aiuditor_persist', None))
        verdict, rules_only = await apply_content_review(
            state,
            tenant_id=tenant,
            envelope=envelope,
            verdict=verdict,
            policy_id=policy_id,
            rule_flags=rule_flags,
            user_id=user_id,
            mode=mode,
            publish_shadow=partial(_publish_rules_only, request, tenant),
        )
    elif mode == ContentReviewMode.OFF:
        verdict.flags = None
    from aiuditor_service.enterprise_context import apply_enterprise_context
    from aiuditor_service.rules import enterprise_context_enabled

    malware_block = isinstance(verdict, verification.MalwareBlock)
    if malware_block and os.environ.get('AIUDITOR_VERIFICATION_ENVIRONMENT') == 'test':
        # Preserve routing constraints and never convert an unrelated denial.
        verdict = routing_verdict.model_copy(update={'flags': verdict.flags, 'consult_summary': verdict.consult_summary})
    verdict = apply_enterprise_context(
        verdict,
        envelope.enterprise_context,
        enterprise_deployment=enterprise_context_enabled(),
    )
    if mode == ContentReviewMode.ENABLED:
        gated = any(flag.category in verification.GATED for flag in verdict.flags or [])
        if verdict.action != 'deny' and (malware_block or gated):
            status = await verification.read_status(request, principal, local) if principal else None
            verdict = verification.enforce(verdict, principal, status, malware_block=malware_block)
        if rules_only is not None:
            rules_only.outcome = 'deny' if verdict.action == 'deny' else 'allow_flagged'
    policy = select_policy(store, tenant, purpose=envelope.purpose,
        prompt_class=envelope.routing.job_class, connection_id=envelope.connection_id)
    logger.info('conductor_review %s', json.dumps({
        'tenant_id': str(tenant), 'request_id': envelope.request_id, 'event': envelope.event,
        'request_sha256': hashlib.sha256(json.dumps(envelope.request.body, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
        'policy_id': str(policy.id) if policy else None,
        'verdict': verdict.model_dump(mode='json', exclude_none=True)}, sort_keys=True))
    if rules_only is not None:
        await _publish_rules_only(request, tenant, rules_only)
    return verdict


async def _publish_rules_only(request, tenant, rules_only):
    from aiuditor_service.atomic_events import operation, publish_owned_event
    from aiuditor_service.content_review.metrics import RULES_ONLY
    from aiuditor_service.content_review.rules_only_event import rules_only_event_payload
    from aiuditor_service.events import REVIEW_RULES_ONLY_V1

    payload = rules_only_event_payload(
        reason=rules_only.reason,
        review_class=rules_only.review_class,
        request_id=rules_only.request_id,
        subject=rules_only.subject,
        policy_version=rules_only.policy_version,
        heuristic_version=rules_only.heuristic_version,
        model_config_version=rules_only.model_config_version,
        outcome=rules_only.outcome,
        triggered_categories=list(rules_only.triggered_categories),
        occurred_at=datetime.now(UTC),
    )
    async with operation(request.app.state.aiuditor_persist):
        await publish_owned_event(request, tenant_id=tenant, event_type=REVIEW_RULES_ONLY_V1, payload=payload)
    RULES_ONLY.labels(rules_only.review_class, rules_only.outcome).inc()


def require_reviewer(request):
    matched = []
    for prefix in ('AIUDITOR_CONDUCTOR', 'AIUDITOR_ADDITIONAL_CONDUCTOR'):
        token = os.environ.get(f'{prefix}_TOKEN', '')
        if len(token) >= 32 and request_has_internal_token(request, token):
            matched.append(prefix)
    if not matched:
        raise HTTPException(401, 'Conductor review credential required')
    if len(matched) != 1:
        raise HTTPException(503, 'Conductor review credential has ambiguous tenant bindings')
    try:
        tenant = uuid.UUID(os.environ.get(f'{matched[0]}_TENANT_ID', ''))
    except ValueError:
        raise HTTPException(503, f'{matched[0]}_TENANT_ID is unconfigured') from None
    if request.headers.get('X-Tenant-ID') != str(tenant):
        raise HTTPException(403, 'Conductor tenant mismatch')
    request.state.tenant_id = tenant
    return tenant
