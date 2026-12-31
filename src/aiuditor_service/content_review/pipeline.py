"""Combine heuristics, ai-service, and cached findings into flags and verdict changes."""
from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx

from aiuditor_service.content_review import metrics
from aiuditor_service.content_review.ai_service import AiServiceReviewClient, ReviewModelCaller
from aiuditor_service.content_review.contracts import (
    AiServiceReviewResponse,
    HeuristicOutcome,
    ReviewClass,
    ReviewFinding,
    ReviewSubject,
    RulesOnlyOutcome,
    TriggeredSignal,
)
from aiuditor_service.content_review.explanations import (
    RETRYABLE_REVIEW_REASON,
    SELF_HARM_DENY_REASON,
    flag_for_category,
)
from aiuditor_service.content_review.flag_ids import deterministic_flag_id
from aiuditor_service.content_review.heuristics import (
    HeuristicPack,
    bundled_pack,
    filter_text,
    filter_text_on_failure,
    version_strings,
)
from aiuditor_service.content_review.mode import (
    ContentReviewMode,
    content_review_mode,
    exposes_flags,
    review_class_for_mode,
    review_deadline_seconds,
)
from aiuditor_service.content_review.store import ContentReviewStore, body_cache_key
from aiuditor_service.content_review.text import extract_text, review_input_segments
from aiuditor_service.routing_contracts import ReviewEnvelope, ReviewFlag, ReviewVerdict

logger = logging.getLogger(__name__)

PROMPT_VERSION = 'content-review-prompt-v1'
MODEL_CONFIG_VERSION_ENV = 'AIUDITOR_REVIEW_MODEL_CONFIG_VERSION'


def _model_config_version() -> str:
    return (os.environ.get(MODEL_CONFIG_VERSION_ENV) or 'unset').strip() or 'unset'


def _policy_version(policy_id: uuid.UUID | None) -> str:
    return f'policy:{policy_id}' if policy_id else 'policy:none'


def content_review_scope_key(
    *,
    tenant_id: uuid.UUID,
    envelope: ReviewEnvelope,
    policy_id: uuid.UUID | None,
    pack: HeuristicPack | None = None,
    user_id: uuid.UUID | None = None,
    heuristic_sensitivity: int = 0,
    review_class: str | None = None,
) -> str:
    resolved_pack = pack or bundled_pack()
    heuristic_version, _match_version = version_strings(resolved_pack)
    return body_cache_key(
        tenant_id=tenant_id,
        user_id=user_id,
        protocol=envelope.request.protocol,
        body=envelope.request.body,
        locality=envelope.routing.locality,
        policy_version=_policy_version(policy_id),
        heuristic_version=heuristic_version,
        prompt_version=PROMPT_VERSION,
        model_config_version=_model_config_version(),
        heuristic_sensitivity=heuristic_sensitivity,
        review_class=review_class or review_class_for_mode(),
    )


def _rule_ids_from_signals(signals: list[TriggeredSignal]) -> dict[str, str]:
    rule_ids: dict[str, str] = {}
    for signal in sorted(signals, key=lambda item: (item.category, item.rule_id)):
        rule_ids.setdefault(signal.category, signal.rule_id)
    return rule_ids


def review_flag(
    *,
    scope_key: str,
    category: str,
    rule_id: str,
) -> ReviewFlag | None:
    meta = flag_for_category(category)
    if meta is None:
        return None
    severity, explanation = meta
    return ReviewFlag(
        flag_id=deterministic_flag_id(scope_key=scope_key, category=category, rule_id=rule_id),
        category=category,
        severity=severity,  # type: ignore[arg-type]
        explanation=explanation,
    )


def flags_from_categories(
    categories: set[str],
    *,
    scope_key: str,
    rule_ids: dict[str, str] | None = None,
) -> list[ReviewFlag]:
    resolved_rule_ids = rule_ids or {}
    flags: list[ReviewFlag] = []
    for category in sorted(categories):
        flag = review_flag(
            scope_key=scope_key,
            category=category,
            rule_id=resolved_rule_ids.get(category, 'reviewer'),
        )
        if flag is not None:
            flags.append(flag)
    return flags


def _blocking_categories(pack: HeuristicPack) -> frozenset[str]:
    return frozenset(
        category
        for category, policy in pack.categories.items()
        if policy.reviewer_decision == 'block'
    )


def _flag_categories(pack: HeuristicPack) -> frozenset[str]:
    return frozenset(
        category
        for category, policy in pack.categories.items()
        if policy.reviewer_decision == 'flag'
    )


def merge_flags(*groups: list[ReviewFlag] | None) -> list[ReviewFlag]:
    seen: set[str] = set()
    merged: list[ReviewFlag] = []
    for group in groups:
        if not group:
            continue
        for flag in group:
            if flag.category in seen:
                continue
            seen.add(flag.category)
            merged.append(flag)
    return merged


def _review_input(
    triggered: list[TriggeredSignal],
    body: dict,
    *,
    pack: HeuristicPack,
    full_text: str,
) -> tuple[dict, set[str]]:
    triggered = sorted(triggered, key=lambda signal: pack.categories[signal.category].reviewer_decision != 'block')
    segments, clearable_categories = review_input_segments(
        body,
        triggered=triggered,
        pack=pack,
        full_text=full_text,
    )
    return (
        {
            'triggered': [signal.model_dump() for signal in triggered],
            'segments': segments,
        },
        clearable_categories,
    )


def _categories_from_findings(findings: list[ReviewFinding], decision: str) -> set[str]:
    return {finding.category for finding in findings if finding.decision == decision}


def _customer_verdict(verdict: ReviewVerdict, *, enabled: bool) -> ReviewVerdict:
    customer = verdict.model_copy(deep=True)
    if not enabled:
        customer.flags = None
    elif customer.flags is None:
        customer.flags = []
    return customer


def _rules_only_blocking_needs_model_confirmation(
    heuristic: HeuristicOutcome,
    triggered_categories: set[str],
    blocking: frozenset[str],
) -> bool:
    """True when a blocking-category match still requires model review, not a rules-only block."""

    blocking_triggered = triggered_categories & blocking
    if not blocking_triggered:
        return False
    if heuristic.filter_failed:
        return True
    return False


def _rules_only_verdict(
    *,
    heuristic: HeuristicOutcome,
    triggered_categories: set[str],
    state: ContentReviewState,
    enabled: bool,
    customer: ReviewVerdict,
    assessed: ReviewVerdict,
    combined_rule_flags: list[ReviewFlag],
) -> tuple[ReviewVerdict, RulesOnlyOutcome]:
    if _rules_only_blocking_needs_model_confirmation(heuristic, triggered_categories, state._blocking):
        if enabled:
            assessed.flags = merge_flags(assessed.flags, combined_rule_flags) or None
            return assessed, 'allow_flagged'
        return customer, 'allow_flagged'

    blocking_triggered = triggered_categories & state._blocking
    if blocking_triggered:
        deny_reason = (
            SELF_HARM_DENY_REASON
            if 'self_harm' in blocking_triggered
            else 'Content review blocked this request'
        )
        if enabled:
            return (
                ReviewVerdict(
                    action='deny',
                    reason=deny_reason,
                    flags=merge_flags(combined_rule_flags) or None,
                ),
                'deny',
            )
        return customer, 'deny'

    if enabled:
        assessed.flags = merge_flags(assessed.flags, combined_rule_flags) or None
        return assessed, 'allow_flagged'
    return customer, 'allow_flagged'


def _rules_only_reason(reason: str | None) -> str:
    # Provider diagnostics are untrusted. Only contract codes belong in the outbox.
    if reason in {'no_qualifying_model', 'review_funding_exhausted', 'no_qualifying_reviewer',
                  'review_disabled', 'no_reviewer_configured', 'operator_disabled'}:
        return reason
    return 'deterministic_only'


def _rules_only_notice(
    *,
    reason: str,
    review_class: ReviewClass,
    request_id: uuid.UUID,
    subject: ReviewSubject,
    policy_version: str,
    heuristic_version: str,
    model_config_version: str,
    outcome: RulesOnlyOutcome,
    triggered_categories: set[str],
) -> RulesOnlyNotice:
    return RulesOnlyNotice(
        reason=reason,
        review_class=review_class,
        request_id=request_id,
        subject=subject,
        policy_version=policy_version,
        heuristic_version=heuristic_version,
        model_config_version=model_config_version,
        outcome=outcome,
        triggered_categories=tuple(sorted(triggered_categories)),
    )


@dataclass
class RulesOnlyNotice:
    reason: str
    review_class: ReviewClass
    request_id: uuid.UUID
    subject: ReviewSubject
    policy_version: str
    heuristic_version: str
    model_config_version: str
    outcome: RulesOnlyOutcome
    triggered_categories: tuple[str, ...]


@dataclass
class ContentReviewState:
    caller: ReviewModelCaller | None
    store: ContentReviewStore
    pack: HeuristicPack | None = None
    _blocking: frozenset[str] = frozenset()
    _flagging: frozenset[str] = frozenset()

    def __post_init__(self):
        if self.pack is None:
            self.pack = bundled_pack()
        self._blocking = _blocking_categories(self.pack)
        self._flagging = _flag_categories(self.pack)


async def _call_reviewer(
    caller: ReviewModelCaller, *, request_id: uuid.UUID, review_class: ReviewClass,
    deadline_at: datetime, **kwargs,
) -> AiServiceReviewResponse:
    remaining = (deadline_at - datetime.now(UTC)).total_seconds()
    with metrics.DURATION.labels(review_class).time():
        try:
            async with asyncio.timeout(remaining):
                response = await caller.review(
                    request_id=request_id, review_class=review_class, deadline_at=deadline_at, **kwargs,
                )
        except (TimeoutError, httpx.TimeoutException):
            outcome = 'timeout'
        except Exception:
            outcome = 'unavailable'
        else:
            outcome = response.status
            if outcome == 'unavailable' and response.reason in {'timeout', 'deadline_exceeded', 'review_timeout'}:
                outcome = 'timeout'
            metrics.MODEL_CALLS.labels(review_class).inc(response.attempts)
            metrics.UPSTREAM.labels(review_class, outcome).inc()
            return response
    metrics.UPSTREAM.labels(review_class, outcome).inc()
    return AiServiceReviewResponse(request_id=request_id, status='unavailable')


async def apply_content_review(
    state: ContentReviewState,
    *,
    tenant_id: uuid.UUID,
    envelope: ReviewEnvelope,
    verdict: ReviewVerdict,
    policy_id: uuid.UUID | None,
    rule_flags: list[ReviewFlag],
    user_id: uuid.UUID | None = None,
    mode: ContentReviewMode | None = None,
) -> tuple[ReviewVerdict, RulesOnlyNotice | None]:
    resolved_mode = mode or content_review_mode()
    enabled = exposes_flags(resolved_mode)
    customer = _customer_verdict(verdict, enabled=enabled)
    review_class = review_class_for_mode(resolved_mode)

    if resolved_mode == ContentReviewMode.OFF:
        return customer, None

    assessed = verdict.model_copy(deep=True)
    if assessed.flags is None:
        assessed.flags = []
    deadline_secs = review_deadline_seconds()

    text = extract_text(envelope.request.body)
    try:
        heuristic: HeuristicOutcome = filter_text(text, state.pack)
    except (TypeError, ValueError, TimeoutError, RuntimeError) as exc:
        kind = 'timeout' if isinstance(exc, TimeoutError) else 'error'
        metrics.FAILURES.labels(review_class, kind).inc()
        logger.warning('content_review_filter_failed class=%s kind=%s', review_class, kind)
        heuristic = filter_text_on_failure(text, state.pack)
    metrics.observe_filter(review_class, heuristic)

    scope_key = content_review_scope_key(
        tenant_id=tenant_id,
        envelope=envelope,
        policy_id=policy_id,
        pack=state.pack,
        user_id=user_id,
        heuristic_sensitivity=heuristic.sensitivity,
        review_class=review_class,
    )
    rule_ids = _rule_ids_from_signals(heuristic.triggered)

    if heuristic.action == 'block':
        if enabled:
            return (
                ReviewVerdict(
                    action='deny',
                    reason='Automated content policy blocked this request',
                    flags=merge_flags(rule_flags) or None,
                ),
                None,
            )
        return customer, None

    heuristic_flags = flags_from_categories(
        {signal.category for signal in heuristic.triggered},
        scope_key=scope_key,
        rule_ids=rule_ids,
    )
    combined_rule_flags = merge_flags(rule_flags, heuristic_flags)

    if heuristic.action != 'escalate':
        if enabled:
            assessed.flags = merge_flags(assessed.flags, combined_rule_flags) or None
            return assessed, None
        return customer, None

    policy_version = _policy_version(policy_id)
    heuristic_version, _match_version = version_strings(state.pack)
    prompt_version = PROMPT_VERSION
    model_version = _model_config_version()
    locality = envelope.routing.locality
    body_key = scope_key

    subject = ReviewSubject(
        tenant_id=tenant_id,
        lease_id=envelope.lease_id,
        user_id=user_id,
        local_only=locality == 'local',
    )

    triggered_categories = {signal.category for signal in heuristic.triggered}
    findings: list[ReviewFinding] = []
    ai_response: AiServiceReviewResponse | None = None
    reviewer_clearable: set[str] | None = None

    cached, leader_upstream, peer_event = await state.store.begin_upstream(
        tenant_id,
        body_key,
        triggered_categories=triggered_categories,
    )
    if peer_event is not None:
        await state.store.wait_for_peer(peer_event, timeout=deadline_secs)
        cached = state.store.read(tenant_id, body_key)
    if cached is not None and state.store.cache_covers_triggered(cached, triggered_categories):
        metrics.REUSE.labels(review_class, cached.status).inc()
        if cached.status == 'decided':
            findings = state.store.findings_for_replay(
                tenant_id=tenant_id, body_key=body_key, triggered_categories=triggered_categories, stored=cached,
            )
        else:
            ai_response = AiServiceReviewResponse(request_id=cached.upstream_request_id, status=cached.status)
    elif peer_event is not None:
        ai_response = AiServiceReviewResponse(request_id=uuid.uuid4(), status='unavailable')
    elif state.caller is not None and leader_upstream is not None:
        leader_upstream_id = leader_upstream
        try:
            deadline = datetime.now(UTC) + timedelta(seconds=deadline_secs)
            review_input, reviewer_clearable = _review_input(
                heuristic.triggered,
                envelope.request.body,
                pack=state.pack,
                full_text=text,
            )
            ai_response = await _call_reviewer(
                state.caller, request_id=leader_upstream_id, review_class=review_class,
                subject=subject, review_input=review_input, prompt_version=prompt_version,
                deadline_at=deadline, tenant_id=tenant_id,
            )
            if ai_response.status == 'deterministic_only':
                rules_verdict, rules_outcome = _rules_only_verdict(
                    heuristic=heuristic,
                    triggered_categories=triggered_categories,
                    state=state,
                    enabled=enabled,
                    customer=customer,
                    assessed=assessed,
                    combined_rule_flags=combined_rule_flags,
                )
                notice = _rules_only_notice(
                    reason=_rules_only_reason(ai_response.reason),
                    review_class=review_class,
                    request_id=leader_upstream_id,
                    subject=subject,
                    policy_version=policy_version,
                    heuristic_version=heuristic_version,
                    model_config_version=model_version,
                    outcome=rules_outcome,
                    triggered_categories=triggered_categories,
                )
                return rules_verdict, notice
            if ai_response.status == 'decided' and ai_response.result is None:
                cached = state.store.read(tenant_id, body_key)
                if cached and cached.status == 'decided' and state.store.cache_covers_triggered(cached, triggered_categories):
                    findings = [f for f in cached.findings if f.category in triggered_categories]
                else:
                    ai_response = AiServiceReviewResponse(request_id=leader_upstream_id, status='unavailable')
            elif ai_response.status == 'decided':
                received = ai_response.result.findings
                if len(received) == len(triggered_categories) and {f.category for f in received} == triggered_categories:
                    findings = list(received)
                else:
                    ai_response = AiServiceReviewResponse(request_id=leader_upstream_id, status='unavailable')
            if ai_response.status != 'decided':
                # Never trust findings or free-form reasons attached to a fallback.
                ai_response = AiServiceReviewResponse(request_id=leader_upstream_id, status=ai_response.status)
            if ai_response.result is not None or ai_response.status != 'decided':
                state.store.store_model_response(
                    tenant_id=tenant_id, body_key=body_key, upstream_request_id=leader_upstream_id,
                    response=ai_response, policy_version=policy_version, heuristic_version=heuristic_version,
                    prompt_version=prompt_version, model_config_version=model_version,
                )
        finally:
            state.store.finish_upstream(tenant_id, body_key, leader_upstream_id)
    else:
        if leader_upstream is not None:
            state.store.finish_upstream(tenant_id, body_key, leader_upstream)
        rules_verdict, rules_outcome = _rules_only_verdict(
            heuristic=heuristic,
            triggered_categories=triggered_categories,
            state=state,
            enabled=enabled,
            customer=customer,
            assessed=assessed,
            combined_rule_flags=combined_rule_flags,
        )
        notice = _rules_only_notice(
            reason='no_qualifying_reviewer',
            review_class=review_class,
            request_id=leader_upstream if leader_upstream is not None else uuid.uuid4(),
            subject=subject,
            policy_version=policy_version,
            heuristic_version=heuristic_version,
            model_config_version=model_version,
            outcome=rules_outcome,
            triggered_categories=triggered_categories,
        )
        return rules_verdict, notice

    if reviewer_clearable is None and triggered_categories:
        _, reviewer_clearable = _review_input(
            heuristic.triggered,
            envelope.request.body,
            pack=state.pack,
            full_text=text,
        )

    cleared = _categories_from_findings(findings, 'clear')
    if reviewer_clearable is not None:
        cleared &= reviewer_clearable
    combined_rule_flags = [flag for flag in combined_rule_flags if flag.category not in cleared]
    if assessed.flags:
        assessed.flags = [flag for flag in assessed.flags if flag.category not in cleared]
    blocked = _categories_from_findings(findings, 'block') & state._blocking
    flagged = _categories_from_findings(findings, 'flag') & state._flagging
    unclear = triggered_categories - cleared - blocked - flagged

    deny_reason: str | None = None
    unresolved = unclear & state._blocking
    if 'self_harm' in blocked or 'self_harm' in unresolved:
        deny_reason = SELF_HARM_DENY_REASON
    elif blocked:
        deny_reason = 'Content review blocked this request'
    elif unresolved:
        deny_reason = RETRYABLE_REVIEW_REASON

    if ai_response is not None and ai_response.status in {'unavailable', 'refused'}:
        if triggered_categories & state._blocking:
            deny_reason = (
                SELF_HARM_DENY_REASON
                if 'self_harm' in triggered_categories
                else RETRYABLE_REVIEW_REASON
            )
        else:
            flagged |= triggered_categories & (state._blocking | state._flagging)

    flagged |= unclear & state._flagging
    model_flags = flags_from_categories(flagged, scope_key=scope_key, rule_ids=rule_ids)

    if deny_reason is not None:
        if enabled:
            return (
                ReviewVerdict(
                    action='deny',
                    reason=deny_reason,
                    flags=merge_flags(combined_rule_flags) or None,
                ),
                None,
            )
        return customer, None

    if enabled:
        assessed.flags = merge_flags(assessed.flags, combined_rule_flags, model_flags) or None
        return assessed, None
    return customer, None


def build_content_review_state(
    *,
    caller: ReviewModelCaller | None = None,
    store: ContentReviewStore | None = None,
    persist: object | None = None,
) -> ContentReviewState:
    resolved_store = store or ContentReviewStore(persist=persist)
    resolved = caller if caller is not None else AiServiceReviewClient.from_env()
    return ContentReviewState(caller=resolved, store=resolved_store)