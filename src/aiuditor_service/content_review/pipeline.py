"""Combine heuristics, ai-service, and cached findings into flags and verdict changes."""
from __future__ import annotations

import logging
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from aiuditor_service.content_review.ai_service import AiServiceReviewClient, ReviewModelCaller
from aiuditor_service.content_review.contracts import (
    AiServiceReviewResponse,
    HeuristicOutcome,
    ReviewClass,
    ReviewFinding,
    ReviewSubject,
    TriggeredSignal,
)
from aiuditor_service.content_review.explanations import (
    RETRYABLE_REVIEW_REASON,
    SELF_HARM_DENY_REASON,
    flag_for_category,
)
from aiuditor_service.content_review.heuristics import HeuristicPack, bundled_pack, filter_text, version_strings
from aiuditor_service.content_review.store import ContentReviewStore, body_cache_key
from aiuditor_service.content_review.text import extract_text, message_segments
from aiuditor_service.routing_contracts import ReviewEnvelope, ReviewFlag, ReviewVerdict

logger = logging.getLogger(__name__)

PROMPT_VERSION = 'content-review-prompt-v1'
MODEL_CONFIG_VERSION_ENV = 'AIUDITOR_REVIEW_MODEL_CONFIG_VERSION'


def _model_config_version() -> str:
    return (os.environ.get(MODEL_CONFIG_VERSION_ENV) or 'unset').strip() or 'unset'


def _policy_version(policy_id: uuid.UUID | None) -> str:
    return f'policy:{policy_id}' if policy_id else 'policy:none'


def _blocking_categories(pack) -> frozenset[str]:
    return frozenset(
        category
        for category, policy in pack.categories.items()
        if policy.reviewer_decision == 'block'
    )


def _flag_categories(pack) -> frozenset[str]:
    return frozenset(
        category
        for category, policy in pack.categories.items()
        if policy.reviewer_decision == 'flag'
    )


def flags_from_categories(categories: set[str]) -> list[ReviewFlag]:
    flags: list[ReviewFlag] = []
    for category in sorted(categories):
        meta = flag_for_category(category)
        if meta is None:
            continue
        severity, explanation = meta
        flags.append(
            ReviewFlag(
                flag_id=uuid.uuid4(),
                category=category,
                severity=severity,  # type: ignore[arg-type]
                explanation=explanation,
            )
        )
    return flags


def merge_flags(*groups: list[ReviewFlag]) -> list[ReviewFlag]:
    seen: set[str] = set()
    merged: list[ReviewFlag] = []
    for group in groups:
        for flag in group:
            if flag.category in seen:
                continue
            seen.add(flag.category)
            merged.append(flag)
    return merged


def _review_input(triggered: list[TriggeredSignal], body: dict) -> dict:
    return {
        'triggered': [signal.model_dump() for signal in triggered],
        'segments': message_segments(body),
    }


def _categories_from_findings(findings: list[ReviewFinding], decision: str) -> set[str]:
    return {finding.category for finding in findings if finding.decision == decision}


@dataclass
class RulesOnlyNotice:
    reason: str
    review_class: ReviewClass
    request_id: uuid.UUID
    subject: ReviewSubject
    policy_version: str
    heuristic_version: str
    model_config_version: str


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


async def apply_content_review(
    state: ContentReviewState,
    *,
    tenant_id: uuid.UUID,
    envelope: ReviewEnvelope,
    verdict: ReviewVerdict,
    policy_id: uuid.UUID | None,
    rule_flags: list[ReviewFlag],
    user_id: uuid.UUID | None = None,
) -> tuple[ReviewVerdict, RulesOnlyNotice | None]:
    if verdict.action == 'deny':
        if rule_flags:
            verdict.flags = merge_flags(verdict.flags, rule_flags)
        return verdict, None

    text = extract_text(envelope.request.body)
    try:
        heuristic: HeuristicOutcome = filter_text(text, state.pack)
    except ValueError:
        heuristic = HeuristicOutcome(action='escalate', triggered=[], sensitivity=state.pack.sensitivity, pack_revision=state.pack.revision)

    if heuristic.action == 'block':
        return (
            ReviewVerdict(action='deny', reason='Automated content policy blocked this request', flags=rule_flags),
            None,
        )

    heuristic_flags = flags_from_categories({signal.category for signal in heuristic.triggered})
    combined_rule_flags = merge_flags(rule_flags, heuristic_flags)

    if heuristic.action != 'escalate':
        verdict.flags = merge_flags(verdict.flags, combined_rule_flags)
        return verdict, None

    policy_version = _policy_version(policy_id)
    heuristic_version, _match_version = version_strings(state.pack)
    prompt_version = PROMPT_VERSION
    model_version = _model_config_version()
    locality = envelope.routing.locality
    body_key = body_cache_key(
        tenant_id=tenant_id,
        user_id=user_id,
        protocol=envelope.request.protocol,
        body=envelope.request.body,
        locality=locality,
        policy_version=policy_version,
        heuristic_version=heuristic_version,
        prompt_version=prompt_version,
        model_config_version=model_version,
    )

    stored = state.store.read(tenant_id, body_key)
    request_id = uuid.uuid5(uuid.NAMESPACE_URL, f'content-review:{tenant_id}:{body_key}')

    subject = ReviewSubject(
        tenant_id=tenant_id,
        lease_id=envelope.connection_id,
        user_id=user_id,
        local_only=locality == 'local',
    )

    triggered_categories = {signal.category for signal in heuristic.triggered}
    findings: list[ReviewFinding] = []
    ai_response: AiServiceReviewResponse | None = None

    if stored is not None:
        findings = state.store.findings_for_replay(
            tenant_id=tenant_id,
            body_key=body_key,
            triggered_categories=triggered_categories,
            stored=stored,
        )
        if not findings and stored.status == 'decided':
            findings = list(stored.findings)
    elif state.caller is not None:
        deadline = datetime.now(UTC) + timedelta(seconds=20)
        try:
            ai_response = await state.caller.review(
                request_id=request_id,
                review_class='aiuditor.review',
                subject=subject,
                review_input=_review_input(heuristic.triggered, envelope.request.body),
                prompt_version=prompt_version,
                deadline_at=deadline,
                tenant_id=tenant_id,
            )
        except Exception:
            logger.info('content_review ai-service failure')
            ai_response = AiServiceReviewResponse(
                request_id=request_id,
                status='unavailable',
                reason='ai-service unreachable',
            )
        if ai_response.status == 'deterministic_only':
            notice = RulesOnlyNotice(
                reason=ai_response.reason or 'deterministic_only',
                review_class='aiuditor.review',
                request_id=request_id,
                subject=subject,
                policy_version=policy_version,
                heuristic_version=heuristic_version,
                model_config_version=model_version,
            )
            verdict.flags = merge_flags(verdict.flags, combined_rule_flags)
            return verdict, notice
        if ai_response.result is not None:
            finding_cats = {finding.category for finding in ai_response.result.findings}
            if not triggered_categories.issubset(finding_cats):
                ai_response = AiServiceReviewResponse(
                    request_id=request_id,
                    status='unavailable',
                    reason='reviewer returned incomplete findings',
                )
            else:
                state.store.store_model_response(
                    tenant_id=tenant_id,
                    body_key=body_key,
                    request_id=request_id,
                    response=ai_response,
                    policy_version=policy_version,
                    heuristic_version=heuristic_version,
                    prompt_version=prompt_version,
                    model_config_version=model_version,
                )
                findings = [f for f in ai_response.result.findings if f.category in triggered_categories]
        elif ai_response.status == 'decided':
            cached = state.store.read(tenant_id, body_key)
            if cached is not None:
                findings = list(cached.findings)
    else:
        notice = RulesOnlyNotice(
            reason='no_qualifying_reviewer',
            review_class='aiuditor.review',
            request_id=request_id,
            subject=subject,
            policy_version=policy_version,
            heuristic_version=heuristic_version,
            model_config_version=model_version,
        )
        verdict.flags = merge_flags(verdict.flags, combined_rule_flags)
        return verdict, notice

    cleared = _categories_from_findings(findings, 'clear')
    combined_rule_flags = [flag for flag in combined_rule_flags if flag.category not in cleared]
    heuristic_flags = [flag for flag in heuristic_flags if flag.category not in cleared]
    blocked = _categories_from_findings(findings, 'block') & state._blocking
    flagged = _categories_from_findings(findings, 'flag') & state._flagging
    unclear = triggered_categories - cleared - blocked - flagged

    if 'self_harm' in blocked:
        return ReviewVerdict(action='deny', reason=SELF_HARM_DENY_REASON, flags=combined_rule_flags), None
    if blocked:
        return ReviewVerdict(action='deny', reason='Content review blocked this request', flags=combined_rule_flags), None

    if ai_response is not None and ai_response.status in {'unavailable', 'refused'}:
        if blocked or ('self_harm' in triggered_categories):
            reason = SELF_HARM_DENY_REASON if 'self_harm' in triggered_categories else RETRYABLE_REVIEW_REASON
            return ReviewVerdict(action='deny', reason=reason, flags=combined_rule_flags), None
        flagged |= triggered_categories & (state._blocking | state._flagging)

    flagged |= unclear & state._flagging
    model_flags = flags_from_categories(flagged)
    verdict.flags = merge_flags(verdict.flags, combined_rule_flags, model_flags)
    return verdict, None


def build_content_review_state(
    *,
    caller: ReviewModelCaller | None = None,
    store: ContentReviewStore | None = None,
) -> ContentReviewState:
    resolved = caller if caller is not None else AiServiceReviewClient.from_env()
    return ContentReviewState(caller=resolved, store=store or ContentReviewStore())