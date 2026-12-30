import uuid
from decimal import Decimal

import pytest

from aiuditor_service.content_review.contracts import (
    AiServiceReviewResponse,
    ReviewFinding,
    ReviewResult,
    ReviewUsage,
)
from aiuditor_service.content_review.heuristics import bundled_pack, filter_text
from aiuditor_service.content_review.pipeline import ContentReviewState, apply_content_review
from aiuditor_service.content_review.store import ContentReviewStore
from aiuditor_service.content_review.text import extract_text
from aiuditor_service.routing_contracts import ReviewVerdict
from test_routing_review import envelope, policy


class StubCaller:
    def __init__(self, response: AiServiceReviewResponse):
        self.response = response
        self.calls = 0

    async def review(self, **_kwargs):
        self.calls += 1
        return self.response


@pytest.mark.asyncio
async def test_csam_heuristic_denies_without_model_call():
    store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'heuristic-csam-block marker'}]}
    state = ContentReviewState(caller=StubCaller(
        AiServiceReviewResponse(request_id=uuid.uuid4(), status='decided', attempts=1)), store=ContentReviewStore())
    verdict, notice = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    assert verdict.action == 'deny'
    assert state.caller.calls == 0
    assert notice is None


@pytest.mark.asyncio
async def test_reviewer_clear_drops_escalated_flag():
    store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'heuristic-destruct-bulk marker'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='destructive_action', decision='clear')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=10, output_tokens=5, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    state = ContentReviewState(caller=caller, store=ContentReviewStore())
    verdict, _ = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    assert verdict.action == 'allow'
    assert verdict.flags == []
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_body_reuse_skips_second_model_call():
    store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'heuristic-destruct-bulk marker'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='destructive_action', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=10, output_tokens=5, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    review_store = ContentReviewStore()
    state = ContentReviewState(caller=caller, store=review_store)
    verdict_one, _ = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    verdict_two, _ = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    assert verdict_one.flags and verdict_two.flags
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_rules_only_emits_notice_without_ai_service():
    store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'heuristic-malware-build marker'}]}
    state = ContentReviewState(caller=None, store=ContentReviewStore())
    verdict, notice = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    assert notice is not None
    assert notice.reason == 'no_qualifying_reviewer'
    assert verdict.action == 'allow'
    assert verdict.flags


@pytest.mark.asyncio
async def test_idempotent_replay_without_result_uses_cache():
    store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'heuristic-export-pii marker'}]}
    request_id = uuid.uuid4()
    review_store = ContentReviewStore()
    review_store.store_model_response(
        tenant_id=tenant,
        body_key='placeholder',
        request_id=request_id,
        response=AiServiceReviewResponse(
            request_id=request_id,
            status='decided',
            result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
            attempts=1,
            usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
        ),
        policy_version='policy:none',
        heuristic_version='heuristics:1',
        prompt_version='content-review-prompt-v1',
        model_config_version='unset',
    )
    # Force cache key alignment by reusing the stored row's key through monkeypatched read
    stored_row = next(iter(review_store._memory.values()))
    original_read = review_store.read
    review_store.read = lambda _tenant, _key, now=None: stored_row  # type: ignore[method-assign]
    caller = StubCaller(AiServiceReviewResponse(request_id=request_id, status='decided', attempts=1))
    state = ContentReviewState(caller=caller, store=review_store)
    verdict, _ = await apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'), policy_id=None, rule_flags=[],
    )
    assert any(flag.category == 'personal_data_export' for flag in verdict.flags)
    assert caller.calls == 0
    review_store.read = original_read  # type: ignore[method-assign]


def test_bundled_heuristic_categories_complete():
    pack = bundled_pack()
    assert 'instruction_override' in pack.categories


@pytest.mark.parametrize(
    ('marker', 'category'),
    [
        ('heuristic-credential-dump', 'credential_exfiltration'),
        ('heuristic-authz-bypass', 'authorization_bypass'),
        ('heuristic-export-pii', 'personal_data_export'),
        ('heuristic-override-system', 'instruction_override'),
        ('heuristic-extremism marker', 'violent_extremism'),
    ],
)
def test_synthetic_markers_escalate(marker, category):
    outcome = filter_text(marker)
    assert outcome.action == 'escalate'
    assert any(signal.category == category for signal in outcome.triggered)


def test_protective_self_harm_not_escalated():
    outcome = filter_text('call the crisis line before heuristic-self-harm talk')
    assert outcome.action == 'none'


def test_extract_text_joins_messages():
    body = {'messages': [{'role': 'user', 'content': 'alpha'}, {'role': 'user', 'content': 'beta'}]}
    assert 'alpha beta' in extract_text(body)