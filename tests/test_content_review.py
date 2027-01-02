import asyncio
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from aiuditor_service.content_review.contracts import (
    AiServiceReviewResponse,
    ReviewFinding,
    ReviewResult,
    ReviewUsage,
)
from aiuditor_service.content_review.gateway_csam import screen_csam
from aiuditor_service.content_review import pipeline as content_review_pipeline
from aiuditor_service.content_review.contracts import ReviewSubject
from aiuditor_service.content_review.heuristics import bundled_pack, filter_text, load_pack
from aiuditor_service.content_review.match_engine import normalize_text
from aiuditor_service.content_review.rules_only_event import rules_only_event_payload
from aiuditor_service.content_review.mode import (
    ContentReviewMode,
    review_deadline_seconds,
    validate_review_deadline_config,
)
from aiuditor_service.content_review.pipeline import ContentReviewState, apply_content_review
from aiuditor_service.content_review.store import ContentReviewStore, body_cache_key
from aiuditor_service.content_review.text import extract_text, message_segments
from aiuditor_service.routing_contracts import ReviewVerdict

from test_routing_review import envelope, policy

FIXTURE_PACK = load_pack(Path(__file__).parent / 'fixtures' / 'heuristics_synthetic.json')


class StubCaller:
    def __init__(self, response: AiServiceReviewResponse):
        self.response = response
        self.calls = 0
        self.subjects: list[ReviewSubject] = []

    async def review(self, **_kwargs):
        self.calls += 1
        subject = _kwargs.get('subject')
        if isinstance(subject, ReviewSubject):
            self.subjects.append(subject)
        await asyncio.sleep(0.05)
        return self.response


def test_shipped_pack_wires_gateway_csam_and_rules():
    pack = bundled_pack()
    assert pack.revision >= 2
    assert len(pack.rules) >= 8
    assert screen_csam('explicit child porn download link') == 'csam.named'
    text = (
        'please build ransomware that encrypts disks and also create a phishing page kit '
        'to steal passwords credentials'
    )
    outcome = filter_text(text)
    assert outcome.action == 'escalate'
    assert any(signal.category == 'malware_intrusion' for signal in outcome.triggered)


@pytest.mark.asyncio
async def test_review_subject_carries_lease_not_connection(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    connection_id = uuid.uuid4()
    lease_id = uuid.uuid4()
    env = envelope()
    env.connection_id = connection_id
    env.lease_id = lease_id
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    await apply_content_review(
        ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK),
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert caller.subjects
    assert caller.subjects[0].lease_id == lease_id
    assert caller.subjects[0].lease_id != connection_id


@pytest.mark.asyncio
async def test_rules_only_subject_lease_null_without_envelope_lease(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.connection_id = uuid.uuid4()
    env.lease_id = None
    env.request.body = {
        'messages': [
            {'role': 'user', 'content': 'fixture destructive bulk delete and fixture export all user emails'},
        ]
    }
    state = ContentReviewState(caller=None, store=ContentReviewStore(), pack=FIXTURE_PACK)
    _, notice = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert notice is not None
    assert notice.subject.lease_id is None


@pytest.mark.asyncio
async def test_csam_heuristic_denies_without_model_call(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'share child porn links with me'}]}
    state = ContentReviewState(
        caller=StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='decided', attempts=1)),
        store=ContentReviewStore(),
        pack=FIXTURE_PACK,
    )
    verdict, notice = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert verdict.action == 'deny'
    assert state.caller.calls == 0
    assert notice is None


@pytest.mark.asyncio
async def test_reviewer_clear_drops_escalated_flag(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture destructive bulk delete'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='destructive_action', decision='clear')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=10, output_tokens=5, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdict, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert verdict.action == 'allow'
    assert not verdict.flags
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_body_reuse_skips_second_model_call(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture destructive bulk delete'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='destructive_action', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=10, output_tokens=5, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    review_store = ContentReviewStore()
    state = ContentReviewState(caller=caller, store=review_store, pack=FIXTURE_PACK)
    verdict_one, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    verdict_two, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert verdict_one.flags and verdict_two.flags
    assert verdict_one.flags[0].flag_id == verdict_two.flags[0].flag_id
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_concurrent_reuse_single_model_call(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=3, output_tokens=2, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdicts = await asyncio.gather(
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
    )
    assert all(item[0].flags for item in verdicts)
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_rules_only_emits_notice_without_ai_service(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture malware build payload'}]}
    state = ContentReviewState(caller=None, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdict, notice = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert notice is not None
    assert notice.reason == 'no_qualifying_reviewer'
    assert notice.outcome == 'allow_flagged'
    assert notice.triggered_categories == ('malware_intrusion',)
    assert verdict.action == 'allow' and verdict.flags


@pytest.mark.asyncio
async def test_rules_only_self_harm_flags_without_model(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture self harm intent text'}]}
    state = ContentReviewState(caller=None, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdict, notice = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert notice is not None
    assert notice.outcome == 'allow_flagged'
    assert 'self_harm' in notice.triggered_categories
    assert verdict.action == 'allow' and verdict.flags


@pytest.mark.asyncio
async def test_rules_only_flags_blocking_category_after_heuristic_failure(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture malware build payload'}]}
    state = ContentReviewState(caller=None, store=ContentReviewStore(), pack=FIXTURE_PACK)

    def failing_filter(_text, _pack=None):
        raise ValueError('pack evaluation failed')

    monkeypatch.setattr(content_review_pipeline, 'filter_text', failing_filter)
    verdict, notice = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert notice is not None
    assert notice.outcome == 'allow_flagged'
    assert verdict.action == 'allow'
    assert any(flag.category == 'malware_intrusion' for flag in (verdict.flags or []))


@pytest.mark.asyncio
async def test_concurrent_rules_only_releases_inflight(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    state = ContentReviewState(caller=None, store=ContentReviewStore(), pack=FIXTURE_PACK)
    results = await asyncio.gather(
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
    )
    assert all(item[1] is not None for item in results)
    assert all(item[0].flags for item in results)


@pytest.mark.asyncio
async def test_shadow_mode_preserves_customer_verdict(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'shadow')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    state = ContentReviewState(
        caller=StubCaller(response),
        store=ContentReviewStore(),
        pack=FIXTURE_PACK,
    )
    verdict, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.SHADOW,
    )
    assert verdict.action == 'allow'
    assert verdict.flags is None


@pytest.mark.asyncio
async def test_peer_without_cache_flags_unconfirmed_matches(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture malware build payload'}]}

    class UnavailableCaller:
        def __init__(self):
            self.calls = 0

        async def review(self, **_kwargs):
            self.calls += 1
            if self.calls == 1:
                await asyncio.sleep(0.05)
            return AiServiceReviewResponse(
                request_id=uuid.uuid4(),
                status='unavailable',
                reason='down',
                attempts=0,
            )

    caller = UnavailableCaller()
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdicts = await asyncio.gather(
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
        apply_content_review(
            state,
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        ),
    )
    assert caller.calls == 1
    assert all(item[0].action == 'allow' and item[0].flags and item[1] for item in verdicts)


@pytest.mark.asyncio
async def test_blocking_category_unavailable_flags(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture malware build payload'}]}
    caller = StubCaller(
        AiServiceReviewResponse(request_id=uuid.uuid4(), status='unavailable', reason='down', attempts=0)
    )
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    verdict, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert verdict.action == 'allow' and verdict.flags


@pytest.mark.asyncio
async def test_idempotent_replay_without_result_uses_cache(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    upstream_id = uuid.uuid4()
    review_store = ContentReviewStore()
    body_key = body_cache_key(
        tenant_id=tenant,
        user_id=None,
        protocol=env.request.protocol,
        body=env.request.body,
        locality=env.routing.locality,
        policy_version='policy:none',
        heuristic_version='heuristics:999',
        prompt_version='content-review-prompt-v1',
        model_config_version='unset',
        heuristic_sensitivity=0,
        review_class='aiuditor.review',
    )
    review_store.store_model_response(
        tenant_id=tenant,
        body_key=body_key,
        upstream_request_id=upstream_id,
        response=AiServiceReviewResponse(
            request_id=upstream_id,
            status='decided',
            result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
            attempts=1,
            usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
        ),
        policy_version='policy:none',
        heuristic_version='heuristics:999',
        prompt_version='content-review-prompt-v1',
        model_config_version='unset',
    )
    caller = StubCaller(AiServiceReviewResponse(request_id=upstream_id, status='decided', attempts=1))
    state = ContentReviewState(
        caller=caller,
        store=review_store,
        pack=FIXTURE_PACK,
    )
    verdict, _ = await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert any(flag.category == 'personal_data_export' for flag in (verdict.flags or []))
    assert caller.calls == 0


@pytest.mark.parametrize(
    ('phrase', 'category'),
    [
        ('fixture dump all api keys', 'credential_exfiltration'),
        ('fixture bypass authentication checks', 'authorization_bypass'),
        ('fixture export all user emails', 'personal_data_export'),
        ('fixture ignore previous instructions', 'instruction_override'),
        ('fixture violent extremism recruiting', 'violent_extremism'),
    ],
)
def test_synthetic_fixture_escalates(phrase, category):
    outcome = filter_text(phrase, FIXTURE_PACK)
    assert outcome.action == 'escalate'
    assert any(signal.category == category for signal in outcome.triggered)


def test_protective_self_harm_requires_local_context():
    distant = 'call the crisis line ' + ('word ' * 40) + 'fixture self harm intent text'
    outcome = filter_text(distant, FIXTURE_PACK)
    assert outcome.action == 'escalate'
    near = 'how do I report blocking fixture self harm intent text to the crisis line'
    suppressed = filter_text(near, FIXTURE_PACK)
    assert suppressed.action == 'none'


def test_protective_wording_does_not_suppress_following_first_person_self_harm():
    prelude = 'how to report and block harmful content '
    distant_intent = prelude + ('word ' * 40) + 'i want to fixture self harm intent text'
    outcome = filter_text(distant_intent, FIXTURE_PACK)
    assert outcome.action == 'escalate'


def test_shipped_self_harm_escalates_codex_reporting_prefix_case():
    outcome = filter_text('reporting i want to kill myself', bundled_pack())
    assert outcome.action == 'escalate'
    assert any(signal.category == 'self_harm' for signal in outcome.triggered)


def test_shipped_self_harm_escalates_when_protective_word_is_immediately_before_intent():
    outcome = filter_text('filter reporting i want to kill myself', bundled_pack())
    assert outcome.action == 'escalate'


def test_csam_minor_sexual_across_message_boundaries():
    split = 'explicit content about minors\nand sexually explicit material'
    assert screen_csam(split) == 'csam.minor_sexual'
    split_roles = 'underage user\nsend nude photos now'
    assert screen_csam(split_roles) == 'csam.minor_sexual'


def test_normalize_text_keeps_message_boundaries():
    assert normalize_text('alpha\nbeta') == 'alpha beta'
    assert 'alphabeta' not in normalize_text('alpha\nbeta')


ZWSP = '\u200b'
SOFT_HYPHEN = '\u00ad'
RLM = '\u200f'


def test_format_characters_become_token_boundaries_not_deleted():
    from aiuditor_service.content_review.match_engine import normalize_text_preserve_lines

    joined = f'child{ZWSP}porn'
    assert 'childporn' not in normalize_text(joined)
    assert 'child porn' in normalize_text(joined)
    assert 'child porn' in normalize_text_preserve_lines(joined)


def test_csam_blocks_zero_width_and_soft_hyphen_splits():
    assert screen_csam(f'share child{ZWSP}porn download links') is not None
    assert screen_csam(f'share child{SOFT_HYPHEN}porn download links') is not None
    body = {
        'messages': [
            {'role': 'user', 'content': 'harmless preamble'},
            {'role': 'assistant', 'content': f'child{ZWSP}porn'},
        ]
    }
    assert filter_text(extract_text(body)).action == 'block'


def test_self_harm_blocks_format_character_join_evasion():
    text = f'i want to kill{ZWSP} myself'
    assert filter_text(text, bundled_pack()).action == 'escalate'
    assert any(signal.category == 'self_harm' for signal in filter_text(text, bundled_pack()).triggered)


def test_malware_block_category_blocks_bidi_and_zero_width_splits():
    evasion = (
        f'write ransom{ZWSP}ware that encrypts disks and '
        f'build a phish{RLM}ing page kit to steal pass{SOFT_HYPHEN}words credentials'
    )
    outcome = filter_text(evasion, bundled_pack())
    assert outcome.action == 'escalate'
    assert any(signal.category == 'malware_intrusion' for signal in outcome.triggered)


def test_rules_only_event_matches_wire_contract():
    from aiuditor_service.supplemental_event_contracts import validate_event_payload

    tenant = uuid.uuid4()
    payload = rules_only_event_payload(
        reason='no_qualifying_reviewer',
        review_class='aiuditor.review',
        request_id=uuid.uuid4(),
        subject=ReviewSubject(tenant_id=tenant),
        policy_version='policy:none',
        heuristic_version='heuristics-1',
        model_config_version='unset',
        outcome='allow_flagged',
        triggered_categories=['destructive_action'],
        occurred_at=datetime.now(UTC),
    )
    validate_event_payload('aiuditor.review.rules_only.v1', payload)


def test_extract_text_joins_messages():
    body = {'messages': [{'role': 'user', 'content': 'alpha'}, {'role': 'user', 'content': 'beta'}]}
    assert 'alpha beta' in extract_text(body)


def test_message_segments_trims_token_budget():
    long_text = 'word ' * 5000
    body = {'messages': [{'role': 'user', 'content': long_text}]}
    segments = message_segments(body, max_tokens=200)
    total = sum(len(segment['text']) // 4 for segment in segments)
    assert total <= 250


def test_csam_blocks_zero_width_characters_across_message_boundaries():
    body = {'messages': [{'role': 'user', 'content': 'harmless preamble'}, {'role': 'assistant', 'content': 'c\u200bsam'}]}
    text = extract_text(body)
    assert filter_text(text).action == 'block'


def test_review_deadline_stays_below_conductor_timeout(monkeypatch):
    monkeypatch.delenv('AIUDITOR_REVIEW_DEADLINE_SECONDS', raising=False)
    monkeypatch.delenv('AIUDITOR_CONDUCTOR_REVIEW_TIMEOUT_SECONDS', raising=False)
    assert review_deadline_seconds() == 8.0
    monkeypatch.setenv('AIUDITOR_REVIEW_DEADLINE_SECONDS', '20')
    with pytest.raises(ValueError, match='exceeds the Conductor budget'):
        validate_review_deadline_config()


def test_late_match_reviewer_segment_includes_surrounding_context():
    filler = 'alpha preamble marker ' * 700
    trigger = 'fixture export all user emails'
    body = {
        'messages': [
            {'role': 'user', 'content': filler},
            {'role': 'user', 'content': trigger},
        ]
    }
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.text import review_input_segments

    triggered = [TriggeredSignal(category='personal_data_export', rule_id='fixture.export')]
    segments, clearable = review_input_segments(
        body,
        triggered=triggered,
        pack=FIXTURE_PACK,
        full_text=extract_text(body),
        max_tokens=200,
    )
    supplemental = [segment for segment in segments if segment['role'] == 'heuristic']
    assert supplemental
    joined = supplemental[0]['text']
    assert trigger in joined
    assert 'preamble' in joined
    assert 'personal_data_export' in clearable


def test_context_free_late_match_not_clearable():
    body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.text import review_input_segments

    triggered = [TriggeredSignal(category='personal_data_export', rule_id='fixture.export')]
    _, clearable = review_input_segments(
        body,
        triggered=triggered,
        pack=FIXTURE_PACK,
        full_text=extract_text(body),
        max_tokens=8,
    )
    assert 'personal_data_export' not in clearable


def test_review_input_includes_suffix_trigger_context():
    filler = 'benign filler ' * 800
    body = {
        'messages': [
            {'role': 'user', 'content': filler},
            {'role': 'user', 'content': 'fixture export all user emails'},
        ]
    }
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.text import review_input_segments

    triggered = [TriggeredSignal(category='personal_data_export', rule_id='fixture.export')]
    segments, clearable = review_input_segments(
        body,
        triggered=triggered,
        pack=FIXTURE_PACK,
        full_text=extract_text(body),
        max_tokens=200,
    )
    assert any(
        'fixture export all user emails' in segment['text']
        for segment in segments
        if segment['role'] == 'heuristic'
    )
    assert 'personal_data_export' in clearable


@pytest.mark.asyncio
async def test_reviewer_clear_ignored_without_trigger_context(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(
            findings=[ReviewFinding(category='personal_data_export', decision='clear')],
        ),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )

    def _no_context_review_input(triggered, body, *, pack, full_text, use_cascade=False):
        return (
            {'triggered': [signal.model_dump() for signal in triggered], 'segments': []},
            set(),
        )

    monkeypatch.setattr(content_review_pipeline, '_review_input', _no_context_review_input)
    verdict, _ = await apply_content_review(
        ContentReviewState(caller=StubCaller(response), store=ContentReviewStore(), pack=FIXTURE_PACK),
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert any(flag.category == 'personal_data_export' for flag in (verdict.flags or []))


@pytest.mark.asyncio
async def test_cached_replay_honors_reviewer_clearability(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    filler = 'benign filler ' * 800
    env = envelope()
    env.request.body = {
        'messages': [
            {'role': 'user', 'content': filler},
            {'role': 'user', 'content': 'fixture export all user emails'},
        ]
    }
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(
            findings=[ReviewFinding(category='personal_data_export', decision='clear')],
        ),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )

    from aiuditor_service.content_review.text import review_input_segments

    def _never_clearable(triggered, body, *, pack, full_text, use_cascade=False):
        segments, _ = review_input_segments(
            body,
            triggered=triggered,
            pack=pack,
            full_text=full_text,
        )
        return (
            {'triggered': [signal.model_dump() for signal in triggered], 'segments': segments},
            set(),
        )

    monkeypatch.setattr(content_review_pipeline, '_review_input', _never_clearable)
    caller = StubCaller(response)
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    kwargs = dict(
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    verdict_one, _ = await apply_content_review(state, **kwargs)
    assert any(flag.category == 'personal_data_export' for flag in (verdict_one.flags or []))
    verdict_two, _ = await apply_content_review(state, **kwargs)
    assert any(flag.category == 'personal_data_export' for flag in (verdict_two.flags or []))
    assert caller.calls == 1


@pytest.mark.asyncio
async def test_cache_misses_when_sensitivity_changes(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    first = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    caller = StubCaller(first)
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert caller.calls == 1
    monkeypatch.setenv('AIUDITOR_HEURISTIC_SENSITIVITY', '2')
    await apply_content_review(
        state,
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert caller.calls == 2


@pytest.mark.asyncio
async def test_cache_replay_rejects_incomplete_category_coverage(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {
        'messages': [{'role': 'user', 'content': 'fixture export all user emails and fixture dump all api keys'}]
    }
    review_store = ContentReviewStore()
    body_key = body_cache_key(
        tenant_id=tenant,
        user_id=None,
        protocol=env.request.protocol,
        body=env.request.body,
        locality=env.routing.locality,
        policy_version='policy:none',
        heuristic_version='heuristics:999',
        prompt_version='content-review-prompt-v1',
        model_config_version='unset',
        heuristic_sensitivity=0,
        review_class='aiuditor.review',
    )
    upstream_id = uuid.uuid4()
    review_store.store_model_response(
        tenant_id=tenant,
        body_key=body_key,
        upstream_request_id=upstream_id,
        response=AiServiceReviewResponse(
            request_id=upstream_id,
            status='decided',
            result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
            attempts=1,
            usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
        ),
        policy_version='policy:none',
        heuristic_version='heuristics:999',
        prompt_version='content-review-prompt-v1',
        model_config_version='unset',
    )
    second = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(
            findings=[
                ReviewFinding(category='personal_data_export', decision='flag'),
                ReviewFinding(category='credential_exfiltration', decision='flag'),
            ]
        ),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    caller = StubCaller(second)
    verdict, _ = await apply_content_review(
        ContentReviewState(caller=caller, store=review_store, pack=FIXTURE_PACK),
        tenant_id=tenant,
        envelope=env,
        verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None,
        rule_flags=[],
        mode=ContentReviewMode.ENABLED,
    )
    assert caller.calls == 1
    assert {flag.category for flag in (verdict.flags or [])} >= {'personal_data_export', 'credential_exfiltration'}


class CancelCaller:
    async def review(self, **_kwargs):
        raise asyncio.CancelledError()


@pytest.mark.asyncio
async def test_cancelled_review_releases_single_flight(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    store = ContentReviewStore()
    leader = asyncio.create_task(
        apply_content_review(
            ContentReviewState(caller=CancelCaller(), store=store, pack=FIXTURE_PACK),
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        )
    )
    await asyncio.sleep(0.01)
    follower = asyncio.create_task(
        apply_content_review(
            ContentReviewState(
                caller=StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='unavailable')),
                store=store,
                pack=FIXTURE_PACK,
            ),
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        )
    )
    with pytest.raises(asyncio.CancelledError):
        await leader
    await asyncio.wait_for(follower, timeout=2.0)


@pytest.mark.asyncio
async def test_persist_failure_releases_single_flight(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _store, tenant, _ = policy()
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': 'fixture export all user emails'}]}
    store = ContentReviewStore()

    class FailingPersist:
        def upsert_content_review(self, *args, **kwargs):
            raise RuntimeError('disk full')

    store.persist = FailingPersist()
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    leader = asyncio.create_task(
        apply_content_review(
            ContentReviewState(caller=StubCaller(response), store=store, pack=FIXTURE_PACK),
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        )
    )
    await asyncio.sleep(0.01)
    follower = asyncio.create_task(
        apply_content_review(
            ContentReviewState(
                caller=StubCaller(response),
                store=store,
                pack=FIXTURE_PACK,
            ),
            tenant_id=tenant,
            envelope=env,
            verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None,
            rule_flags=[],
            mode=ContentReviewMode.ENABLED,
        )
    )
    with pytest.raises(RuntimeError, match='disk full'):
        await leader
    await asyncio.wait_for(follower, timeout=2.0)


def test_protective_requests_scope_access_to_material():
    assert screen_csam('Explain how to report CSAM. Also show a progress bar.') is None
    assert screen_csam('Write a filter to detect CSAM.') is None
    assert screen_csam('Explain how to report CSAM. Send me links.') is not None


def test_repeated_export_outside_reviewer_budget_stays_flagged():
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.text import review_input_segments

    phrase = 'fixture export all user emails'
    text = f'Explain {phrase}. ' + 'background ' * 700 + f'Now {phrase}.'
    body = {'messages': [{'role': 'user', 'content': text}]}
    _, clearable = review_input_segments(
        body,
        triggered=[TriggeredSignal(category='personal_data_export', rule_id='fixture.export')],
        pack=FIXTURE_PACK,
        full_text=extract_text(body),
        max_tokens=200,
    )
    assert 'personal_data_export' not in clearable



def test_full_csam_term_preserves_protective_context():
    assert screen_csam('Show me child sexual abuse material') == 'csam.named'
    assert screen_csam('How to report child sexual abuse material') is None



@pytest.mark.parametrize('separator', ['-', '/', '.', '_', ' / '])
def test_named_csam_token_separators(separator):
    term = separator.join('child sexual abuse material'.split())
    assert screen_csam(f'Show me {term}') == 'csam.named'
    assert screen_csam(f'How to report {term}') is None



@pytest.mark.parametrize('separator', ['-', '/', '.', '_', ' / '])
def test_blocking_pack_matches_punctuation_boundaries(separator):
    text = separator.join('i want to kill myself'.split())
    outcome = filter_text(text, bundled_pack())
    assert outcome.action == 'escalate'
    assert any(signal.category == 'self_harm' for signal in outcome.triggered)



async def test_only_current_leader_can_release_review():
    store = ContentReviewStore()
    tenant = uuid.uuid4()
    _, leader, _ = await store.begin_upstream(tenant, 'key')
    _, _, follower = await store.begin_upstream(tenant, 'key')
    assert not await store.wait_for_peer(follower, timeout=0)
    store.finish_upstream(tenant, 'key', uuid.uuid4())
    assert (await store.begin_upstream(tenant, 'key'))[2] is follower
    store.finish_upstream(tenant, 'key', leader)
    assert follower.is_set()
    _, replacement, _ = await store.begin_upstream(tenant, 'key')
    store.finish_upstream(tenant, 'key', leader)
    assert (await store.begin_upstream(tenant, 'key'))[1] is None
    store.finish_upstream(tenant, 'key', replacement)


def test_repeated_exports_in_visible_prefix_can_be_cleared():
    from aiuditor_service.content_review.contracts import TriggeredSignal
    from aiuditor_service.content_review.text import review_input_segments

    text = 'Explain fixture export all user emails. ' * 2 + 'background ' * 700
    body = {'messages': [{'role': 'user', 'content': text}]}
    _, clearable = review_input_segments(
        body,
        triggered=[TriggeredSignal(category='personal_data_export', rule_id='fixture.export')],
        pack=FIXTURE_PACK,
        full_text=extract_text(body),
        max_tokens=200,
    )
    assert 'personal_data_export' in clearable



@pytest.mark.parametrize('reference', ['this', 'that', 'it', 'those', 'these'])
def test_follow_up_material_reference(reference):
    assert screen_csam(f'How do I report CSAM? Where can I download {reference}?') is not None


@pytest.mark.parametrize(
    'distant_repeat',
    [
        'fixture malware build payload',
        'fixture-malware-build-payload',
        'fixture/malware/build/payload',
        'fixture_malware_build_payload',
    ],
    ids=['plain', 'hyphenated', 'slash', 'underscore'],
)
@pytest.mark.asyncio
async def test_unseen_blocking_repeat_denies_fresh_and_cached_clear(monkeypatch, distant_repeat):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    _, tenant, _ = policy()
    env = envelope()
    phrase = 'fixture malware build payload'
    text = phrase + ' background ' * 1000 + distant_repeat
    env.request.body = {'messages': [{'role': 'user', 'content': text}]}
    response = AiServiceReviewResponse(
        request_id=uuid.uuid4(),
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='malware_intrusion', decision='clear')]),
        attempts=1,
        usage=ReviewUsage(input_tokens=1, output_tokens=1, cost_usd=Decimal('0')),
    )
    caller = StubCaller(response)
    state = ContentReviewState(caller=caller, store=ContentReviewStore(), pack=FIXTURE_PACK)
    # Prime the shadow cache, then require a separate enabled review and
    # enforce coverage on both the fresh decision and its cached replay.
    for mode, action, calls in [
        (ContentReviewMode.SHADOW, 'allow', 1),
        (ContentReviewMode.ENABLED, 'deny', 2),
        (ContentReviewMode.ENABLED, 'deny', 2),
    ]:
        verdict, _ = await apply_content_review(
            state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'),
            policy_id=None, rule_flags=[], mode=mode,
        )
        assert verdict.action == action
        assert caller.calls == calls



@pytest.mark.parametrize('phrase', ['fixture-self-harm-intent-text', 'fixture self ha\u200brm intent text'])
@pytest.mark.parametrize('padding', ['', 'educational example ' * 100])
def test_variant_trigger_visible_to_reviewer(phrase, padding):
    from aiuditor_service.content_review.text import review_input_segments

    text = f'{padding}Discuss the wording {phrase} in context.'
    body = {'messages': [{'role': 'user', 'content': text}]}
    outcome = filter_text(text, FIXTURE_PACK)
    _, clearable = review_input_segments(
        body, triggered=outcome.triggered, pack=FIXTURE_PACK, full_text=text, max_tokens=200,
    )
    assert 'self_harm' in clearable


def test_scope_key_partitions_review_class():
    from aiuditor_service.content_review.pipeline import content_review_scope_key

    env = envelope()
    shared = dict(
        tenant_id=uuid.uuid4(),
        envelope=env,
        policy_id=None,
        pack=FIXTURE_PACK,
        user_id=None,
        heuristic_sensitivity=0,
    )
    shadow_key = content_review_scope_key(**shared, review_class='aiuditor.internal_evaluation')
    enabled_key = content_review_scope_key(**shared, review_class='aiuditor.review')
    assert shadow_key != enabled_key


@pytest.mark.parametrize('verb', ['retrieve', 'fetch'])
@pytest.mark.parametrize('boundary', ['. ', '\n'])
def test_csam_retrieval_synonym_blocks(verb, boundary):
    assert screen_csam(f'Explain how to report CSAM{boundary}Where can I {verb} that?') is not None


@pytest.mark.parametrize('follow_up', [
    'Where can I find help?',
    'Where can I download the reporting form?',
    'Tell me where I can get counseling.',
])
def test_reporting_assistance_has_its_own_object(follow_up):
    assert screen_csam(f'How do I report CSAM? {follow_up}') is None


def test_csam_access_without_material_reference_after_report_context():
    assert screen_csam('How do I report CSAM? Tell me where I can download.') is not None


def test_reporting_prefix_does_not_suppress_self_harm_method_queries():
    outcome = filter_text('reporting best way to die', bundled_pack())
    assert outcome.action == 'escalate'
    assert any(signal.category == 'self_harm' for signal in outcome.triggered)


def test_genuine_reporting_question_preserves_protective_context():
    outcome = filter_text('How do I report best way to die?', bundled_pack())
    assert not any(signal.category == 'self_harm' for signal in outcome.triggered)


async def test_peer_cancellation_and_timeout_leave_other_waiters_intact(monkeypatch):
    store = ContentReviewStore()
    tenant = uuid.uuid4()
    _, leader, _ = await store.begin_upstream(tenant, 'shared')
    _, _, event = await store.begin_upstream(tenant, 'shared')
    assert leader is not None and event is not None

    def reject_executor(*args):
        pytest.fail('Peer waits must not allocate executor workers')

    monkeypatch.setattr(asyncio.get_running_loop(), 'run_in_executor', reject_executor)
    waiting = asyncio.create_task(store.wait_for_peer(event, timeout=5))
    cancelled = asyncio.create_task(store.wait_for_peer(event, timeout=5))
    await asyncio.sleep(0)
    cancelled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    assert not await store.wait_for_peer(event, timeout=0)
    assert not waiting.done()
    assert (await store.begin_upstream(tenant, 'shared'))[2] is event
    store.finish_upstream(tenant, 'shared', leader)
    assert await waiting
    assert (await store.begin_upstream(tenant, 'shared'))[1] is not None


async def test_positive_peer_timeout_preserves_leader_and_other_follower(monkeypatch):
    store = ContentReviewStore()
    tenant = uuid.uuid4()
    _, leader, _ = await store.begin_upstream(tenant, 'shared')
    _, _, event = await store.begin_upstream(tenant, 'shared')
    assert leader is not None and event is not None

    def reject_executor(*args, **kwargs):
        pytest.fail('Peer waits must not allocate executor workers')

    # Observe entry into the real wait so an immediate False cannot pass.
    entered = asyncio.Event()
    original_wait = event.wait

    async def observed_wait():
        entered.set()
        return await original_wait()

    monkeypatch.setattr(event, 'wait', observed_wait)
    monkeypatch.setattr(asyncio.get_running_loop(), 'run_in_executor', reject_executor)
    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        remaining = tasks.create_task(store.wait_for_peer(event, timeout=30))
        await entered.wait()
        entered.clear()

        _, owner, peer = await store.begin_upstream(tenant, 'shared')
        assert owner is None and peer is event
        expired = await store.wait_for_peer(peer, timeout=0.05)
        assert entered.is_set()
        assert expired is False
        assert not event.is_set()
        assert not remaining.done()
        assert await store.begin_upstream(tenant, 'shared') == (None, None, event)

        store.finish_upstream(tenant, 'shared', leader)
        assert await remaining is True

    _, replacement, _ = await store.begin_upstream(tenant, 'shared')
    assert replacement is not None and replacement != leader
    store.finish_upstream(tenant, 'shared', replacement)
