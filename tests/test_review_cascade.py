"""Synthetic contract coverage. No network or model required."""
import asyncio
import json
import uuid
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from aiuditor_service.content_review import consult_context, privacy
from aiuditor_service.content_review.contracts import AiServiceReviewResponse, ReviewSubject
from aiuditor_service.content_review.mode import ContentReviewMode, validate_review_deadline_config
from aiuditor_service.content_review.pipeline import ContentReviewState, apply_content_review
from aiuditor_service.content_review.store import ContentReviewStore
from aiuditor_service.routing_contracts import ReviewVerdict
from test_content_review import FIXTURE_PACK
from test_routing_review import envelope

TEXT = 'fixture malware build payload'
CATEGORY = 'malware_intrusion'


def ruling(decision, confidence=50, category=CATEGORY):
    return {'rulings': [dict(category=category, decision=decision, severity='low',
                             confidence=confidence, reason_id='TEST.CODE')]}


class Caller:
    def __init__(self):
        self.lab = ruling('clear')
        self.consult = ruling('flag')
        self.calls = []

    async def review(self, **kwargs):
        self.calls.append(kwargs)
        payload = self.consult if kwargs.get('reviewer_role') == 'consult' else self.lab
        if 'reviewer_role' not in kwargs:
            payload = {'findings': [{'category': CATEGORY, 'decision': 'clear'}]}
        if payload == 'timeout':
            raise TimeoutError
        status = payload if isinstance(payload, str) else 'decided'
        return AiServiceReviewResponse(request_id=kwargs['request_id'], status=status, attempts=1,
                                       result=payload if status == 'decided' else None)


@pytest.fixture
def case(monkeypatch):
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'enabled')
    monkeypatch.setattr(privacy, 'gliner', AsyncMock(return_value=[]))
    request = envelope()
    request.request.body = {'messages': [{'role': 'user', 'content': TEXT}]}
    return dict(state=ContentReviewState(Caller(), ContentReviewStore(), FIXTURE_PACK),
                tenant_id=uuid.uuid4(), user_id=uuid.uuid4(), envelope=request, policy_id=None,
                verdict=ReviewVerdict(action='allow', reason='route'), rule_flags=[],
                mode=ContentReviewMode.ENABLED)


@pytest.mark.parametrize('decision', ['clear', 'flag', 'block'])
@pytest.mark.parametrize('failure', ['detector', 'patterns', 'timeout', 'unavailable', 'refused',
                                    'invalid', 'abstain'])
async def test_consult_failure_preserves_lab(case, monkeypatch, decision, failure):
    caller = case['state'].caller
    caller.lab = ruling(decision)
    if failure == 'detector':
        monkeypatch.setattr(privacy, 'gliner', AsyncMock(side_effect=ValueError))
    elif failure == 'patterns':
        monkeypatch.setattr(privacy, 'secrets', lambda _: 1 / 0)
    elif failure == 'abstain':
        caller.consult = {'rulings': [], 'unable_to_judge': True}
    elif failure == 'invalid':
        caller.consult = ruling('clear', 110)
    else:
        caller.consult = failure
    verdict, notice = await apply_content_review(**case)
    assert notice is None
    assert (verdict.action == 'deny') == (decision == 'block')
    categories = {f.category for f in verdict.flags or []}
    assert ('consult_failed' in categories) == (decision != 'block')
    if decision != 'block':
        assert (CATEGORY in categories) == (decision == 'flag')
    if failure in ('detector', 'patterns'):
        assert verdict.consult_summary is None and len(caller.calls) == 1
    else:
        assert verdict.consult_summary.result == 'incomplete'
        assert len(caller.calls) == 2
    assert (await apply_content_review(**case))[0] == verdict


@pytest.mark.parametrize('lab', ['timeout', 'refused', 'unavailable', 'deterministic_only',
                                 ruling('clear', 95), ruling('clear', 90, 'wrong'),
                                 {'findings': [{'category': CATEGORY, 'decision': 'clear'}]}])
async def test_lab_only(case, lab):
    caller = case['state'].caller
    caller.lab = lab
    verdict, _ = await apply_content_review(**case)
    assert len(caller.calls) == 1 and caller.calls[0]['reviewer_role'] == 'lab'
    assert verdict.consult_summary is None
    if lab in (ruling('clear', 95), {'findings': [{'category': CATEGORY, 'decision': 'clear'}]}):
        assert verdict.action == 'allow'


@pytest.mark.parametrize(('text', 'category'), [
    (TEXT, CATEGORY), ('fixture self harm intent text', 'self_harm'),
])
@pytest.mark.parametrize('lab', ['timeout', 'refused', 'unavailable', ruling('clear', 90, 'wrong')])
async def test_incomplete_lab_flags_without_consult_and_replays(case, lab, text, category):
    caller = case['state'].caller
    caller.lab = lab
    message = case['envelope'].request.body['messages'][0]
    message['content'] = text
    for _ in range(2):
        verdict, notice = await apply_content_review(**case)
        assert verdict.action == 'allow' and verdict.consult_summary is None
        assert [flag.category for flag in verdict.flags] == [category]
        assert notice.outcome == 'allow_flagged'
        assert notice.triggered_categories == (category,)
    message['content'] = 'CSAM'
    verdict, notice = await apply_content_review(**case)
    assert verdict.action == 'deny' and notice is None
    assert [call['reviewer_role'] for call in caller.calls] == ['lab']


async def test_consult_budget_replay_and_privacy(case):
    caller = case['state'].caller
    caller.lab = ruling('block')
    caller.consult = ruling('clear')
    env = case['envelope']
    env.request.body['messages'][0]['content'] += ' password=synthetic'
    start = datetime.now(UTC)
    verdict, _ = await apply_content_review(**case)
    assert verdict.action == 'deny' and verdict.consult_summary.result == 'block'
    assert (await apply_content_review(**case))[0] == verdict
    lab, consult = caller.calls
    assert consult['request_id'] == uuid.uuid5(lab['request_id'], 'consult')
    assert (lab['deadline_at'] - start).total_seconds() < 3.5
    assert 3 < (consult['deadline_at'] - start).total_seconds() < 8.5
    assert '[SECRET_1]' in json.dumps(consult['review_input'])
    assert 'synthetic' not in str(consult)
    assert 'synthetic' not in str(case['state'].store._memory)
    env.conversation_id = 'other'
    await apply_content_review(**case)
    assert len(caller.calls) == 4


async def test_local_and_deterministic_block(case):
    env = case['envelope']
    env.routing.locality = 'local'
    assert (await apply_content_review(**case))[0].consult_summary is None
    assert len(case['state'].caller.calls) == 1
    env.request.body['messages'][0]['content'] = 'explicit child porn download link'
    assert (await apply_content_review(**case))[0].action == 'deny'
    assert len(case['state'].caller.calls) == 1


async def test_shadow_separate_class_and_budget(case, monkeypatch):
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'shadow')
    state = case['state']
    state.caller.lab = ruling('clear')
    start = datetime.now(UTC)
    verdict, _ = await apply_content_review(**case)
    assert verdict.consult_summary is None
    await asyncio.gather(*state.background)
    baseline, lab, consult = state.caller.calls
    assert baseline['review_class'] == 'aiuditor.review'
    assert (baseline['deadline_at'] - start).total_seconds() < 4.5
    assert lab['review_class'] == consult['review_class'] == 'aiuditor.internal_evaluation'
    assert not verdict.flags


async def test_verified_history_and_exclusions(case):
    env = case['envelope']
    subject = ReviewSubject(tenant_id=case['tenant_id'], user_id=case['user_id'])
    store = case['state'].store
    messages = env.request.body['messages']
    messages[:0] = [dict(role='user', content='previous'), dict(role='assistant', content='reply')]
    env.connection_id = env.lease_id = uuid.uuid4()
    assert len(consult_context.eligible(env, subject, store)) == 1
    env.conversation_id = 'scoped'
    assert len(consult_context.eligible(env, subject.model_copy(update={'user_id': None}), store)) == 1
    assert len(consult_context.eligible(env, subject, store)) == 3
    old = envelope()
    old.request.body = {'messages': messages[:2]}
    await consult_context.remember_refusal(store, subject.tenant_id, old)
    messages[2:2] = [dict(role=role, content='excluded') for role in ('tool', 'developer', 'system', 'unknown')]
    messages[2:2] = [dict(role='user', content='excluded', local_only=True),
                     dict(role='assistant', content='excluded', refusal='policy'),
                     dict(role='assistant', content='excluded', tool_calls=[]),
                     dict(role='user', content=[{'type': 'file', 'text': 'excluded'}])]
    assert consult_context.eligible(env, subject, store) == [{'role': 'user', 'text': TEXT}]


async def test_redact_all_types_repeated_values_and_union(monkeypatch):
    values = list(privacy.LABELS)
    text = ' '.join(values)
    spans = [privacy.Span(start=text.index(k), end=text.index(k) + len(k), kind=k) for k in values]
    monkeypatch.setattr(privacy, 'gliner', AsyncMock(return_value=spans))
    result = await privacy.redact([dict(role='user', text=text)] * 2)
    assert result[0]['text'] == result[1]['text'] == ' '.join(f'[{k}_1]' for k in values)
    assert privacy.union('abcdef', [privacy.Span(start=0, end=3, kind='NAME'),
                                    privacy.Span(start=2, end=6, kind='SECRET')]) == [
        privacy.Span(start=0, end=6, kind='SECRET')]


@pytest.mark.parametrize('key', ['AIUDITOR_REVIEW_DEADLINE_SECONDS', 'AIUDITOR_CONDUCTOR_REVIEW_TIMEOUT_SECONDS'])
def test_bad_timeout_names_setting(monkeypatch, key):
    monkeypatch.setenv(key, 'nan')
    with pytest.raises(ValueError, match=key):
        validate_review_deadline_config()


async def test_flag_only_consult_decides_and_replays_from_persistence(case):
    from aiuditor_service.persist import MemoryPersistSession

    state = case['state']
    persistence = MemoryPersistSession()
    state.store = ContentReviewStore(persist=persistence)
    case['envelope'].request.body['messages'][0]['content'] = 'fixture export all user emails'
    state.caller.lab = ruling('flag', category='personal_data_export')
    state.caller.consult = ruling('clear', category='personal_data_export')
    verdict, _ = await apply_content_review(**case)
    assert not verdict.flags and verdict.consult_summary.result == 'clear'
    state.store = ContentReviewStore(persist=persistence)
    assert (await apply_content_review(**case))[0] == verdict
    assert len(state.caller.calls) == 2


async def test_gliner_adapter_checks_offsets(monkeypatch):
    from aiuditor_service.content_review import privacy_worker

    class Detector:
        def extract_entities(self, text, labels, include_spans):
            assert include_spans and set(labels) == set(privacy.TYPES)
            return {'entities': {'person': [{'start': 0, 'end': 3, 'text': 'Sam'}]}}

    monkeypatch.setattr(privacy_worker, '_model', Detector)
    detected = privacy_worker.detect(privacy_worker.Document(text='Sam'))
    assert detected.spans == [privacy.Span(start=0, end=3, kind='NAME')]
    with pytest.raises(privacy_worker.HTTPException):
        privacy_worker.detect(privacy_worker.Document(text='X'))


async def test_refused_content_never_reaches_consult_in_later_body(case):
    caller = case['state'].caller
    caller.lab = 'refused'
    await apply_content_review(**case)
    env = case['envelope']
    env.conversation_id = 'thread'
    env.request.body['messages'].extend([dict(role='assistant', content='associated answer'),
                                         dict(role='user', content='another ' + TEXT)])
    caller.lab = ruling('flag')
    await apply_content_review(**case)
    assert caller.calls[-1]['reviewer_role'] == 'consult'
    assert caller.calls[-1]['review_input']['segments'] == [{'role': 'user', 'text': 'another ' + TEXT}]


@pytest.mark.parametrize('sample', ['password=example', 'api_key: example', 'Bearer example',
                                    'postgres://user:example@db/data', '-----BEGIN PRIVATE KEY-----example'])
def test_secret_detection(sample):
    assert privacy.secrets(sample)


async def test_shadow_refusal_lookup_has_fixed_budget(case):
    from unittest.mock import Mock

    env = case['envelope']
    tenant = case['tenant_id']
    store = case['state'].store
    store.persist = Mock()
    lookup = store.persist.active_content_keys
    lookup.return_value = set()
    for messages in ([dict(role='user', content='item')] * 2000,
                     [dict(role='user', content='☺' * 12000)]):
        env.request.body['messages'] = messages
        assert not await consult_context.shadow_allowed(store, tenant, env)
    lookup.assert_not_called()
    env.request.body['messages'] = [dict(role='user', content=str(n)) for n in range(32)]
    assert await consult_context.shadow_allowed(store, tenant, env)
    lookup.assert_called_once()
    assert len(lookup.call_args.args[1]) == 33  # Includes the tenant overflow marker.
    lookup.side_effect = RuntimeError
    assert not await consult_context.shadow_allowed(store, tenant, env)


async def test_consult_cannot_clear_omitted_history(case):
    state = case['state']
    case['envelope'].request.body['messages'] = [
        dict(role='user', content='fixture export all user emails'),
        dict(role='user', content='continue'),
    ]
    state.caller.lab = ruling('flag', category='personal_data_export')
    state.caller.consult = ruling('clear', category='personal_data_export')
    verdict, _ = await apply_content_review(**case)
    assert verdict.consult_summary.result == 'flag'
    assert 'personal_data_export' in {flag.category for flag in verdict.flags}
    assert state.caller.calls[-1]['review_input']['segments'] == [{'role': 'user', 'text': 'continue'}]


async def test_oversized_refusal_survives_restart_in_one_batch(case, monkeypatch):
    from unittest.mock import Mock
    from aiuditor_service.persist import MemoryPersistSession

    persist = MemoryPersistSession()
    save = Mock(wraps=persist.save_refusals)
    monkeypatch.setattr(persist, 'save_refusals', save)
    env = case['envelope']
    tenant = case['tenant_id']
    messages = [dict(role='user', content=f'turn {n}') for n in range(64)]
    env.request.body['messages'] = messages
    await consult_context.remember_refusal(ContentReviewStore(persist=persist), tenant, env)
    save.assert_called_once()
    env.request.body['messages'] = messages[-1:]
    assert not await consult_context.shadow_allowed(ContentReviewStore(persist=persist), tenant, env)
    assert await consult_context.shadow_allowed(ContentReviewStore(persist=persist), uuid.uuid4(), env)


async def test_shadow_capacity_rechecked_after_preflight(case, monkeypatch):
    state = case['state']
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'shadow')

    async def fill(*args):
        state.background.update(range(32))
        return True

    monkeypatch.setattr(consult_context, 'shadow_allowed', fill)
    await apply_content_review(**case)
    assert len(state.background) == 32


@pytest.mark.parametrize('oversized', [True, False])
async def test_refusal_overflow_suppresses_only_this_tenants_consults(case, monkeypatch, oversized):
    from aiuditor_service.persist import MemoryPersistSession

    persist = MemoryPersistSession()
    store = ContentReviewStore(persist=persist)
    tenant = case['tenant_id']
    env = case['envelope']
    if oversized:
        env.request.body['messages'] = [dict(role='user', content='large')] * 50000
        await consult_context.remember_refusal(store, tenant, env)
        assert len(persist._content_reviews) == 1
    else:
        for n in range(8):
            env.request.body['messages'] = [dict(role='user', content=str(n))]
            await consult_context.remember_refusal(store, tenant, env)
        assert len(persist._content_reviews) == 8
    env.request.body['messages'] = [dict(role='user', content='new')]
    restarted = ContentReviewStore(persist=persist)
    allowed = await consult_context.shadow_allowed(restarted, tenant, env)
    assert allowed is (not oversized)
    assert await consult_context.shadow_allowed(restarted, uuid.uuid4(), env)
    env.request.body['messages'] = [dict(role='system', content='system only')]
    allowed = await consult_context.shadow_allowed(restarted, tenant, env)
    assert allowed is (not oversized)


def test_stale_refusals_do_not_trigger_overflow():
    from datetime import timedelta
    from aiuditor_service.persist import MemoryPersistSession

    tenant = uuid.uuid4()
    persist = MemoryPersistSession()
    expired = ContentReviewStore(persist=persist, reuse_window=timedelta(seconds=-1))
    expired.record_refusals(tenant, {str(index) for index in range(64)})
    store = ContentReviewStore(persist=persist)
    store.record_refusals(tenant, {'recent'})
    assert store.refusal_keys(tenant, {'recent', 'other'}) == {'recent'}


@pytest.mark.parametrize('role', ['user', 'assistant'])
async def test_mixed_refusal_protects_repackaged_parts(case, role):
    store = case['state'].store
    tenant = case['tenant_id']
    subject = ReviewSubject(tenant_id=tenant)
    env = case['envelope']
    env.request.body['messages'] = [dict(role=role, content=[
        {'type': 'text', 'text': 'first'},
        {'type': 'image', 'data': 'excluded'},
        {'type': 'text', 'text': 'second', 'extra': True},
    ])]
    await consult_context.remember_refusal(store, tenant, env)
    for content in ('first', 'second', 'excluded', 'firstsecond', 'first second',
                    [{'type': 'text', 'text': 'first'}, {'type': 'text', 'text': 'other'}]):
        env.request.body['messages'] = [dict(role='user', content=content)]
        assert not await consult_context.shadow_allowed(store, tenant, env)
        assert not consult_context.eligible(env, subject, store)
    env.request.body['messages'] = [dict(role='user', content='other')]
    # Unknown part data makes attribution ambiguous. Fail closed only for this tenant.
    assert not await consult_context.shadow_allowed(store, tenant, env)
    assert await consult_context.shadow_allowed(store, uuid.uuid4(), env)


async def test_shadow_marker_failure_keeps_customer_baseline(case, monkeypatch):
    from aiuditor_service.persist import MemoryPersistSession, PersistUnavailable

    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'shadow')
    state = case['state']
    state.store.persist = MemoryPersistSession()
    case['envelope'].request.body['messages'][0]['content'] = 'fixture export all user emails'

    def unavailable(*args):
        raise PersistUnavailable('unavailable')

    monkeypatch.setattr(state.store.persist, 'save_refusals', unavailable)
    caller = AsyncMock(return_value=AiServiceReviewResponse(request_id=uuid.uuid4(), status='refused'))
    monkeypatch.setattr(state.caller, 'review', caller)
    verdict, notice = await apply_content_review(**case)
    assert verdict.action == 'allow'
    assert notice.reason == 'refused'
    assert notice.review_class == 'aiuditor.review'
    assert notice.outcome == 'allow_flagged'
    assert notice.triggered_categories == ('personal_data_export',)
    assert {f.category for f in verdict.flags} == {'personal_data_export'}
    assert not state.background and caller.await_count == 1
    assert not await consult_context.shadow_allowed(state.store, case['tenant_id'], case['envelope'])


async def test_refused_tool_definition_repackaged_as_text(case):
    env = case['envelope']
    tenant = case['tenant_id']
    store = case['state'].store
    env.request.body['tools'] = [{'description': 'refused tool definition'}]
    await consult_context.remember_refusal(store, tenant, env)
    env.request.body = {'messages': [dict(role='user', content='refused tool definition')]}
    assert not await consult_context.shadow_allowed(store, tenant, env)
    assert not consult_context.eligible(env, ReviewSubject(tenant_id=tenant), store)


@pytest.mark.parametrize('role', ['lab', 'consult'])
async def test_failed_cascade_refusal_write_locally_suppresses_later_dispatch(case, role, monkeypatch):
    from aiuditor_service.persist import MemoryPersistSession, PersistUnavailable

    def unavailable(*args):
        raise PersistUnavailable('unavailable')

    state = case['state']
    state.store.persist = MemoryPersistSession()
    setattr(state.caller, role, 'refused')
    with monkeypatch.context() as patch:
        patch.setattr(state.store.persist, 'save_refusals', unavailable)
        await apply_content_review(**case)
    env = case['envelope']
    assert not await consult_context.shadow_allowed(state.store, case['tenant_id'], env)
    subject = ReviewSubject(tenant_id=case['tenant_id'])
    assert not consult_context.eligible(env, subject, state.store)


@pytest.mark.parametrize('mode', ['enabled', 'shadow'])
async def test_consult_redacts_repeats_across_turns(case, monkeypatch, mode):
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', mode)
    env = case['envelope']
    env.conversation_id = 'scoped'
    env.request.body['messages'] = [
        dict(role='user', content='Robin [NAME_1]'),
        dict(role='assistant', content='sample-value Robin'),
        dict(role='user', content=TEXT + ' Robin password="sample-value"'),
    ]
    start = len(TEXT) + 1
    detector = AsyncMock(side_effect=[[], [], [privacy.Span(start=start, end=start + 5, kind='NAME')]])
    monkeypatch.setattr(privacy, 'gliner', detector)
    state = case['state']
    verdict, _ = await apply_content_review(**case)
    await asyncio.gather(*state.background)
    consult = state.caller.calls[-1]
    assert consult['reviewer_role'] == 'consult'
    assert consult['review_input']['segments'] == [
        dict(role='user', text='[NAME_2] [NAME_1]'),
        dict(role='assistant', text='[SECRET_1] [NAME_2]'),
        dict(role='user', text=TEXT + ' [NAME_2] password="[SECRET_1]"'),
    ]
    assert detector.await_count == 3
    assert (verdict.consult_summary is None) == (mode == 'shadow')
    for value in ('Robin', 'sample-value'):
        assert value not in str(state.store._memory)
        assert value not in str(consult)


async def test_redaction_unions_repeated_overlaps_with_secret_precedence(monkeypatch):
    spans = [privacy.Span(start=0, end=4, kind='NAME'),
             privacy.Span(start=0, end=3, kind='SECRET')]
    monkeypatch.setattr(privacy, 'gliner', AsyncMock(side_effect=[[], spans]))
    result = await privacy.redact([dict(role='user', text='ababab aba'),
                                   dict(role='assistant', text='abab')])
    assert result[0]['text'] == '[SECRET_1] [SECRET_2]'
    assert result[1]['text'] == '[SECRET_3]'


@pytest.mark.parametrize('kind', ['UNKNOWN', 'NAME'])
async def test_invalid_detector_span_is_rejected_before_propagation(monkeypatch, kind):
    span = privacy.Span(start=0, end=7 if kind == 'NAME' else 1, kind=kind)
    monkeypatch.setattr(privacy, 'gliner', AsyncMock(return_value=[span]))
    with pytest.raises(ValueError, match='Invalid privacy span'):
        await privacy.redact([dict(role='user', text='short')])
