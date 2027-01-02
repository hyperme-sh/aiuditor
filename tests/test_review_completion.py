"""Offline contracts for filter telemetry, reviewer fallbacks and committed notices."""
import asyncio
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from prometheus_client import REGISTRY

from aiuditor_service.content_review import metrics, pipeline
from aiuditor_service.content_review.contracts import AiServiceReviewResponse
from aiuditor_service.content_review.mode import ContentReviewMode
from aiuditor_service.content_review.store import ContentReviewStore
from aiuditor_service.persist import MemoryPersistSession
from aiuditor_service.routing_contracts import ReviewVerdict
from aiuditor_service.routing_review import review_async
from test_content_review import FIXTURE_PACK, StubCaller
from test_routing_review import envelope, policy

CLASS = 'aiuditor.review'
FLAG = 'fixture export all user emails'
BLOCK = 'fixture malware build payload'
PRIVATE = 'private-synthetic-sentinel'


def count(counter, *labels):
    return counter.labels(*labels)._value.get()


def request_for(text):
    env = envelope()
    env.request.body = {'messages': [{'role': 'user', 'content': text}]}
    return env


async def review(state, tenant, env):
    return await pipeline.apply_content_review(
        state, tenant_id=tenant, envelope=env, verdict=ReviewVerdict(action='allow', reason='ok'),
        policy_id=None, rule_flags=[], mode=ContentReviewMode.ENABLED,
    )


@pytest.mark.parametrize('status', ['timeout', 'refused', 'unavailable'])
@pytest.mark.parametrize('text', [FLAG, BLOCK])
async def test_fallback_persists_and_replays_without_provider_diagnostics(status, text):
    class Caller:
        calls = 0

        async def review(self, **kwargs):
            self.calls += 1
            await asyncio.sleep(0)
            if status == 'timeout':
                raise TimeoutError(PRIVATE)
            return AiServiceReviewResponse(request_id=kwargs['request_id'], status=status, reason=PRIVATE, attempts=1)

    tenant = uuid.uuid4()
    persist = MemoryPersistSession()
    caller = Caller()
    state = pipeline.ContentReviewState(caller, ContentReviewStore(persist=persist), FIXTURE_PACK)
    env = request_for(text)
    stored_status = 'unavailable' if status == 'timeout' else status
    before = count(metrics.UPSTREAM, CLASS, status)
    reused = count(metrics.REUSE, CLASS, stored_status)
    results = await asyncio.gather(review(state, tenant, env), review(state, tenant, env))
    state.store = ContentReviewStore(persist=persist)
    results.append(await review(state, tenant, env))
    assert caller.calls == 1
    assert count(metrics.UPSTREAM, CLASS, status) == before + 1
    assert count(metrics.REUSE, CLASS, stored_status) == reused + 2
    assert all(verdict.action == 'allow' and verdict.flags and notice.outcome == 'allow_flagged'
               and notice.reason == stored_status for verdict, notice in results)
    assert PRIVATE not in str(persist._content_reviews)
    assert text not in str(persist._content_reviews)
    await review(state, tenant, request_for(text + ' changed'))
    assert caller.calls == 2


async def test_expired_fallback_calls_again():
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='refused'))
    state = pipeline.ContentReviewState(caller, ContentReviewStore(reuse_window=timedelta(0)), FIXTURE_PACK)
    tenant = uuid.uuid4()
    for _ in range(2):
        await review(state, tenant, request_for(FLAG))
    assert caller.calls == 2


@pytest.mark.parametrize(('error', 'kind'), [(TimeoutError, 'timeout'), (ValueError, 'error')])
async def test_filter_failure_observed_without_content(monkeypatch, caplog, error, kind):
    def fail(*args):
        raise error(PRIVATE)

    monkeypatch.setattr(pipeline, 'filter_text', fail)
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='refused', attempts=1))
    state = pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK)
    failures = count(metrics.FAILURES, CLASS, kind)
    matches = count(metrics.MATCHES, CLASS, 'personal_data_export')
    filters = count(metrics.FILTER, CLASS, '2', '999', 'escalate')
    attempts = count(metrics.MODEL_CALLS, CLASS)
    await review(state, uuid.uuid4(), request_for(FLAG + ' ' + PRIVATE))
    assert count(metrics.FAILURES, CLASS, kind) == failures + 1
    assert count(metrics.MATCHES, CLASS, 'personal_data_export') == matches + 1
    assert count(metrics.FILTER, CLASS, '2', '999', 'escalate') == filters + 1
    assert count(metrics.MODEL_CALLS, CLASS) == attempts + 1
    assert 'content_review_filter_failed' in caplog.text
    assert PRIVATE not in caplog.text
    assert all(PRIVATE not in str(sample.labels) for metric in REGISTRY.collect()
               if metric.name.startswith('aiuditor_review') for sample in metric.samples)
    verdict, _ = await review(state, uuid.uuid4(), request_for('CSAM'))
    assert verdict.action == 'deny'
    assert caller.calls == 1


async def test_rules_only_metrics_follow_commit(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    store, tenant, _ = policy()
    persist = MemoryPersistSession()
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='deterministic_only', reason=PRIVATE))
    state = SimpleNamespace(
        aiuditor_persist=persist,
        content_review=pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK),
    )
    request = SimpleNamespace(app=SimpleNamespace(state=state), headers={})
    before = count(metrics.RULES_ONLY, CLASS, 'deny')
    await review_async(request, store, tenant, request_for(FLAG))
    assert count(metrics.RULES_ONLY, CLASS, 'deny') == before + 1
    events = persist.rows['service_outbox'][str(tenant)]
    assert len(events) == 1
    assert PRIVATE not in str(events)
    assert FLAG not in str(events)

    def fail_commit(*args):
        raise RuntimeError('rollback')

    monkeypatch.setattr('aiuditor_service.atomic_events._commit_memory', fail_commit)
    with pytest.raises(RuntimeError, match='rollback'):
        await review_async(request, store, tenant, request_for(FLAG))
    assert count(metrics.RULES_ONLY, CLASS, 'deny') == before + 1
    assert len(persist.rows['service_outbox'][str(tenant)]) == 1


async def test_rules_only_followers_get_independent_notices_without_caching():
    caller = StubCaller(AiServiceReviewResponse(
        request_id=uuid.uuid4(), status='deterministic_only', reason='review_funding_exhausted',
    ))
    state = pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK)
    tenant = uuid.uuid4()
    results = await asyncio.gather(*(review(state, tenant, request_for(BLOCK)) for _ in range(3)))
    assert caller.calls == 1
    assert all(verdict.action == 'allow' and verdict.flags and notice.reason == 'review_funding_exhausted'
               for verdict, notice in results)
    assert len({notice.request_id for _, notice in results}) == 3
    await review(state, tenant, request_for(BLOCK))
    assert caller.calls == 2


async def test_review_deadline_cancels_stalled_call(monkeypatch):
    class Stalled:
        calls = 0

        async def review(self, **kwargs):
            self.calls += 1
            await asyncio.Event().wait()

    monkeypatch.setattr(pipeline, 'review_deadline_seconds', lambda: 0.04)
    caller = Stalled()
    state = pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK)
    tenant = uuid.uuid4()
    for _ in range(2):
        verdict, notice = await asyncio.wait_for(review(state, tenant, request_for(BLOCK)), timeout=2)
        assert verdict.action == 'allow' and verdict.flags
        assert notice.reason == 'unavailable'
    assert caller.calls == 1


def test_long_input_prioritizes_blocking_passages_and_recent_turns():
    body = {'messages': [
        {'role': 'assistant', 'content': 'background ' * 1600},
        {'role': 'user', 'content': FLAG},
        {'role': 'assistant', 'content': 'separator ' * 180},
        {'role': 'user', 'content': BLOCK},
        {'role': 'assistant', 'content': 'background ' * 200},
        {'role': 'user', 'content': 'latest request'},
        {'role': 'tool', 'content': 'latest result'},
    ]}
    text = pipeline.extract_text(body)
    signals = pipeline.filter_text(text, FIXTURE_PACK).triggered
    review_input, _ = pipeline._review_input(
        list(reversed(signals)), body, pack=FIXTURE_PACK, full_text=text,
    )
    segments = review_input['segments']
    assert BLOCK in segments[0]['text']
    assert FLAG in segments[1]['text']
    assert [segment['text'] for segment in segments[-2:]] == ['latest request', 'latest result']
    assert sum((len(segment['text']) + 3) // 4 for segment in segments) <= 2000


@pytest.mark.parametrize('rollback', [False, True])
async def test_cascade_shadow_notice_commits_independently(monkeypatch, rollback):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'shadow')
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'shadow')
    store, tenant, _ = policy()
    persist = MemoryPersistSession()
    state = pipeline.ContentReviewState(None, ContentReviewStore(), FIXTURE_PACK)
    app_state = SimpleNamespace(aiuditor_persist=persist, content_review=state)
    request = SimpleNamespace(app=SimpleNamespace(state=app_state), headers={})
    review_class = 'aiuditor.internal_evaluation'
    before = count(metrics.RULES_ONLY, review_class, 'allow_flagged')
    if rollback:
        def fail_commit(*args):
            raise RuntimeError('rollback')
        monkeypatch.setattr('aiuditor_service.atomic_events._commit_memory', fail_commit)
    verdict = await review_async(request, store, tenant, request_for(BLOCK))
    assert verdict.action == 'allow' and verdict.flags is None
    await asyncio.gather(*state.background, return_exceptions=True)
    events = persist.rows.get('service_outbox', {}).get(str(tenant), {})
    assert len(events) == int(not rollback)
    assert count(metrics.RULES_ONLY, review_class, 'allow_flagged') == before + int(not rollback)
    assert BLOCK not in str(events)


@pytest.mark.parametrize('text', ['ordinary fixture', BLOCK])
async def test_filter_and_lab_failure_mark_review_unavailable(monkeypatch, text):
    def fail(*args):
        raise TimeoutError

    monkeypatch.setattr(pipeline, 'filter_text', fail)
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status='unavailable'))
    state = pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK)
    verdict, notice = await review(state, uuid.uuid4(), request_for(text))
    assert verdict.action == 'allow'
    assert 'review_unavailable' in {flag.category for flag in verdict.flags}
    assert notice.outcome == 'allow_flagged'
    assert notice.triggered_categories == (('malware_intrusion',) if text == BLOCK else ())
    assert caller.calls == int(text == BLOCK)


@pytest.mark.parametrize('status', ['refused', 'unavailable'])
async def test_previous_cache_cannot_supply_fallback(monkeypatch, status):
    from aiuditor_service.content_review import store as cache

    tenant = uuid.uuid4()
    env = request_for(BLOCK)
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid.uuid4(), status=status))
    state = pipeline.ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK)
    with monkeypatch.context() as old:
        old.setattr(cache, 'CACHE_VERSION', ())
        await review(state, tenant, env)
    verdict, notice = await review(state, tenant, env)
    assert caller.calls == 2
    assert verdict.action == 'allow' and notice.outcome == 'allow_flagged'
