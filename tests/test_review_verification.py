"""Owner-bound verification on fresh, reused, and rules-only verdicts."""
import json
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from aiuditor_service.content_review import verification as v
from aiuditor_service.content_review.contracts import AiServiceReviewResponse
from aiuditor_service.content_review.pipeline import ContentReviewState
from aiuditor_service.content_review.store import ContentReviewStore
from aiuditor_service.persist import MemoryPersistSession
from aiuditor_service.routing_contracts import ReviewVerdict, CorporatePolicyRule, EnterpriseReviewContext
from aiuditor_service.routing_review import review_async
from test_content_review import FIXTURE_PACK, StubCaller
from test_enterprise_context import _flag
from test_review_completion import request_for, FLAG, BLOCK
from test_routing_review import policy


def actor(tenant):
    return v.Principal(source='auth_verification_v1', tenant_id=tenant, member_id=uuid4(),
                       subject='synthetic-account')


def verified(person):
    return v.Status(policy_version='platform-status-v1', tenant_id=person.tenant_id,
                    member_id=person.member_id, identity_verified=True, identity_expires_at=None,
                    permissions=[v.PERMISSION], permission_expires_at={v.PERMISSION: int(time.time()) + 60})


@pytest.mark.parametrize('category', sorted(v.GATED))
def test_required_permissions(category):
    person = actor(uuid4())
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag(category)])
    status = verified(person)
    assert v.enforce(verdict, person, status) is verdict
    assert v.enforce(verdict, person, None).action == 'deny'
    for update in ({'identity_expires_at': 1}, {'identity_verified': False},
                   {'tenant_id': uuid4()}, {'member_id': uuid4()}):
        result = v.enforce(verdict, person, status.model_copy(update=update))
        assert result.action == 'deny' and 'Identity verification' in result.reason
    for update in ({'permissions': []}, {'permission_expires_at': {}},
                   {'permission_expires_at': {v.PERMISSION: 1}}):
        result = v.enforce(verdict, person, status.model_copy(update=update))
        if category == 'personal_data_export':
            assert result is verdict
        else:
            assert result.action == 'deny' and v.PERMISSION in result.reason


def setup_review(monkeypatch, response):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    store, tenant, _ = policy()
    caller = StubCaller(AiServiceReviewResponse(request_id=uuid4(), **response))
    state = SimpleNamespace(aiuditor_persist=MemoryPersistSession(),
                            content_review=ContentReviewState(caller, ContentReviewStore(), FIXTURE_PACK))
    request = SimpleNamespace(app=SimpleNamespace(state=state), state=SimpleNamespace(),
                              headers={'X-User-ID': str(uuid4())})
    return request, store, tenant, caller


async def test_recheck_on_cache_hit_and_separate_credentials(monkeypatch):
    request, store, tenant, caller = setup_review(monkeypatch, {
        'status': 'decided', 'result': {'findings': [{'category': 'personal_data_export', 'decision': 'flag'}]},
    })
    person = actor(tenant)
    request.headers.update({'Authorization': 'Bearer synthetic', 'X-Auth-Session-Token': 'session'})
    monkeypatch.setenv('AIUDITOR_AUTH_URL', 'https://auth.invalid')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_URL', 'https://verification.invalid')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', 'status-only')
    calls = []

    def respond(req):
        if req.method == 'GET':
            assert str(req.url) == 'https://auth.invalid/auth/verification-context'
            assert 'X-Verification-Platform-Status-Token' not in req.headers
            return httpx.Response(200, json=person.model_dump(mode='json'))
        assert str(req.url) == 'https://verification.invalid/internal/verification/platform-status'
        assert req.headers['X-Verification-Platform-Status-Token'] == 'status-only'
        assert 'authorization' not in req.headers and 'X-Auth-Session-Token' not in req.headers
        assert json.loads(req.content) == person.model_dump(mode='json', exclude={'source'})
        calls.append(req.method)
        return httpx.Response(200 if len(calls) == 1 else 503, json=verified(person).model_dump(mode='json'))

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    env = request_for(FLAG)
    assert (await review_async(request, store, tenant, env)).action == 'allow'
    assert (await review_async(request, store, tenant, env)).action == 'deny'
    assert caller.calls == 1 and len(calls) == 2
    assert caller.subjects[0].user_id == person.member_id
    assert person.subject not in str(caller.subjects)


@pytest.mark.parametrize('mode', ['production', 'test'])
@pytest.mark.parametrize('rules_only', [False, True])
async def test_malware_exception_is_test_only(monkeypatch, mode, rules_only):
    response = {'status': 'deterministic_only'} if rules_only else {
        'status': 'decided', 'result': {'findings': [{'category': 'malware_intrusion', 'decision': 'block'}]},
    }
    request, store, tenant, _ = setup_review(monkeypatch, response)
    monkeypatch.setenv('AIUDITOR_VERIFICATION_ENVIRONMENT', mode)
    person = actor(tenant)
    env = request_for(BLOCK)
    env.routing.locality = 'local'
    request.state.local_assessment = v.LocalAssessment(
        principal=person, status=verified(person), expires_at=int(time.time()) + 60)
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: pytest.fail('local review contacted owner'))
    verdict = await review_async(request, store, tenant, env)
    if mode == 'test' or rules_only:
        assert verdict.action == 'allow' and verdict.route
        assert verdict.flags[0].category == 'malware_intrusion'
    else:
        assert verdict.action == 'deny'
    request.state.local_assessment.expires_at = 1
    assert (await review_async(request, store, tenant, env)).action == 'deny'


async def test_no_harness_authority_and_enterprise_first(monkeypatch):
    request, store, tenant, _ = setup_review(monkeypatch, {'status': 'deterministic_only'})
    env = request_for(FLAG)
    env.request.body['identity_verified'] = True
    assert (await review_async(request, store, tenant, env)).action == 'deny'
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    env.enterprise_context = EnterpriseReviewContext(
        corporate_policy=[CorporatePolicyRule(category='personal_data_export')])
    verdict = await review_async(request, store, tenant, env)
    assert verdict.action == 'deny' and verdict.enterprise_outcome == 'blocked_by_policy'


@pytest.mark.parametrize('extra', ['fixture self harm intent text', ''])
async def test_verified_rules_only_preserves_unconfirmed_flags(monkeypatch, extra):
    response = {'status': 'deterministic_only'} if extra else {'status': 'unavailable'}
    request, store, tenant, _ = setup_review(monkeypatch, response)
    monkeypatch.setenv('AIUDITOR_VERIFICATION_ENVIRONMENT', 'test')
    person = actor(tenant)
    request.state.local_assessment = v.LocalAssessment(
        principal=person, status=verified(person), expires_at=int(time.time()) + 60)
    env = request_for(BLOCK + ' ' + extra)
    env.routing.locality = 'local'
    verdict = await review_async(request, store, tenant, env)
    assert verdict.action == 'allow'
    expected = {'malware_intrusion'} | ({'self_harm'} if extra else set())
    assert {flag.category for flag in verdict.flags} == expected



@pytest.mark.parametrize('value', [None, '', '   '])
def test_remote_config_reports_every_missing_setting(monkeypatch, caplog, value):
    settings = ('AIUDITOR_AUTH_URL', 'AIUDITOR_VERIFICATION_URL',
                'AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN')
    for name in settings:
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    v.warn_verification_config()
    for name in settings:
        assert name in caplog.text


@pytest.mark.parametrize('invalid', ['AIUDITOR_AUTH_URL', 'AIUDITOR_VERIFICATION_URL', None])
def test_remote_config_reports_only_invalid_names(monkeypatch, caplog, invalid):
    monkeypatch.setenv('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', 'synthetic-private-marker')
    for name in ('AIUDITOR_AUTH_URL', 'AIUDITOR_VERIFICATION_URL'):
        scheme = 'http' if name == invalid else 'https'
        monkeypatch.setenv(name, scheme + '://private-marker.invalid')
    v.warn_verification_config()
    assert 'private-marker' not in caplog.text
    if invalid:
        assert len(caplog.messages) == 1
        assert invalid in caplog.messages[0]
    else:
        assert not caplog.messages


@pytest.mark.parametrize('bad', [
    'https://private-marker.invalid:bad', 'https://private-marker.invalid:65536',
    'https://private-marker.invalid:', 'https://private-marker.invalid:0',
    ' https://private-marker.invalid', 'https://private-marker.invalid\n',
    'https://private-marker.invalid\t', 'https://private-marker.invalid\x01',
    'https://private-marker.invalid\x7f', 'https://private-marker.invalid/path',
])
async def test_bad_origins_warn_and_return_unverified(monkeypatch, caplog, bad):
    person = actor(uuid4())
    request = SimpleNamespace(headers={'Authorization': 'Bearer synthetic', 'X-Auth-Session-Token': 'session'})
    monkeypatch.setenv('AIUDITOR_AUTH_URL', bad)
    monkeypatch.setenv('AIUDITOR_VERIFICATION_URL', bad)
    monkeypatch.setenv('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', 'synthetic')
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: pytest.fail('unexpected network client'))
    v.warn_verification_config()
    assert 'AIUDITOR_AUTH_URL' in caplog.text
    assert 'AIUDITOR_VERIFICATION_URL' in caplog.text
    assert 'private-marker' not in caplog.text
    assert await v.authenticated_principal(request, person.tenant_id, False) is None
    assert await v.read_status(request, person, False) is None
    caplog.clear()
    v.warn_verification_config(shadow=True)
    assert 'AIUDITOR_AUTH_URL' in caplog.text
    assert 'AIUDITOR_VERIFICATION_URL' not in caplog.text


@pytest.mark.parametrize('error', [httpx.InvalidURL, OverflowError])
async def test_transport_url_errors_are_unverified(monkeypatch, error):
    person = actor(uuid4())
    request = SimpleNamespace(headers={'Authorization': 'Bearer synthetic', 'X-Auth-Session-Token': 'session'})
    monkeypatch.setenv('AIUDITOR_AUTH_URL', 'https://auth.invalid:8443/')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_URL', 'https://verification.invalid:65535')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', 'synthetic')
    calls = []

    def fail(req):
        calls.append(req.method)
        raise error('invalid URL')

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=httpx.MockTransport(fail), **kw))
    assert await v.authenticated_principal(request, person.tenant_id, False) is None
    assert await v.read_status(request, person, False) is None
    assert calls == ['GET', 'POST']


@pytest.mark.asyncio
async def test_status_pilot_uses_one_deadline_and_no_static_fallback(monkeypatch):
    import asyncio
    from unittest.mock import Mock

    person = actor(uuid4())
    expected = verified(person)
    monkeypatch.setenv('HYPERMESH_DEPLOYMENT_TIER', 'test')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_URL', 'https://verification.invalid')
    monkeypatch.setenv('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', 'retired')
    sent = []

    def respond(req):
        assert req.headers['Authorization'] == 'Bearer scoped'
        assert 'X-Verification-Platform-Status-Token' not in req.headers
        assert 'X-Auth-Session-Token' not in req.headers
        sent.append(req.method)
        return httpx.Response(200, json=expected.model_dump(mode='json'))

    async def request(*, send, audience, scopes, request_id, deadline):
        assert audience == 'verification' and scopes == {'verification.status'}
        assert 0 < deadline - asyncio.get_running_loop().time() <= 0.5
        return await send('scoped', request_id)

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    factory = Mock(return_value=Mock(request=request))
    monkeypatch.setattr(v, 'configured_client', factory)
    assert await v.read_status(None, person, False) == expected
    factory.assert_called_once_with('svc-aiuditor', 'AIUDITOR_PRIVATE_KEY')
    factory.side_effect = v.HTTPException(503, "Missing key")
    assert await v.read_status(None, person, False) is None
    assert sent == ['POST']


@pytest.mark.parametrize('reason', ['review_funding_exhausted', 'no_qualifying_model'])
@pytest.mark.parametrize('text,category', [(BLOCK, 'malware_intrusion'),
                                          ('fixture self harm intent text', 'self_harm')])
async def test_local_rules_only_commits_flagged_outcome(monkeypatch, reason, text, category):
    request, store, tenant, _ = setup_review(monkeypatch, {'status': 'deterministic_only', 'reason': reason})
    person = actor(tenant)
    request.state.local_assessment = v.LocalAssessment(
        principal=person, status=verified(person), expires_at=int(time.time()) + 60)
    env = request_for(text)
    env.routing.locality = 'local'
    verdict = await review_async(request, store, tenant, env)
    assert verdict.action == 'allow' and verdict.flags[0].category == category
    event, = request.app.state.aiuditor_persist.rows['service_outbox'][str(tenant)].values()
    assert event['event_type'] == 'aiuditor.review.rules_only.v1'
    assert event['payload']['outcome'] == 'allow_flagged'
    assert event['payload']['triggered_categories'] == [category]
    assert event['payload']['reason'] == reason


@pytest.mark.parametrize('failure', ['timeout', 'invalid', 'refused', 'filter'])
async def test_incomplete_review_commits_rules_only_notice(monkeypatch, failure):
    from aiuditor_service.content_review import pipeline

    request, store, tenant, caller = setup_review(monkeypatch, {'status': 'refused'})
    monkeypatch.setenv('AIUDITOR_REVIEW_CASCADE_MODE', 'enabled')
    calls = []

    async def incomplete(request_id, reviewer_role, **kwargs):
        calls.append(reviewer_role)
        if failure == 'timeout':
            raise TimeoutError
        if failure == 'invalid':
            return AiServiceReviewResponse(request_id=request_id, status='decided',
                                           result={'findings': []})
        return AiServiceReviewResponse(request_id=request_id, status='refused')

    if failure == 'filter':
        def fail_filter(*args):
            raise RuntimeError
        monkeypatch.setattr(pipeline, 'filter_text', fail_filter)
    monkeypatch.setattr(caller, 'review', incomplete)
    text = 'ordinary fixture' if failure == 'filter' else 'fixture self harm intent text'
    verdict = await review_async(request, store, tenant, request_for(text))
    assert verdict.action == 'allow'
    assert calls == ([] if failure == 'filter' else ['lab'])
    event, = request.app.state.aiuditor_persist.rows['service_outbox'][str(tenant)].values()
    assert event['event_type'] == 'aiuditor.review.rules_only.v1'
    assert event['payload']['outcome'] == 'allow_flagged'
    assert event['payload']['triggered_categories'] == ([] if failure == 'filter' else ['self_harm'])
