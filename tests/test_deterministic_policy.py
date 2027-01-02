import uuid
from unittest.mock import AsyncMock

import pytest

from aiuditor_service.domain.models import ApprovalPolicyCreate
from aiuditor_service.deterministic_policy import (
    DeterministicPolicyRequest,
    PolicySubject,
    evaluate_deterministic_policy,
)
from aiuditor_service.policies import put_policy
from aiuditor_service.routing_contracts import Candidate
from aiuditor_service.store import PolicyStore

LOCAL = dict(tier='cheap', model_id='local-small', provider='local-engine', locality='local')
REMOTE = dict(tier='frontier', model_id='remote-large', provider='vendor', locality='remote')
MESH = dict(tier='mesh', model_id='mesh-model', provider='hypermesh', locality='remote')


def candidates(*items):
    return [Candidate.model_validate(item) for item in items]


def policy_row(*, disposition='allow', rules=None):
    store, tenant = PolicyStore(), uuid.uuid4()
    put_policy(
        store,
        tenant,
        ApprovalPolicyCreate(
            purpose='renter',
            prompt_class='parse',
            disposition=disposition,
            routing_policy=rules,
        ),
    )
    return store, tenant


def request_for(tenant, **overrides):
    base = dict(
        purpose='renter',
        prompt_class='parse',
        subject=PolicySubject(tenant_id=tenant, local_only=False),
        candidates=candidates(REMOTE, LOCAL, MESH),
    )
    base.update(overrides)
    return DeterministicPolicyRequest.model_validate(base)


def test_allowed_request_returns_permitted_models():
    store, tenant = policy_row(rules={'route': {'deny_models': [{'provider': 'vendor'}]}})
    body = request_for(tenant)
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'allow'
    assert 'local-small' in verdict.permitted_models
    assert 'remote-large' not in verdict.permitted_models


def test_denied_without_allow_policy():
    store, tenant = PolicyStore(), uuid.uuid4()
    body = request_for(tenant)
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'deny'


def test_held_policy_disposition():
    store, tenant = policy_row(disposition='hold')
    verdict = evaluate_deterministic_policy(store, tenant, request_for(tenant))
    assert verdict.action == 'hold'


def test_held_public_rule():
    store, tenant = policy_row()
    body = request_for(tenant, prompt_class='destructive_action')
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'hold'


def test_binding_rules_ignore_content_review_flag_mode(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    store, tenant = policy_row()
    body = request_for(tenant, prompt_class='destructive_action')
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'hold'


def test_private_advisory_flags_ignored_on_deterministic_path(tmp_path, monkeypatch):
    from aiuditor_service.rules import RulePack

    store, tenant = PolicyStore(), uuid.uuid4()
    put_policy(
        store,
        tenant,
        ApprovalPolicyCreate(
            purpose='renter',
            prompt_class='custom_review',
            disposition='allow',
        ),
    )
    monkeypatch.setenv('AIUDITOR_PRIVATE_RULES_DIR', str(tmp_path))
    pack = RulePack(
        audience='private',
        tenant_id=tenant,
        revision=1,
        rules=[dict(id='tenant-flag', prompt_class='custom_review', action='flag')],
    )
    (tmp_path / f'{tenant}.json').write_text(pack.model_dump_json())
    body = request_for(tenant, prompt_class='custom_review')
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'allow'


def test_duplicate_candidate_ids_refused():
    tenant = uuid.uuid4()
    with pytest.raises(Exception):
        request_for(
            tenant,
            candidates=candidates(REMOTE, REMOTE | {'provider': 'other-vendor'}),
        )


def test_locality_requires_local_candidates():
    store, tenant = policy_row()
    body = request_for(tenant, subject=PolicySubject(tenant_id=tenant, local_only=True))
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.locality.require_local is True
    assert verdict.action == 'allow'
    assert verdict.permitted_models == ['local-small']
    assert 'remote-large' not in verdict.permitted_models


def test_tenant_separation():
    store, tenant = policy_row()
    other = uuid.uuid4()
    body = request_for(tenant)
    with pytest.raises(Exception) as error:
        evaluate_deterministic_policy(store, other, body)
    assert error.value.status_code == 403


def test_upstream_refusal_without_candidates_reroutes_empty():
    store, tenant = policy_row()
    refused = Candidate.model_validate(REMOTE)
    body = DeterministicPolicyRequest.model_validate(
        dict(
            purpose='renter',
            prompt_class='parse',
            subject=PolicySubject(tenant_id=tenant, local_only=False),
            event='upstream_refusal',
            candidates=[],
            refusal={'model': refused, 'reason': 'blocked'},
        )
    )
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'reroute'
    assert verdict.permitted_models == []
    assert verdict.route is not None
    assert verdict.route.allow_models == []


def test_reroute_respects_external_permission():
    store, tenant = policy_row()
    refused = Candidate.model_validate(REMOTE)
    body = DeterministicPolicyRequest.model_validate(
        dict(
            purpose='renter',
            prompt_class='parse',
            subject=PolicySubject(tenant_id=tenant, local_only=False),
            event='upstream_refusal',
            candidates=candidates(LOCAL, MESH),
            refusal={'model': refused, 'reason': 'blocked'},
        )
    )
    verdict = evaluate_deterministic_policy(store, tenant, body)
    assert verdict.action == 'reroute'
    assert verdict.permitted_models == ['local-small', 'mesh-model']
    assert verdict.allow_external_reroute is False


def _reader_headers(tenant, *, token='s' * 32, extra=None):
    headers = {
        'X-Tenant-ID': str(tenant),
        'X-Internal-Token': token,
    }
    if extra:
        headers.update(extra)
    return headers


async def test_http_reader_token_unconfigured(http_client, tenant_a, monkeypatch):
    monkeypatch.delenv('AIUDITOR_AI_SERVICE_READER_TOKEN', raising=False)
    body = request_for(tenant_a).model_dump(mode='json')
    missing = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(tenant_a),
    )
    assert missing.status_code == 503
    assert 'AIUDITOR_AI_SERVICE_READER_TOKEN' in missing.text

    monkeypatch.setenv('AIUDITOR_AI_SERVICE_READER_TOKEN', '')
    empty = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(tenant_a),
    )
    assert empty.status_code == 503
    assert 'AIUDITOR_AI_SERVICE_READER_TOKEN' in empty.text


async def test_http_requires_reader_credential(http_client, tenant_a, monkeypatch):
    monkeypatch.setenv('AIUDITOR_AI_SERVICE_READER_TOKEN', 's' * 32)
    monkeypatch.setenv('AIUDITOR_CONDUCTOR_TOKEN', 'c' * 32)
    monkeypatch.setenv('AIUDITOR_CONDUCTOR_TENANT_ID', str(tenant_a))
    body = request_for(tenant_a).model_dump(mode='json')
    denied = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(tenant_a, token='missing'),
    )
    assert denied.status_code == 401
    wrong = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers={'X-Tenant-ID': str(tenant_a), 'X-Internal-Token': 'c' * 32},
    )
    assert wrong.status_code == 403
    allowed = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(tenant_a),
    )
    assert allowed.status_code == 200


async def test_http_ignores_removed_caller_tenant_header(http_client, tenant_a, monkeypatch):
    monkeypatch.setenv('AIUDITOR_AI_SERVICE_READER_TOKEN', 's' * 32)
    body = request_for(tenant_a).model_dump(mode='json')
    response = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(
            tenant_a,
            extra={'X-Caller-Tenant-ID': str(uuid.uuid4())},
        ),
    )
    assert response.status_code == 200


async def test_route_skips_model_calls(http_client, tenant_a, monkeypatch):
    monkeypatch.setenv('AIUDITOR_AI_SERVICE_READER_TOKEN', 's' * 32)
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    monkeypatch.setenv('AI_SERVICE_URL', 'http://ai-service.test')
    monkeypatch.setenv('AIUDITOR_AI_SERVICE_TOKEN', 't' * 32)
    called = AsyncMock()
    monkeypatch.setattr(
        'aiuditor_service.content_review.ai_service.AiServiceReviewClient.review',
        called,
    )
    store, tenant = policy_row()
    body = request_for(tenant).model_dump(mode='json')
    response = await http_client.post(
        '/api/v1/aiuditor/deterministic-policy',
        json=body,
        headers=_reader_headers(tenant),
    )
    assert response.status_code == 200
    called.assert_not_called()

async def test_reader_rechecks_tenant_before_loading_policy(http_client, monkeypatch):
    from aiuditor_service.interfaces.api import routes
    from fastapi import HTTPException
    from unittest.mock import Mock

    monkeypatch.setenv('AIUDITOR_AI_SERVICE_READER_TOKEN', 's' * 32)
    store, tenant = policy_row()
    body = request_for(tenant).model_dump(mode='json')
    status = AsyncMock(side_effect=[None, HTTPException(403), HTTPException(503)])
    read = Mock(return_value=store)
    monkeypatch.setattr(routes, 'require_service_tenant', status)
    monkeypatch.setattr(routes, '_policies', read)
    path = '/api/v1/aiuditor/deterministic-policy'
    invalid = await http_client.post(path, json=body, headers=_reader_headers(tenant, token='missing'))
    assert invalid.status_code == 401
    status.assert_not_awaited()
    for expected in (200, 403, 503):
        result = await http_client.post(path, json=body, headers=_reader_headers(tenant))
        assert result.status_code == expected
        status.assert_awaited_with(tenant)
    assert status.await_count == 3
    read.assert_called_once()
