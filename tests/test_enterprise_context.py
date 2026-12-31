import uuid

import pytest

from aiuditor_service.enterprise_context import apply_enterprise_context
from aiuditor_service.routing_contracts import (
    CategoryRoleRequirement,
    CorporatePolicyRule,
    EnterpriseReviewContext,
    ReviewFlag,
    ReviewVerdict,
    TicketPermission,
)
from aiuditor_service.routing_review import review_async
from aiuditor_service.rules import constraints, enterprise_context_enabled

from test_routing_review import envelope, policy


def _flag(category: str) -> ReviewFlag:
    return ReviewFlag(
        flag_id=uuid.uuid4(),
        category=category,
        severity='medium',
        explanation='synthetic test flag',
    )


def test_enterprise_context_ignored_when_deployment_disabled():
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('destructive_action')])
    context = EnterpriseReviewContext(
        corporate_policy=[CorporatePolicyRule(category='destructive_action')],
    )
    assert apply_enterprise_context(verdict, context, enterprise_deployment=False) == verdict


def test_enterprise_context_unavailable_leaves_flags(monkeypatch):
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('destructive_action')])
    assert apply_enterprise_context(verdict, None, enterprise_deployment=enterprise_context_enabled()) == verdict


def test_blocked_by_policy_denies(monkeypatch):
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('personal_data_export')])
    context = EnterpriseReviewContext(
        corporate_policy=[CorporatePolicyRule(category='personal_data_export')],
    )
    result = apply_enterprise_context(verdict, context, enterprise_deployment=True)
    assert result.action == 'deny'
    assert result.enterprise_outcome == 'blocked_by_policy'
    assert result.flags is None


def test_binding_deny_is_not_lifted_by_ticket():
    verdict = ReviewVerdict(action='deny', reason='blocked', flags=[_flag('destructive_action')])
    context = EnterpriseReviewContext(
        ticket=TicketPermission(ticket_id='INC-1', categories=['destructive_action']),
    )
    assert apply_enterprise_context(verdict, context, enterprise_deployment=True) == verdict


def test_allowed_by_ticket_clears_flag():
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('destructive_action')])
    context = EnterpriseReviewContext(
        ticket=TicketPermission(ticket_id='CHG-42', categories=['destructive_action']),
    )
    result = apply_enterprise_context(verdict, context, enterprise_deployment=True)
    assert result.action == 'allow'
    assert result.enterprise_outcome == 'allowed_by_ticket'
    assert result.ticket_id == 'CHG-42'
    assert result.flags is None


def test_permitted_by_role_clears_flag():
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('authorization_bypass')])
    context = EnterpriseReviewContext(
        roles=['security-analyst'],
        category_roles=[
            CategoryRoleRequirement(category='authorization_bypass', roles=['security-analyst']),
        ],
    )
    result = apply_enterprise_context(verdict, context, enterprise_deployment=True)
    assert result.enterprise_outcome == 'permitted_by_role'
    assert result.flags is None


def test_jit_category_replaces_flag_for_harness():
    verdict = ReviewVerdict(action='allow', reason='ok', flags=[_flag('destructive_action')])
    context = EnterpriseReviewContext(jit_categories=['destructive_action'])
    result = apply_enterprise_context(verdict, context, enterprise_deployment=True)
    assert result.enterprise_outcome == 'jit_approval_required'
    assert result.flags is not None
    assert len(result.flags) == 1
    assert result.flags[0].category == 'jit_approval_required'
    retry = apply_enterprise_context(verdict, context, enterprise_deployment=True)
    assert retry.flags[0].flag_id == result.flags[0].flag_id
    assert result.flags[0].flag_id != verdict.flags[0].flag_id
    other = verdict.model_copy(update={'flags': [_flag('destructive_action')]})
    distinct = apply_enterprise_context(other, context, enterprise_deployment=True)
    assert distinct.flags[0].flag_id != result.flags[0].flag_id


def test_off_mode_public_rules_unchanged_without_enterprise(monkeypatch):
    monkeypatch.delenv('AIUDITOR_ENTERPRISE_CONTEXT', raising=False)
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'off')
    tenant = uuid.uuid4()
    assert constraints(tenant, purpose='service', prompt_class='credential_exfiltration') == {'deny'}


def test_enterprise_mode_restores_public_binding_with_flags_enabled(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    tenant = uuid.uuid4()
    assert constraints(tenant, purpose='service', prompt_class='destructive_action') == {'hold'}


@pytest.mark.asyncio
async def test_review_async_applies_enterprise_context_on_enabled_verdict(monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    store, tenant, _ = policy()
    env = envelope()
    env.enterprise_context = EnterpriseReviewContext(
        ticket=TicketPermission(ticket_id='T-100', categories=['destructive_action']),
    )
    flagged = ReviewVerdict(
        action='allow',
        reason='ok',
        flags=[_flag('destructive_action')],
    )

    async def _stub_apply_content_review(*_args, **_kwargs):
        return flagged, None

    monkeypatch.setattr(
        'aiuditor_service.content_review.pipeline.apply_content_review',
        _stub_apply_content_review,
    )

    class _Request:
        class _State:
            content_review = None
            aiuditor_persist = None

        app = type('App', (), {'state': _State()})()
        headers: dict[str, str] = {}

    verdict = await review_async(_Request(), store, tenant, env)
    assert verdict.action == 'allow'
    assert verdict.enterprise_outcome == 'allowed_by_ticket'
    assert verdict.ticket_id == 'T-100'
    assert verdict.flags is None