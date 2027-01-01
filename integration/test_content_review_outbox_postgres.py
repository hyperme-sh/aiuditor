"""Exercise the Conductor rules-only path in the scheduled PostgreSQL suite."""
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from aiuditor_service import atomic_events
from aiuditor_service.content_review.contracts import AiServiceReviewResponse
from aiuditor_service.content_review.pipeline import ContentReviewState
from aiuditor_service.content_review.store import ContentReviewStore
from aiuditor_service.events import REVIEW_RULES_ONLY_V1
from aiuditor_service.interfaces.api import routes
from aiuditor_service.persist import SqlPersistSession, _SCOPE
from test_content_review import FIXTURE_PACK
from test_routing_review import envelope, policy

pytestmark = pytest.mark.integration


@pytest.mark.parametrize('rollback', [False, True])
async def test_rules_only_owner_transaction(migrated_postgres, monkeypatch, rollback):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    policies, tenant, _ = policy()
    monkeypatch.setattr(routes, 'require_reviewer', lambda request: tenant)
    engine = create_engine(migrated_postgres, pool_size=1, max_overflow=0, pool_timeout=2)
    persist = SqlPersistSession(sessionmaker(engine, expire_on_commit=False))
    stages = []

    @event.listens_for(engine, 'after_cursor_execute')
    def observe(connection, cursor, statement, parameters, context, many):
        if 'aiuditor_content_reviews' in statement and statement.startswith('SELECT'):
            stages.append('cache')
        if statement.startswith('INSERT INTO service_outbox'):
            assert _SCOPE.get() is not None and atomic_events._CURRENT.get() is not None
            stages.append('insert')
            if rollback:
                raise RuntimeError('rollback after outbox insert')

    async def review(*, request_id, **kwargs):
        # Record observations outside assertions because caller exceptions
        # become unavailable responses in the real review pipeline.
        stages.append(('review', engine.pool.checkedout(), _SCOPE.get(), atomic_events._CURRENT.get()))
        return AiServiceReviewResponse(
            request_id=request_id, status='deterministic_only', reason='no_qualifying_reviewer',
        )

    state = SimpleNamespace(
        policy_store=policies,
        aiuditor_persist=persist,
        content_review=ContentReviewState(
            caller=SimpleNamespace(review=review), store=ContentReviewStore(persist=persist), pack=FIXTURE_PACK,
        ),
    )
    request = SimpleNamespace(headers={}, app=SimpleNamespace(state=state))
    body = envelope()
    body.request.body = {'messages': [{'role': 'user', 'content': 'fixture malware build payload'}]}
    try:
        # The policy is in memory, but the outbox references the SQL tenant.
        with engine.begin() as db:
            db.execute(
                text('INSERT INTO public.tenants(id, name, is_active) VALUES (:id, :name, true)'),
                {'id': tenant, 'name': str(tenant)},
            )
        if rollback:
            with pytest.raises(RuntimeError, match='rollback after outbox insert'):
                await routes.review_conductor(request, body)
        else:
            verdict = await routes.review_conductor(request, body)
            assert verdict.action == 'deny'
        assert stages[0] == 'cache'
        assert stages[-2:] == [('review', 0, None, None), 'insert']
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {'tenant': str(tenant)})
            rows = db.scalars(text('SELECT envelope FROM service_outbox WHERE tenant_id=:id'), {'id': tenant}).all()
        if rollback:
            assert not rows
        else:
            assert len(rows) == 1
            assert rows[0]['event_type'] == REVIEW_RULES_ONLY_V1
            assert rows[0]['payload']['outcome'] == 'deny'
    finally:
        engine.dispose()
