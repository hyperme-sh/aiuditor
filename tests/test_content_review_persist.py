import uuid
from contextlib import contextmanager, nullcontext
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import UTC, datetime, timedelta

from aiuditor_service.persist import SqlPersistSession, _SCOPE
from controlplane_tenancy.db_session import reset_db_session, set_db_session


class _FakeSyncSession:
    def __init__(self):
        self.get_calls = 0
        self.executed = []

    def get(self, _model, _key):
        self.get_calls += 1
        return None

    def execute(self, statement, params=None):
        self.executed.append((statement, params))

    @contextmanager
    def begin_nested(self):
        yield


    def begin(self):
        return nullcontext()


def test_cache_uses_sync_owner_sessions_with_async_request_bound():
    sync = _FakeSyncSession()
    token = set_db_session(AsyncSession())
    persist = SqlPersistSession(session_factory=lambda: nullcontext(sync))
    try:
        tid = uuid.uuid4()
        persist.get_content_review(tid, 'cache-key')
        assert sync.get_calls == 1
        persist.upsert_content_review(
            tid, 'cache-key', uuid.uuid4(), datetime.now(UTC) + timedelta(minutes=10),
            {'status': 'decided'},
        )
        assert len(sync.executed) >= 2
        before = len(sync.executed)
        persist.purge_expired_content_reviews(tid)
        assert len(sync.executed) > before
        assert _SCOPE.get() is None
    finally:
        reset_db_session(token)


def test_cache_reuses_scoped_sync_owner_session():
    sync = _FakeSyncSession()
    token = _SCOPE.set(sync)
    try:
        persist = SqlPersistSession(session_factory=None)
        persist.get_content_review(uuid.uuid4(), 'cache-key')
        assert sync.get_calls == 1
    finally:
        _SCOPE.reset(token)


def test_memory_cache_keeps_datetime_expiry_across_writes():
    from aiuditor_service.content_review.contracts import AiServiceReviewResponse, ReviewFinding, ReviewResult
    from aiuditor_service.content_review.store import ContentReviewStore
    from aiuditor_service.persist import MemoryPersistSession

    persist = MemoryPersistSession()
    store = ContentReviewStore(persist=persist)
    tenant = uuid.uuid4()
    body_key = 'cache-body-key'
    request_id = uuid.uuid4()
    upstream = uuid.uuid4()
    response = lambda: AiServiceReviewResponse(
        request_id=request_id,
        status='decided',
        result=ReviewResult(findings=[ReviewFinding(category='personal_data_export', decision='flag')]),
        attempts=1,
    )

    for _ in range(2):
        store.store_model_response(
            tenant_id=tenant,
            body_key=body_key,
            upstream_request_id=upstream,
            response=response(),
            policy_version='policy:none',
            heuristic_version='heuristics:1',
            prompt_version='content-review-prompt-v1',
            model_config_version='unset',
        )

    row = store.read(tenant, body_key)
    assert row is not None
    assert isinstance(row.expires_at, datetime)
    cached = persist.get_content_review(tenant, body_key)
    assert isinstance(cached['expires_at'], datetime)


def test_memory_persist_purges_expired_content_reviews():
    from aiuditor_service.persist import MemoryPersistSession

    persist = MemoryPersistSession()
    tenant = uuid.uuid4()
    expired = datetime.now(UTC) - timedelta(minutes=1)
    future = datetime.now(UTC) + timedelta(minutes=10)
    persist.upsert_content_review(tenant, 'expired', uuid.uuid4(), expired, {'status': 'decided'})
    persist.upsert_content_review(tenant, 'fresh', uuid.uuid4(), future, {'status': 'decided'})
    assert persist.get_content_review(tenant, 'expired') is None
    assert persist.get_content_review(tenant, 'fresh') is not None


def test_get_content_review_falls_back_without_request_session():
    sync = _FakeSyncSession()

    @contextmanager
    def factory():
        yield sync

    persist = SqlPersistSession(session_factory=factory)
    persist.get_content_review(uuid.uuid4(), 'cache-key')
    assert sync.get_calls == 1
    assert _SCOPE.get() is None