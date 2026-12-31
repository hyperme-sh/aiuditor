import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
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


class _FakeAsyncSession:
  def __init__(self, sync_session):
      self.sync_session = sync_session


def test_get_content_review_reuses_request_session(monkeypatch):
    sync = _FakeSyncSession()
    token = set_db_session(_FakeAsyncSession(sync))
    factory_calls = []
    persist = SqlPersistSession(session_factory=lambda: factory_calls.append(1))
    try:
        tid = uuid.uuid4()
        persist.get_content_review(tid, 'cache-key')
        assert sync.get_calls == 1
        assert factory_calls == []
    finally:
        reset_db_session(token)


def test_upsert_content_review_reuses_request_session(monkeypatch):
    sync = _FakeSyncSession()
    token = set_db_session(_FakeAsyncSession(sync))
    factory_calls = []
    persist = SqlPersistSession(session_factory=lambda: factory_calls.append(1))
    try:
        tid = uuid.uuid4()
        persist.upsert_content_review(
            tid,
            'cache-key',
            uuid.uuid4(),
            datetime.now(UTC) + timedelta(minutes=10),
            {'status': 'decided'},
        )
        assert factory_calls == []
        assert len(sync.executed) >= 2
    finally:
        reset_db_session(token)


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