"""AIuditor-owned cadence and single-writer crawl claims.

A SQL claim lives on the tenant row and renews in short transactions.
Transactions are short: started_at commits before network intake, and finish
commits afterward. An expired claim preserves started_at,
so a restart waits the remaining interval. Memory is for SQL-disabled tests.
"""
from __future__ import annotations

import hashlib
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from aiuditor_service.models import AiuditorCrawlState


def remaining_s(started, finished, now, every):
    return max(0.0, every - (now - (finished or started)).total_seconds())


@dataclass
class CrawlDecision:
    lease: object | None
    wait_s: float = 0


class MemoryCrawlSchedule:
    def __init__(self, clock=lambda: datetime.now(UTC)):
        self.clock = clock
        self.rows = {}
        self.active = set()
        self.lock = threading.Lock()

    def claim_due(self, tenant_id, every):
        with self.lock:
            now = self.clock()
            if tenant_id in self.active:
                return CrawlDecision(None, 1)
            row = self.rows.get(tenant_id)
            wait = remaining_s(row["started_at"], row["finished_at"], now, every) if row else 0
            if wait > 0:
                return CrawlDecision(None, wait)
            self.rows[tenant_id] = dict(started_at=now, finished_at=None, error_count=0)
            self.active.add(tenant_id)
            return CrawlDecision(_MemoryLease(self, tenant_id))


class _MemoryLease:
    def __init__(self, store, tenant_id):
        self.store, self.tenant_id = store, tenant_id

    def finish(self, error_count):
        with self.store.lock:
            self.store.rows[self.tenant_id].update(finished_at=self.store.clock(), error_count=error_count)

    def close(self):
        with self.store.lock:
            self.store.active.discard(self.tenant_id)


LEASE_DURATION = timedelta(minutes=2)


def _set_tenant(connection, tenant_id):
    connection.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                       {"tenant": str(tenant_id)})


class CrawlLeaseLost(RuntimeError):
    """A successor or expiry has ended this writer's claim."""


class SqlCrawlSchedule:
    def __init__(self, engine):
        self.engine = engine

    def claim_due(self, tenant_id, every):
        key = int.from_bytes(hashlib.sha256(b"aiuditor-crawl:" + tenant_id.bytes).digest()[:8], signed=True)
        with self.engine.begin() as connection:
            _set_tenant(connection, tenant_id)
            # This also excludes a running crawler from before the lease migration.
            if not connection.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": key}):
                return CrawlDecision(None, 1)
            row = connection.execute(select(AiuditorCrawlState).where(
                AiuditorCrawlState.tenant_id == tenant_id).with_for_update()).mappings().first()
            now = connection.scalar(select(func.clock_timestamp()))
            if row:
                wait = remaining_s(row["started_at"], row["finished_at"], now, every)
                if row["lease_until"]:
                    wait = max(wait, (row["lease_until"] - now).total_seconds())
                if wait > 0:
                    return CrawlDecision(None, wait)
            run_id = uuid.uuid4()
            values = dict(run_id=run_id, started_at=now, finished_at=None, error_count=0,
                          lease_until=now + LEASE_DURATION)
            connection.execute(insert(AiuditorCrawlState).values(tenant_id=tenant_id, **values)
                               .on_conflict_do_update(index_elements=["tenant_id"], set_=values))
        return CrawlDecision(_SqlLease(self.engine, tenant_id, run_id, key))


class _SqlLease:
    def __init__(self, engine, tenant_id, run_id, key):
        self.engine, self.tenant_id, self.run_id = engine, tenant_id, run_id
        self.key = key

    @contextmanager
    def candidate_scope(self, persist):
        # Share the candidate transaction with all store operations. A takeover
        # cannot commit between ownership validation and the candidate write.
        with self.engine.begin() as connection:
            _set_tenant(connection, self.tenant_id)
            connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": self.key})
            active = connection.scalar(select(AiuditorCrawlState.run_id).where(
                AiuditorCrawlState.tenant_id == self.tenant_id,
                AiuditorCrawlState.lease_until > func.clock_timestamp(),
            ))
            if active != self.run_id:
                raise CrawlLeaseLost("Crawl candidate lost its lease")
            with persist.candidate_scope(connection=connection):
                yield

    def _update(self, **values):
        with self.engine.begin() as connection:
            _set_tenant(connection, self.tenant_id)
            updated = connection.execute(update(AiuditorCrawlState).where(
                AiuditorCrawlState.tenant_id == self.tenant_id,
                AiuditorCrawlState.run_id == self.run_id,
                AiuditorCrawlState.lease_until > func.clock_timestamp(),
            ).values(**values))
            return updated.rowcount == 1

    def renew(self):
        if not self._update(lease_until=func.clock_timestamp() + LEASE_DURATION):
            raise CrawlLeaseLost("Crawl lease expired")

    def finish(self, error_count):
        if not self._update(finished_at=func.clock_timestamp(), error_count=error_count, lease_until=None):
            raise CrawlLeaseLost("Crawl completion lost its lease")

    def close(self):
        self._update(lease_until=None)


def resolve_crawl_schedule(persist):
    factory = getattr(persist, "_session_factory", None)
    if factory is None:
        return MemoryCrawlSchedule()
    with factory() as session:
        return SqlCrawlSchedule(session.get_bind())
