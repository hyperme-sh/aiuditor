"""Claim violation delivery on its owner row before contacting Plane."""
import asyncio
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from threading import Lock
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import text


def busy():
    return HTTPException(503, "Enforcement in progress; retry")


@contextmanager
def tenant_session(persist, tenant):
    # A claim must commit before the external call, independent of any caller scope.
    with persist.independent_transaction() as session:
        session.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                        {"tenant": str(tenant)})
        yield session


@contextmanager
def memory_claim(store, tenant, operation):
    persist = store.persist
    locks = persist.__dict__.setdefault("_enforcement_locks", {})
    lock = locks.setdefault((tenant, operation), Lock())
    if not lock.acquire(blocking=False):
        raise busy()
    try:
        row = store.for_tenant(tenant).get(operation)
        if row is None:
            raise HTTPException(404, "Violation not found")
        if row.enforcement_completed_at is not None:
            yield False
            return
        row = store.put(row.model_copy(update={"enforcement_attempts": row.enforcement_attempts + 1}))
        yield True
        store.put(row.model_copy(update={"enforcement_completed_at": datetime.now(UTC)}))
    finally:
        lock.release()


def claim_row(persist, tenant, params):
    with tenant_session(persist, tenant) as session:
        claimed = session.execute(text("""
            UPDATE aiuditor_violations
            SET claim_token=:token, claim_until=clock_timestamp() + interval '60 seconds',
                enforcement_attempts=enforcement_attempts+1
            WHERE tenant_id=:tenant AND id=:operation AND enforcement_completed_at IS NULL
              AND (claim_until IS NULL OR claim_until <= clock_timestamp())
            RETURNING id
        """), params).scalar_one_or_none()
        if claimed is None:
            row = session.execute(text("""
                SELECT enforcement_completed_at FROM aiuditor_violations
                WHERE tenant_id=:tenant AND id=:operation
            """), params).one_or_none()
            if row is None:
                raise HTTPException(404, "Violation not found")
            if row.enforcement_completed_at is None:
                raise busy()
    return claimed is not None


def finish_row(persist, tenant, params, delivered):
    with tenant_session(persist, tenant) as session:
        updated = session.execute(text("""
            UPDATE aiuditor_violations SET claim_token=NULL, claim_until=NULL,
                enforcement_completed_at=CASE WHEN :delivered THEN clock_timestamp()
                                              ELSE enforcement_completed_at END
            WHERE tenant_id=:tenant AND id=:operation AND claim_token=:token
        """), dict(params, delivered=delivered)).rowcount
    if delivered and not updated:
        raise busy()


@asynccontextmanager
async def delivery_claim(store, tenant, operation):
    """Release the database before the hop and fence its acknowledgement."""
    persist = store.persist
    if hasattr(persist, "rows"):
        with memory_claim(store, tenant, operation) as deliver:
            yield deliver
        return
    params = {"tenant": tenant, "operation": operation, "token": uuid4()}
    # Checkout can wait for another request on this same event loop. Keep each
    # entire synchronous transaction on a worker, including commit and cleanup.
    claimed = await asyncio.to_thread(claim_row, persist, tenant, params)
    if not claimed:
        yield False
        return
    delivered = False
    try:
        yield True
        delivered = True
    finally:
        await asyncio.to_thread(finish_row, persist, tenant, params, delivered)
