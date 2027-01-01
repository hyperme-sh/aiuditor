"""Durable local decision and nonblocking worker retry against owner PostgreSQL."""
import asyncio
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request
from sqlalchemy import create_engine, text
from aiuditor_service.domain.models import ContractViolationCreate, ViolationKind
from aiuditor_service.hypermesh import FakePlaneHop
from aiuditor_service.interfaces.api.routes import _apply_filed_violation
from aiuditor_service.persist import SqlPersistSession
from aiuditor_service.store import ContractStore, ViolationStore
from aiuditor_service.violations import put_violation
from test_violations import _signed

pytestmark = pytest.mark.integration


def test_concurrent_decision_restart_and_upstream_recovery(migrated_postgres):
    tenant, lease = uuid.uuid4(), uuid.uuid4()
    engine = create_engine(migrated_postgres)
    with engine.begin() as c:
        c.execute(text('INSERT INTO tenants(id,name,is_active) VALUES(:tid,:name,true)'), {'tid':tenant,'name':str(tenant)})
    persist = SqlPersistSession.from_url(migrated_postgres)
    contracts = ContractStore(persist=persist)
    from aiuditor_service.contracts import fulfill_checkout_contract
    from aiuditor_service.domain.models import ContractFulfill
    contract = fulfill_checkout_contract(contracts, tenant, ContractFulfill(
        lease_id=lease, renter_subject='renter', host_subject='host'))
    def file(_):
        p = SqlPersistSession.from_url(migrated_postgres)
        return put_violation(ViolationStore(persist=p), ContractStore(persist=p), tenant,
            contract.id, ContractViolationCreate(kind=ViolationKind.ABUSE))[0]
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(file, range(4)))
    assert len({r.id for r in rows}) == 1
    store = ViolationStore(persist=SqlPersistSession.from_url(migrated_postgres))
    assert len(store.list_for(tenant)) == 1
    plane = FakePlaneHop()
    plane.violate_error = 'upstream unavailable'
    app = SimpleNamespace(state=SimpleNamespace(violation_store=store, plane_hop=plane))
    req = Request({'type':'http','method':'POST','path':'/','headers':[], 'app':app})
    with pytest.raises(HTTPException) as outage:
        asyncio.run(_apply_filed_violation(req, tenant, rows[0]))
    assert outage.value.status_code == 503
    assert store.list_for(tenant)[0].enforcement_completed_at is None
    # A fresh session/store sees the same pending operation.
    app.state.violation_store = ViolationStore(persist=SqlPersistSession.from_url(migrated_postgres))
    plane.violate_error = None
    asyncio.run(_apply_filed_violation(req, tenant, rows[0]))
    asyncio.run(_apply_filed_violation(req, tenant, rows[0]))
    final = app.state.violation_store.list_for(tenant)[0]
    assert final.id == rows[0].id
    assert final.enforcement_completed_at is not None
    assert final.enforcement_attempts == 2
    assert len(plane.violations) == 1
    engine.dispose()


async def test_claim_releases_connection_and_fences_takeover(migrated_postgres):
    from contextlib import AsyncExitStack
    from sqlalchemy.orm import sessionmaker
    from aiuditor_service.enforcement import delivery_claim

    engine = create_engine(migrated_postgres, pool_size=1, max_overflow=0, pool_timeout=0)
    store = ViolationStore(persist=SqlPersistSession(sessionmaker(engine)))
    def violation():
        tenant, op = uuid.uuid4(), uuid.uuid4()
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {"tenant": str(tenant)})
            db.execute(
                text("INSERT INTO tenants(id,name,is_active) VALUES(:tenant,:name,true)"),
                {"tenant": tenant, "name": str(tenant)},
            )
            db.execute(text("""
                INSERT INTO aiuditor_violations(id,tenant_id,contract_id,kind,action,created_at)
                VALUES(:op,:tenant,:contract,'abuse','stop',now())
            """), {"op": op, "tenant": tenant, "contract": uuid.uuid4()})
        return tenant, op
    try:
        first, other = violation(), violation()
        async with AsyncExitStack() as successor:
            with pytest.raises(HTTPException) as stale:
                async with delivery_claim(store, *first) as deliver:
                    assert deliver
                    with pytest.raises(HTTPException) as busy:
                        async with delivery_claim(store, *first):
                            pytest.fail("same operation already has a worker")
                    assert busy.value.status_code == 503
                    async with delivery_claim(store, *other) as independent:
                        assert independent
                    with engine.begin() as db:
                        db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                                   {"tenant": str(first[0])})
                        db.execute(text("UPDATE aiuditor_violations SET claim_until=now() WHERE id=:op"),
                                   {"op": first[1]})
                    assert await successor.enter_async_context(delivery_claim(store, *first))
            assert stale.value.status_code == 503
        async with delivery_claim(store, *first) as replay:
            assert not replay
    finally:
        engine.dispose()
