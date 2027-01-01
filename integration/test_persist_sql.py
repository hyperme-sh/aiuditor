"""Bounce-proof SqlPersistSession against a migrated Postgres.

Skipped without Docker. Prompt bodies and signed tickets stay off the row.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from aiuditor_service.domain.models import (
    Contract,
    ContractParty,
    ContractStatus,
    CrawlCandidate,
    CrawlCandidateStatus,
)
from aiuditor_service.persist import SqlPersistSession, resolve_persist
from aiuditor_service.store import CandidateStore, new_stores

pytestmark = pytest.mark.integration


from machine_postgres import migrated_postgres


def _plant_tenant(url: str, tenant_id: uuid.UUID) -> None:
    eng = create_engine(url)
    with eng.begin() as cx:
        cx.execute(
            text("INSERT INTO tenants (id, name, is_active) VALUES (:id, :name, true)"),
            {"id": tenant_id, "name": f"aiuditor-bounce-{tenant_id.hex[:8]}"},
        )


def _signed_contract(tenant: uuid.UUID) -> Contract:
    now = datetime.now(UTC)
    return Contract(
        id=uuid.uuid4(),
        tenant_id=tenant,
        parties=[
            ContractParty(role="renter", subject="renter@example.com"),
            ContractParty(role="host", subject="agx-host"),
        ],
        meters=["wall_time", "capacity_block"],
        rail="stripe",
        until=now + timedelta(hours=2),
        dispute_tip="cert plus lease audit",
        status=ContractStatus.SIGNED,
        signed_by="checkout",
        created_at=now,
        signed_at=now,
    )


def test_sql_persist_survives_new_store_session(migrated_postgres: str) -> None:
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    row = _signed_contract(tenant)

    writer = new_stores(SqlPersistSession.from_url(migrated_postgres))
    writer.contract_store.put(row)

    bounced = new_stores(SqlPersistSession.from_url(migrated_postgres))
    restored = bounced.contract_store.get(tenant, row.id)
    assert restored is not None
    assert restored.id == row.id
    assert restored.rail == "stripe"
    assert restored.status is ContractStatus.SIGNED
    assert [party.role for party in restored.parties] == ["renter", "host"]
    assert restored.dispute_tip == "cert plus lease audit"
    dumped = bounced.persist.snapshot()["contracts"][str(tenant)][str(row.id)]
    assert "prompt" not in dumped
    assert "ticket" not in dumped


def test_resolve_persist_pings_migrated_postgres(migrated_postgres: str) -> None:
    persist = resolve_persist(True, migrated_postgres)
    assert isinstance(persist, SqlPersistSession)
    persist.ping()


_OVERSIZE = 11_264_441_216


def _candidate(tenant: uuid.UUID, *, file_name: str, size_bytes: int = _OVERSIZE) -> CrawlCandidate:
    now = datetime.now(UTC)
    return CrawlCandidate(
        id=uuid.uuid4(),
        tenant_id=tenant,
        repo="bartowski/Llama-3.1-8B-Instruct-GGUF",
        revision="main",
        file_name=file_name,
        size_bytes=size_bytes,
        license="llama3",
        quant="Q4_K_M",
        file_hash="sha256:" + ("ab" * 32),
        publisher="bartowski",
        catalog_id="hf-llama-8b",
        class_id="agx-large",
        status=CrawlCandidateStatus.FIT,
        soak_job_id=None,
        created_at=now,
        updated_at=now,
    )


def test_sql_persist_stores_size_bytes_above_integer_max(migrated_postgres: str) -> None:
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    row = _candidate(tenant, file_name="Llama-3.1-8B-Instruct-Q4_K_M.gguf")
    writer = CandidateStore(persist=SqlPersistSession.from_url(migrated_postgres))
    writer.put(row)

    bounced = CandidateStore(persist=SqlPersistSession.from_url(migrated_postgres))
    restored = bounced.get(tenant, row.id)
    assert restored is not None
    assert restored.size_bytes == _OVERSIZE


def test_failed_candidate_savepoint_does_not_drop_the_next_write(
    migrated_postgres: str,
) -> None:
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    persist = SqlPersistSession.from_url(migrated_postgres)
    missing_tenant = uuid.uuid4()
    bad = _candidate(missing_tenant, file_name="bad.gguf")
    good = _candidate(tenant, file_name="ok.gguf")

    with persist.candidate_scope():
        with pytest.raises(Exception):
            persist.upsert("candidates", missing_tenant, bad.id, bad.model_dump())
        persist.upsert("candidates", tenant, good.id, good.model_dump())

    restored = CandidateStore(persist=SqlPersistSession.from_url(migrated_postgres)).get(
        tenant, good.id
    )
    assert restored is not None
    assert restored.size_bytes == _OVERSIZE
    assert restored.file_name == "ok.gguf"


def test_core_suite_bootstrap_serializes_replicas(migrated_postgres: str) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from aiuditor_service.program_bootstrap import bootstrap_core_suite
    from aiuditor_service.store import SuiteStore

    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    barrier = Barrier(2)

    def initialize():
        store = SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
        barrier.wait(timeout=10)
        return bootstrap_core_suite(store, tenant)

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: initialize(), range(2)))
    assert sorted(results) == [0, 2]
    reloaded = SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
    assert len(reloaded.list_for(tenant)) == 2
    assert bootstrap_core_suite(reloaded, tenant) == 0


def test_core_suite_bootstrap_waits_for_real_tenant(migrated_postgres: str) -> None:
    from sqlalchemy.exc import IntegrityError
    from aiuditor_service.program_bootstrap import bootstrap_core_suite
    from aiuditor_service.store import SuiteStore

    tenant = uuid.uuid4()
    store = SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
    with pytest.raises(IntegrityError):
        bootstrap_core_suite(store, tenant)
    assert store.list_for(tenant) == []
    _plant_tenant(migrated_postgres, tenant)
    assert bootstrap_core_suite(store, tenant) == 2


def test_conditional_envelope_insert_is_atomic_across_sessions(migrated_postgres):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from aiuditor_service.domain.models import ClassEnvelope
    tenant=uuid.uuid4();_plant_tenant(migrated_postgres,tenant)
    clock=datetime.now(UTC)
    barrier=Barrier(2)
    def attempt(rate):
        persist=SqlPersistSession.from_url(migrated_postgres)
        payload=ClassEnvelope(id=uuid.uuid4(),tenant_id=tenant,class_id="agx-large",catalog_id="race-model",file_hash="sha256:"+"a"*64,runtime="nvidia",fit=True,decode_tok_s=rate,created_at=clock,updated_at=clock).model_dump()
        barrier.wait(timeout=10)
        return persist.create_envelope(payload),rate
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(attempt,[11.0,23.0]))
    assert sum(created for created,_ in results)==1
    rows=SqlPersistSession.from_url(migrated_postgres).load_rows("envelopes",tenant)
    assert len(rows)==1
    assert next(iter(rows.values()))["decode_tok_s"]==next(rate for created,rate in results if created)


def test_connection_plane_survives_reload(migrated_postgres):
    from aiuditor_service.domain.models import Connection, ConnectionKind, ConnectionPurpose, ConnectionStatus
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    row = Connection(id=uuid.uuid4(), tenant_id=tenant, control_plane_id="plane-a",
                     kind=ConnectionKind.PROVIDER, purpose=ConnectionPurpose.AUDITOR,
                     endpoint="https://example.test", status=ConnectionStatus.PENDING,
                     created_at=datetime.now(UTC))
    writer = new_stores(SqlPersistSession.from_url(migrated_postgres))
    writer.connection_store.put(row)
    reader = new_stores(SqlPersistSession.from_url(migrated_postgres))
    assert reader.connection_store.get(tenant, row.id).control_plane_id == "plane-a"


def test_checkout_owner_concurrent_replay_and_restart(migrated_postgres):
    from concurrent.futures import ThreadPoolExecutor
    from aiuditor_service.contracts import fulfill_checkout_contract
    from aiuditor_service.domain.models import ContractFulfill
    from aiuditor_service.store import ContractStore
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    body = ContractFulfill(lease_id=uuid.uuid4(), renter_subject='renter', host_subject='host')
    def run(_):
        store = ContractStore(persist=SqlPersistSession.from_url(migrated_postgres))
        return fulfill_checkout_contract(store, tenant, body).id
    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(run, range(6)))
    assert len(set(ids)) == 1
    assert run(None) == ids[0]
    store = ContractStore(persist=SqlPersistSession.from_url(migrated_postgres))
    assert len(store.list_for(tenant)) == 1


def test_checkout_owner_sign_failure_rolls_back_draft(migrated_postgres, monkeypatch):
    from aiuditor_service import contracts
    from aiuditor_service.domain.models import ContractFulfill
    from aiuditor_service.store import ContractStore
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    body = ContractFulfill(lease_id=uuid.uuid4(), renter_subject='renter', host_subject='host')
    def fail(*args, **kwargs):
        raise RuntimeError('sign failed')
    store = ContractStore(persist=SqlPersistSession.from_url(migrated_postgres))
    monkeypatch.setattr(contracts, 'sign_contract', fail)
    with pytest.raises(RuntimeError):
        contracts.fulfill_checkout_contract(store, tenant, body)
    assert store.list_for(tenant) == []


def test_named_owner_contract_can_only_bind_one_concurrent_lease(migrated_postgres):
    from concurrent.futures import ThreadPoolExecutor
    from fastapi import HTTPException
    from aiuditor_service.contracts import fulfill_checkout_contract
    from aiuditor_service.domain.models import ContractFulfill
    from aiuditor_service.store import ContractStore
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    seed = ContractStore(persist=SqlPersistSession.from_url(migrated_postgres))
    signed = _signed_contract(tenant)
    seed.put(signed)
    def run(_):
        store = ContractStore(persist=SqlPersistSession.from_url(migrated_postgres))
        body = ContractFulfill(lease_id=uuid.uuid4(), contract_id=signed.id,
            renter_subject='renter@example.com', host_subject='agx-host')
        try:
            return fulfill_checkout_contract(store, tenant, body).lease_id
        except HTTPException as exc:
            assert exc.status_code == 409
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run, range(4)))
    successful = [r for r in results if r is not None]
    assert len(successful) == 1
    assert seed.get(tenant, signed.id).lease_id == successful[0]


def test_suite_compare_and_set_serializes_replicas_and_recovers(migrated_postgres):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from fastapi import HTTPException
    from aiuditor_service.domain.models import SuiteMemberCreate, SuiteMemberReplace
    from aiuditor_service.program import put_suite_member, replace_suite_member
    from aiuditor_service.store import SuiteStore
    tenant = uuid.uuid4()
    _plant_tenant(migrated_postgres, tenant)
    current = put_suite_member(SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres)),tenant,
        SuiteMemberCreate(class_id="nx-volume",catalog_id="legacy-model",pack_id="pack-v1"))
    barrier = Barrier(2)
    def replace(catalog):
        store = SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
        store.get(tenant,current.id)  # A long-lived reader must refresh after the lock.
        barrier.wait(timeout=10)
        try:
            return replace_suite_member(store,tenant,current.id,SuiteMemberReplace(
                class_id="nx-volume",catalog_id=catalog,pack_id="pack-v1",
                expected_catalog_id="legacy-model",expected_pack_id="pack-v1")).catalog_id
        except HTTPException as error:
            assert error.status_code == 409
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(replace,["nx-model-a","nx-model-b"]))
    assert sum(row is not None for row in results) == 1
    store = SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
    rows = store.list_for(tenant,class_id="nx-volume")
    assert len(rows) == 1 and rows[0].id == current.id
    assert rows[0].catalog_id in {"nx-model-a","nx-model-b"}
    replay = SuiteMemberReplace(class_id="nx-volume",catalog_id=rows[0].catalog_id,pack_id="pack-v1",
        expected_catalog_id="legacy-model",expected_pack_id="pack-v1")
    assert replace_suite_member(store,tenant,current.id,replay) == rows[0]
    with pytest.raises(HTTPException) as wrong_tenant:
        replace_suite_member(store,uuid.uuid4(),current.id,replay)
    assert wrong_tenant.value.status_code == 404


def test_public_default_seed_preserves_reviewed_program(migrated_postgres):
    from aiuditor_service.domain.models import SuiteMemberCreate
    from aiuditor_service.program import put_suite_member, seed_core_suite
    from aiuditor_service.store import SuiteStore
    tenant=uuid.uuid4()
    _plant_tenant(migrated_postgres,tenant)
    store=SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
    original=put_suite_member(store,tenant,SuiteMemberCreate(class_id="nx-volume",catalog_id="reviewed-nx",pack_id="thin-v1"))
    assert len(seed_core_suite(store,tenant))==2
    refreshed=SuiteStore(persist=SqlPersistSession.from_url(migrated_postgres))
    assert refreshed.list_for(tenant,class_id="nx-volume")==[original]
    assert len(seed_core_suite(refreshed,tenant))==2
    assert refreshed.list_for(tenant,class_id="nx-volume")==[original]
