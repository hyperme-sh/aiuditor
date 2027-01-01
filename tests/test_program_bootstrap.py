"""Deployment provisioning fills program configuration, never host approvals."""
import asyncio
from types import SimpleNamespace
import uuid

import pytest

from aiuditor_service.domain.models import SuiteMemberCreate
from aiuditor_service.persist import MemoryPersistSession
from aiuditor_service.program import put_suite_member
from aiuditor_service.program_bootstrap import bootstrap_core_suite, run_program_bootstrap
from aiuditor_service.role import AiuditorRole
from aiuditor_service.store import SuiteStore
from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID


def test_defaults_survive_reload_without_overwriting_operator_program():
    persist = MemoryPersistSession()
    store = SuiteStore(persist=persist)
    tenant = uuid.uuid4()
    custom = put_suite_member(store, tenant, SuiteMemberCreate(
        class_id="agx-large", catalog_id="operator-model", pack_id="thin-v1",
    ))
    assert bootstrap_core_suite(store, tenant) == 1
    assert store.list_for(tenant, class_id="agx-large") == [custom]
    ids = {row.id for row in store.list_for(tenant)}
    reloaded = SuiteStore(persist=persist)
    assert bootstrap_core_suite(reloaded, tenant) == 0
    assert {row.id for row in reloaded.list_for(tenant)} == ids
    assert len(reloaded.list_for(tenant, class_id="nx-volume")) == 1
    assert reloaded.list_for(uuid.uuid4()) == []
    assert all(not rows for table, rows in persist.snapshot().items()
               if table != "suite_members")


@pytest.mark.parametrize("role,enabled,expected", [
    (AiuditorRole.GLOBAL, "true", 2),
    (AiuditorRole.GLOBAL, "false", 0),
    (AiuditorRole.OPERATOR, "true", 0),
    (AiuditorRole.WITNESS, "true", 0),
])
async def test_bootstrap_is_explicit_and_marketplace_writer_only(monkeypatch, role, enabled, expected):
    monkeypatch.setenv("AIUDITOR_BOOTSTRAP_CORE_SUITE", enabled)
    store = SuiteStore()
    app = SimpleNamespace(state=SimpleNamespace(aiuditor_role=role, suite_store=store))
    await run_program_bootstrap(app, stop=asyncio.Event())
    assert len(store.list_for(MARKETPLACE_TENANT_ID)) == expected


async def test_bootstrap_retries_tenant_creation_race(monkeypatch):
    monkeypatch.setenv("AIUDITOR_BOOTSTRAP_CORE_SUITE", "true")
    store = SuiteStore()
    app = SimpleNamespace(state=SimpleNamespace(aiuditor_role=AiuditorRole.GLOBAL, suite_store=store))
    attempts = []
    real = bootstrap_core_suite

    def initially_unavailable(store, tenant):
        attempts.append(tenant)
        if len(attempts) == 1:
            raise RuntimeError("tenant not created yet")
        return real(store, tenant)

    monkeypatch.setattr("aiuditor_service.program_bootstrap.bootstrap_core_suite", initially_unavailable)
    await asyncio.wait_for(run_program_bootstrap(app, stop=asyncio.Event(), retry_s=.001), timeout=5)
    assert len(attempts) == 2
    assert len(store.list_for(MARKETPLACE_TENANT_ID)) == 2


async def test_failed_bootstrap_can_shut_down(monkeypatch):
    monkeypatch.setenv("AIUDITOR_BOOTSTRAP_CORE_SUITE", "true")
    stop = asyncio.Event()
    app = SimpleNamespace(state=SimpleNamespace(aiuditor_role=AiuditorRole.GLOBAL, suite_store=SuiteStore()))

    def unavailable(*args):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr("aiuditor_service.program_bootstrap.bootstrap_core_suite", unavailable)
    task = asyncio.create_task(run_program_bootstrap(app, stop=stop, retry_s=60))
    await asyncio.sleep(.01)
    stop.set()
    await asyncio.wait_for(task, timeout=2)


async def test_service_lifespan_initializes_persisted_suite(app, monkeypatch):
    from asgi_lifespan import LifespanManager

    monkeypatch.setenv("AIUDITOR_BOOTSTRAP_CORE_SUITE", "true")
    monkeypatch.setenv("AIUDITOR_CRAWL_SOURCE", "static")
    async with LifespanManager(app):
        await asyncio.wait_for(app.state.program_bootstrap_task, timeout=5)
        assert len(app.state.suite_store.list_for(MARKETPLACE_TENANT_ID)) == 2
        assert app.state.envelope_store.list_for(MARKETPLACE_TENANT_ID) == []


async def test_lifespan_failure_stops_all_workers(app):
    with pytest.raises(RuntimeError, match="scope failed"):
        async with app.router.lifespan_context(app):
            raise RuntimeError("scope failed")

    assert app.state.program_bootstrap_task.done()
    assert app.state.hydrate_task.done()
    assert app.state.crawl_task.done()


@pytest.mark.parametrize("role,tier", [(AiuditorRole.WITNESS, "test"), (AiuditorRole.OPERATOR, "production")])
async def test_halo_fixture_is_test_operator_only(monkeypatch, role, tier):
    monkeypatch.setenv("HYPERMESH_DEPLOYMENT_TIER", tier)
    store = SuiteStore()
    app = SimpleNamespace(state=SimpleNamespace(aiuditor_role=role, suite_store=store))
    await run_program_bootstrap(app, stop=asyncio.Event())
    assert not store.list_for(MARKETPLACE_TENANT_ID)


async def test_halo_fixture_is_idempotent_and_preserves_operator_choices(monkeypatch):
    monkeypatch.setenv("HYPERMESH_DEPLOYMENT_TIER", "test")
    tenant = MARKETPLACE_TENANT_ID
    store = SuiteStore()
    app = SimpleNamespace(state=SimpleNamespace(aiuditor_role=AiuditorRole.OPERATOR, suite_store=store))
    put_suite_member(store, tenant, SuiteMemberCreate(
        class_id="amd-ryzen-ai-max-395", catalog_id="operator-model", pack_id="thin-v1"))
    for _ in range(2):
        await run_program_bootstrap(app, stop=asyncio.Event())
        assert {row.class_id: row.catalog_id for row in store.list_for(tenant)} == {
            "amd-ryzen-ai-max-395": "operator-model",
            "amd-ryzen-ai-max-495": "native-llama-3.1-8b-q4-amd-ryzen-ai-max-495",
        }
    assert all(not rows for table, rows in store.persist.snapshot().items() if table != "suite_members")


async def test_authenticated_halo_program_and_measured_reference(app, http_client, tenant_a, monkeypatch):
    from aiuditor_service.program_bootstrap import HALO_TEST_SUITE
    from test_lab_reporting import KEY, report, signed

    monkeypatch.setenv("AIUDITOR_LAB_REPORT_KEY", KEY)
    monkeypatch.setenv("AIUDITOR_PROGRAM_READ_TOKEN", "certification-list-reader")
    monkeypatch.setenv("AIUDITOR_PROGRAM_READ_TENANT_ID", str(tenant_a))
    headers = {"X-Tenant-ID": str(tenant_a), "X-Internal-Token": "certification-list-reader"}
    assert bootstrap_core_suite(app.state.suite_store, tenant_a, HALO_TEST_SUITE) == 2
    for hardware, catalog, pack in HALO_TEST_SUITE:
        params = {"class_id": hardware}
        suite = await http_client.get("/api/v1/aiuditor/suite", headers=headers, params=params)
        assert [(r["class_id"], r["catalog_id"], r["pack_id"]) for r in suite.json()] == [(hardware, catalog, pack)]
        url = "/api/v1/aiuditor/envelopes"
        assert (await http_client.get(url, headers=headers, params=params)).json() == []
        body = report(tenant_a, origin="qualification")
        body["envelope"].update(class_id=hardware, catalog_id=catalog, context=16384,
                                thermal_c=None, runtime="vulkan-llama-bench-depth-v1")
        req = signed(body)
        req["headers"]["If-None-Match"] = "*"
        created = await http_client.post(url + "/initial", **req)
        assert created.status_code == 201, created.text
        rows = (await http_client.get(url, headers=headers, params=params)).json()
        assert len(rows) == 1 and rows[0]["measurement_verified"] and rows[0]["catalog_id"] == catalog
