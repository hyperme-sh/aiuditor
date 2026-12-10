from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from starlette.responses import Response

import httpx
import pytest
from sqlalchemy.exc import OperationalError

from aiuditor_service.app import create_app


@pytest.mark.parametrize("available", [True, False])
async def test_probes_with_sql_middleware(monkeypatch, available):
    app = create_app()
    connection = AsyncMock()

    class Engine:
        @asynccontextmanager
        async def connect(self):
            if not available:
                raise OperationalError("SELECT 1", {}, OSError("unavailable"))
            yield connection

    app.state.async_engine = Engine()
    deny_status = 200
    calls = []

    @app.middleware("http")
    async def contract_route(request, call_next):
        if request.url.path == "/api/v1/aiuditor/connections":
            calls.append(request.url.path)
            return Response(status_code=deny_status)
        return await call_next(request)


    def unexpected_tenant_session():
        pytest.fail("a probe opened a tenant transaction")

    monkeypatch.setattr("aiuditor_service.middleware.get_session_maker", unexpected_tenant_session)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/live")).status_code == 200
        connection.execute.assert_not_awaited()
        assert (await client.get("/ready/contract")).status_code == 503
        deny_status = 403
        response = await client.get("/ready")
        assert response.status_code == (200 if available else 503)
        assert response.content == b""
        assert (await client.get("/ready/contract")).status_code == response.status_code
        assert len(calls) == (2 if available else 0)
        if available:
            assert str(connection.execute.await_args.args[0]) == "SELECT 1"


async def test_memory_replica_readiness(http_client):
    assert (await http_client.get("/ready")).status_code == 200
