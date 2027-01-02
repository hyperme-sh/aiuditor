from __future__ import annotations

import uuid

import pytest

from aiuditor_service.hypermesh import FakeHostLookup, FakePlaneHop
from aiuditor_service.provider import FakeProviderHop
from api.core import config as api_config
from api.infrastructure.security import keycloak_jwt as kc_jwt

FYBER_AGX_DEVICE_ID = uuid.UUID("a6400000-0640-4000-8000-000000000001")


@pytest.fixture(autouse=True)
def _clear_keycloak_validator_cache() -> None:
    kc_jwt._validator_singleton.cache_clear()
    yield
    kc_jwt._validator_singleton.cache_clear()


@pytest.fixture(autouse=True)
def _default_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIUDITOR_ROLE", "global")
    monkeypatch.delenv("AIUDITOR_PARENT_URL", raising=False)


@pytest.fixture(autouse=True)
def _exchange_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        api_config.settings,
        "api_key_exchange_jwt_secret",
        "test-api-key-exchange-secret-min-32-chars!!",
    )


@pytest.fixture
def event_sink() -> list:
    return []


@pytest.fixture
def host_lookup(tenant_a: uuid.UUID) -> FakeHostLookup:
    fake = FakeHostLookup()
    fake.enroll(FYBER_AGX_DEVICE_ID, tenant_id=tenant_a)
    return fake


@pytest.fixture
def plane_hop() -> FakePlaneHop:
    return FakePlaneHop()


@pytest.fixture
def provider_hop() -> FakeProviderHop:
    return FakeProviderHop()


@pytest.fixture
def app(event_sink, host_lookup, plane_hop, provider_hop, monkeypatch):
    # HTTP unit tests must not race the background crawler for mocked clients.
    monkeypatch.setenv("AIUDITOR_CRAWL_SOURCE", "static")
    monkeypatch.setattr(
        api_config.settings,
        "database_url",
        "postgresql+asyncpg://x:x@localhost:1/x",
    )
    monkeypatch.setattr(api_config.settings, "service_name", "aiuditor-service-test")

    from aiuditor_service.private_models import routes as private_routes
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def membership_transaction(tenant, response):
        yield object()

    from aiuditor_service import approval_authority

    async def active_member(request, tenant, subject, origin):
        return None

    monkeypatch.setattr(private_routes, "transaction", membership_transaction)
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("AIUDITOR_TENANCY_PLANE_URL", "https://plane.test")
    monkeypatch.setattr(approval_authority, "require_plane_approval", active_member)
    from aiuditor_service.app import create_app
    from unittest.mock import AsyncMock
    monkeypatch.setattr("aiuditor_service.interfaces.api.routes.require_service_tenant", AsyncMock(return_value=None))

    return create_app(
        test_event_sink=event_sink,
        enable_db_middleware=False,
        host_lookup=host_lookup,
        plane_hop=plane_hop,
        provider_hop=provider_hop,
    )


@pytest.fixture
async def http_client(app):
    import httpx
    from asgi_lifespan import LifespanManager

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@pytest.fixture
def tenant_a() -> uuid.UUID:
    return uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")


@pytest.fixture
def tenant_b() -> uuid.UUID:
    return uuid.UUID("11111111-2222-3333-4444-555555555555")


DEFAULT_SUB = "11111111-1111-1111-1111-111111111111"


def tenant_session_headers(
    tenant_id: uuid.UUID,
    *,
    sub: str = DEFAULT_SUB,
    permissions: list[str] | None = None,
) -> dict[str, str]:
    from api.infrastructure.security.tenant_session_jwt import mint_tenant_session_jwt

    claims: dict[str, object] = {
        "sub": sub,
        "email": "operator@example.com",
        "realm_access": {"roles": ["ir"]},
        "groups": ["ir"],
        "scope": "openid",
        "account_type": "human",
        "amr": ["pwd"],
    }
    if permissions:
        claims["permissions"] = permissions
    token = mint_tenant_session_jwt(
        claims=claims,
        tenant_id=tenant_id,
        extra_roles=["ir"],
    )
    return {
        "X-Tenant-ID": str(tenant_id),
        "Authorization": f"Bearer {token}",
    }


@pytest.fixture
def tenant_headers(tenant_a: uuid.UUID) -> dict[str, str]:
    return tenant_session_headers(tenant_a)


@pytest.fixture(autouse=True)
def _published_payloads_follow_wire_contracts(monkeypatch):
    """Validate actual application publications without enabling a live transport."""
    from api.infrastructure.messaging.tenant_event_publisher import NoOpTenantEventPublisher
    from aiuditor_service.supplemental_event_contracts import validate_event_envelope
    from controlplane_events.envelope import ControlPlaneEventEnvelope
    original = NoOpTenantEventPublisher.publish
    async def checked(self, **kwargs):
        validate_event_envelope(ControlPlaneEventEnvelope(service='contract-test', **kwargs))
        return await original(self, **kwargs)
    monkeypatch.setattr(NoOpTenantEventPublisher, 'publish', checked)
