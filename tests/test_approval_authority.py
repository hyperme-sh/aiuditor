"""Network approval facts cannot replace verified interactive authentication."""

import json
import uuid
import httpx
import pytest
from fastapi import HTTPException
from starlette.requests import Request
from aiuditor_service.approval_authority import require_current_approval


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "none",
        "deny",
        "nonce",
        "subject",
        "tenant",
        "action",
        "org",
        "redirect",
        "missing",
        "truthy",
    ],
)
async def test_exact_normal_caller_owner_reply(monkeypatch, change):
    tenant = uuid.uuid4()
    subject = "verified-person"
    calls = []
    monkeypatch.setenv("USER_AUTHORITY_URL", "https://user-owner.test")
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/resolve",
            "headers": [(b"authorization", b"Bearer interactive-session")],
        }
    )

    def reply(request):
        calls.append(request)
        body = json.loads(request.content)
        assert request.headers["Authorization"] == "Bearer interactive-session"
        assert "subject" not in body
        if change == "redirect":
            return httpx.Response(307, headers={"Location": "https://wrong.test"})
        value = {
            **body,
            "network": None,
            "organization_id": None,
            "subject": subject,
            "allowed": True,
        }
        if change == "deny":
            value["allowed"] = False
        if change == "nonce":
            value["request_id"] = str(uuid.uuid4())
        if change == "subject":
            value["subject"] = "wrong"
        if change == "tenant":
            value["tenant_id"] = str(uuid.uuid4())
        if change == "action":
            value["action"] = "organization.admin"
        if change == "org":
            value["organization_id"] = str(uuid.uuid4())
        if change == "missing":
            value.pop("allowed")
        if change == "truthy":
            value["allowed"] = "true"
        return httpx.Response(200, json=value)

    original = httpx.AsyncClient

    def client(**kwargs):
        assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
        kwargs["transport"] = httpx.MockTransport(reply)
        return original(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    if change == "none":
        await require_current_approval(request, tenant, subject)
    else:
        with pytest.raises(HTTPException) as error:
            await require_current_approval(request, tenant, subject)
        assert error.value.status_code == (403 if change == "deny" else 503)
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_scoped_approver_does_not_query_foreign_user_roles(monkeypatch):
    from aiuditor_service import approval_authority
    from aiuditor_service.private_models import routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    tenant = uuid.uuid4()
    request = object()
    calls = []

    async def check(req, tid, subject):
        calls.append((req, tid, subject))

    monkeypatch.setattr(approval_authority, "require_current_approval", check)
    await routes.approver(None, tenant, "verified-person", request)
    assert calls == [(request, tenant, "verified-person")]
    with pytest.raises(HTTPException) as refused:
        await routes.approver(None, tenant, "verified-person")
    assert refused.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, None),
        ({"tenant_active": False}, 403),
        ({"member_active": False}, 403),
        ({"approval_allowed": False}, 403),
        ({"approval_allowed": "true"}, 503),
        ({"tenant_id": str(uuid.uuid4())}, 503),
        ({"subject": "another-subject"}, 503),
        ({"version": 2}, 503),
        ({"status": 404}, 503),
        ({"status": 503}, 503),
        ({"status": 403}, 403),
        ({"status": 307}, 503),
    ],
)
async def test_plane_approval_checks_live_tenant_and_subject(monkeypatch, change, expected):
    from aiuditor_service import approval_authority
    from aiuditor_service.private_models import routes

    tenant = uuid.uuid4()
    subject = "verified-person"
    calls = []
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("AIUDITOR_TENANCY_PLANE_URL", "https://plane.test")
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer verified-session")]})

    async def unexpected_authority(*args):
        pytest.fail("Plane mode fell back to another authority")

    monkeypatch.setattr(approval_authority, "require_current_approval", unexpected_authority)

    def reply(outbound):
        calls.append(outbound)
        assert outbound.method == "GET"
        assert str(outbound.url) == "https://plane.test/api/v1/hypermesh/aiuditor/tenant-authority"
        assert outbound.headers["Authorization"] == "Bearer verified-session"
        assert outbound.headers["X-Tenant-ID"] == str(tenant)
        assert outbound.headers["Cache-Control"] == "no-cache, no-store"
        if "status" in change:
            return httpx.Response(change["status"], headers={"Location": "https://other.test"})
        result = {
            "version": 1,
            "tenant_id": str(tenant),
            "subject": subject,
            "tenant_active": True,
            "member_active": True,
            "approval_allowed": True,
        }
        return httpx.Response(200, json={**result, **change})

    original = httpx.AsyncClient

    def client(**kwargs):
        assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
        return original(transport=httpx.MockTransport(reply), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    for _ in range(2):
        if expected is None:
            await routes.approver(None, tenant, subject, request)
        else:
            with pytest.raises(HTTPException) as refused:
                await routes.approver(None, tenant, subject, request)
            assert refused.value.status_code == expected

    assert len(calls) == 2


@pytest.mark.asyncio
async def test_plane_approval_does_not_replace_legacy_role_policy(monkeypatch):
    from aiuditor_service.private_models import routes

    monkeypatch.delenv("USER_SCOPED_AUTHORITY_REQUIRED", raising=False)
    monkeypatch.setenv("AIUDITOR_TENANCY_PLANE_URL", "https://plane.test")

    with pytest.raises(HTTPException) as refused:
        await routes.approver(None, uuid.uuid4(), "verified-person", object())
    assert refused.value.status_code == 503


@pytest.mark.asyncio
@pytest.mark.parametrize("origin", ["", "http://plane.test", "https://user@plane.test", "https://plane.test/api"])
async def test_plane_authority_refuses_invalid_origins_before_sending_bearer(monkeypatch, origin):
    from aiuditor_service.approval_authority import require_plane_approval

    def never_connect(**kwargs):
        pytest.fail("invalid Plane origin must never receive a credential")

    monkeypatch.setattr(httpx, "AsyncClient", never_connect)
    request = Request({"type": "http", "headers": [(b"authorization", b"Bearer verified-session")]})
    with pytest.raises(HTTPException) as refused:
        await require_plane_approval(request, uuid.uuid4(), "verified-person", origin)
    assert refused.value.status_code == 503


@pytest.mark.asyncio
async def test_missing_http_authority_cannot_use_local_role(monkeypatch):
    from aiuditor_service.private_models import routes

    monkeypatch.delenv('AIUDITOR_TENANCY_PLANE_URL', raising=False)
    monkeypatch.delenv('USER_SCOPED_AUTHORITY_REQUIRED', raising=False)
    with pytest.raises(HTTPException) as error:
        await routes.approver(object(), uuid.uuid4(), 'person', object())
    assert error.value.status_code == 503


@pytest.mark.asyncio
@pytest.mark.parametrize("change,expected", [
    ({"tenant_active": False}, 403),
    ({"tenant_active": "true"}, 503),
    ({"request_id": str(uuid.uuid4())}, 503),
    ({"tenant_id": str(uuid.uuid4())}, 503),
    ({"version": 2}, 503),
    ({"status": 307}, 503),
    ({"status": 503}, 503),
])
@pytest.mark.parametrize("service", [True, False])
async def test_revoked_partition_never_opens_store(monkeypatch, tenant_a, change, expected, service):
    from aiuditor_service import middleware
    from conftest import tenant_session_headers

    monkeypatch.setenv("AIUDITOR_TENANCY_PLANE_URL", "https://plane.test")
    headers = tenant_session_headers(tenant_a)
    if service:
        from api.infrastructure.security.api_key_exchange_jwt import mint_api_key_session_jwt
        token = mint_api_key_session_jwt(
            key_record_id=uuid.uuid4(), tenant_id=tenant_a, scopes=[], purpose="service",
        )
        headers["Authorization"] = "Bearer " + token
    nonces = set()

    def reply(outbound):
        assert outbound.url.path == "/api/v1/hypermesh/aiuditor/tenant-status"
        assert outbound.headers["Authorization"] == headers["Authorization"]
        assert outbound.headers["X-Tenant-ID"] == str(tenant_a)
        nonce = outbound.url.params["request_id"]
        nonces.add(nonce)
        return httpx.Response(change.get("status", 200), json={
            "version": 1, "tenant_id": str(tenant_a), "request_id": nonce,
            "tenant_active": True, **change,
        })

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(reply), **kw))
    monkeypatch.setattr(middleware, "get_session_maker", lambda: pytest.fail("Unexpected database access"))
    handler = middleware.AiuditorServiceDbMiddleware(None)
    for method in ("GET", "POST"):
        req = Request({"type": "http", "method": method, "path": "/api/v1/aiuditor/connections",
                       "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})
        response = await handler.dispatch(req, lambda _: pytest.fail("Unexpected tenant access"))
        assert response.status_code == expected
    assert len(nonces) == 2
