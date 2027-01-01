"""No network, database, or external credentials in the PR suite."""

import secrets
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aiuditor_service.outbound import (
    Enrollment, Notice, authenticate, project, transport,
    APPROVAL_RESOLVED_V1, CONTRACT_VIOLATED_V1, POLICY_CREATED_V1,
)


@pytest.fixture
def grant():
    return Enrollment(host="plane.example", tenant=uuid4(), instance=uuid4(),
                      token=secrets.token_urlsafe(), purposes={"audit", "approval", "enforcement"})


@pytest.mark.parametrize("kind,field,value,purpose", [
    (APPROVAL_RESOLVED_V1, "decision", "deny", "approval"),
    (CONTRACT_VIOLATED_V1, "action", "stop", "enforcement"),
    (POLICY_CREATED_V1, "disposition", "hold", "audit"),
])
def test_minimal_bound_notices(grant, kind, field, value, purpose):
    event = SimpleNamespace(
        service="aiuditor", tenant_id=grant.tenant, event_type=kind,
        payload={"id": str(uuid4()), "tenant_id": str(grant.tenant), field: value,
                 "reason": "private", "who": "private"},
    )
    op = uuid4()
    notice = project(grant, op, event)
    assert notice.operation == op and notice.purpose == purpose
    assert notice.outcome == value
    body = notice.model_dump_json().encode()
    assert b"private" not in body
    header = "Bearer " + grant.token.get_secret_value()
    assert authenticate(grant, header, body) == notice
    for change in ({"tenant": uuid4()}, {"instance": uuid4()},
                   {"purposes": grant.purposes - {purpose}}):
        with pytest.raises(PermissionError):
            authenticate(grant.model_copy(update=change), header, body)
    for current, auth in ((None, header), (grant, "Bearer invalid")):
        with pytest.raises(PermissionError):
            authenticate(current, auth, body)
    for change in ({"purpose": "other"}, {"outcome": "unknown"}, {"extra": "text"}):
        with pytest.raises(ValidationError):
            Notice.model_validate(notice.model_dump() | change)
    event.payload["tenant_id"] = str(uuid4())
    with pytest.raises(PermissionError):
        project(grant, op, event)


@pytest.mark.parametrize("host", ["user@plane.example", "plane/path", "plane:80", "http://peer"])
def test_endpoint_is_a_host_only(grant, host):
    with pytest.raises(ValidationError):
        Enrollment.model_validate(grant.model_dump() | {"host": host})


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [TimeoutError, ConnectionError, OSError])
async def test_same_request_over_https_after_quic_loss(monkeypatch, grant, failure):
    assert transport.PORT == 443
    udp = AsyncMock(side_effect=failure)
    tcp = AsyncMock(return_value=None)
    monkeypatch.setattr(transport, "quic_post", udp)
    monkeypatch.setattr(transport, "tcp_post", tcp)
    await transport.deliver(grant.host, grant.token.get_secret_value(), b"notice")
    assert udp.await_args == tcp.await_args
    assert tcp.await_count == 1


@pytest.mark.asyncio
async def test_no_fallback_on_refusal(monkeypatch, grant):
    udp, tcp = AsyncMock(), AsyncMock()
    monkeypatch.setattr(transport, "quic_post", udp)
    monkeypatch.setattr(transport, "tcp_post", tcp)
    udp.side_effect = transport.Rejected("revoked")
    with pytest.raises(transport.Rejected):
        await transport.deliver(grant.host, grant.token.get_secret_value(), b"notice")
    tcp.assert_not_awaited()


@pytest.mark.asyncio
async def test_internal_mode_does_not_connect():
    from aiuditor_service.outbound import run_once

    assert await run_once(None) == 0


@pytest.fixture
def settings(monkeypatch, grant):
    from aiuditor_service.outbound import __main__ as worker

    for key, value in {
        "HOST": grant.host, "TENANT": str(grant.tenant), "INSTANCE": str(grant.instance),
        "PURPOSES": "approval, enforcement,audit", "TOKEN": grant.token.get_secret_value(),
    }.items():
        monkeypatch.setenv(worker.PREFIX + key, value)
    return worker


def test_synced_enrollment(settings, grant, monkeypatch):
    assert settings.enrollment() == grant
    monkeypatch.delenv(settings.PREFIX + "HOST")
    assert settings.enrollment() is None


@pytest.mark.parametrize("name", ["HOST", "TENANT", "INSTANCE", "PURPOSES", "TOKEN", "DATABASE_URL"])
@pytest.mark.parametrize("value", [None, "  "])
def test_configuration_names_missing_setting(settings, monkeypatch, name, value):
    key = name if name == "DATABASE_URL" else settings.PREFIX + name
    if value is None:
        monkeypatch.delenv(key, raising=False)
        if name == "HOST":
            settings.main()
            return
    else:
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match=key):
        settings.main()


def test_invalid_credential_is_not_printed(settings, monkeypatch):
    monkeypatch.setenv(settings.PREFIX + "TOKEN", "short-value")
    with pytest.raises(ValueError, match="AIUDITOR_TEST_OUTBOUND_TOKEN") as error:
        settings.enrollment()
    assert "short-value" not in str(error.value)


@pytest.mark.parametrize("status", [200, 201, 204, 299])
def test_success_status_alone_acknowledges_delivery(status):
    transport.check_status(status)


@pytest.mark.parametrize("status", [100, 300, 403, 409, 503])
def test_unsuccessful_response_keeps_operation_pending(status):
    with pytest.raises(transport.Rejected):
        transport.check_status(status)
