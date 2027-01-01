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
    tcp = AsyncMock(return_value="receipt")
    monkeypatch.setattr(transport, "quic_post", udp)
    monkeypatch.setattr(transport, "tcp_post", tcp)
    await transport.deliver(grant.host, grant.token.get_secret_value(), b"notice", "receipt")
    assert udp.await_args == tcp.await_args
    assert tcp.await_count == 1


@pytest.mark.asyncio
async def test_no_fallback_on_refusal_or_bad_receipt(monkeypatch, grant):
    udp, tcp = AsyncMock(), AsyncMock()
    monkeypatch.setattr(transport, "quic_post", udp)
    monkeypatch.setattr(transport, "tcp_post", tcp)
    for result in ("wrong", transport.Rejected("revoked")):
        udp.side_effect = [result]
        with pytest.raises(transport.Rejected):
            await transport.deliver(grant.host, grant.token.get_secret_value(), b"notice", "receipt")
    tcp.assert_not_awaited()


@pytest.mark.asyncio
async def test_internal_mode_does_not_connect():
    from aiuditor_service.outbound import run_once

    assert await run_once(None) == 0
