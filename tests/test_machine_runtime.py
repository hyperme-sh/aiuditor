import hashlib
import json
import secrets
import time
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from aiuditor_service import machine_runtime as runtime
from test_machine_proof import proof


def test_machine_only_operator(monkeypatch):
    tenant, inbound, outbound = uuid4(), secrets.token_hex(32), secrets.token_hex(32)
    for key, value in dict(AIUDITOR_ROLE="operator", MARKETPLACE_TENANT_ID=str(tenant),
                           AIUDITOR_MACHINE_PLANE_URL="http://plane:8000",
                           AIUDITOR_MACHINE_PLANE_TOKEN=outbound, AIUDITOR_INTERNAL_TOKEN=inbound).items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AIUDITOR_CONTROL_PLANE_TOKENS", raising=False)
    monkeypatch.setenv("AIUDITOR_ID", "local")
    db = {"revision": 0}

    async def exchange(method, url, headers, **kwargs):
        assert headers["Authorization"] == "Bearer " + outbound
        assert headers["X-Tenant-ID"] == str(tenant)
        assert str(tenant) in url
        assert url.endswith(("/machines", "/machines/revoke"))
        assert kwargs["params"]["device"] == str(body.device_id)
        if method == "PUT":
            change = kwargs["json"]
            assert db["revision"] == change["revision"]
            db.update(change)
            db.update(revision=db["revision"]+1, revoked=False)
        if method == "POST":
            db.update(revoked=True)
        return httpx.Response(200, json=db, request=httpx.Request(method, url))

    call = AsyncMock(side_effect=exchange)
    monkeypatch.setattr(httpx.AsyncClient, "request", call)
    with TestClient(runtime.create_app()) as client:
        url = runtime.PREFIX
        headers = {"X-Tenant-ID": str(tenant), "X-Control-Plane-ID": "local", "X-Internal-Token": inbound}
        key = Ed25519PrivateKey.generate()
        body = proof(key, tenant, now=int(time.time()))
        args = body.model_dump(mode="json")
        assert client.post(url+"/bind", json=args).status_code == 403
        call.assert_not_awaited()
        token = client.post(url+"/bind", headers=headers, json=args).json()["access_token"]
        assert token not in json.dumps(db)
        lookup = dict(device_id=args["device_id"], request_id=args["request_id"],
                      digest=hashlib.sha256(token.encode()).hexdigest())
        assert client.post(url+"/introspect", headers=headers, json=lookup).json()["active"]
        public = {"X-Tenant-ID": str(tenant)}
        assert client.post(url+"/renew", headers=public, json=args).status_code == 401
        fresh = proof(key, tenant, now=int(time.time()), device=body.device_id,
                      request=body.request_id).model_dump(mode="json")
        assert client.post(url+"/renew", headers=public, json=fresh).status_code == 200
        assert client.post(url+"/revoke", headers=headers, json={"device_id": args["device_id"]}).json()["revoked"]
        assert not client.post(url+"/introspect", headers=headers, json=lookup).json()["active"]
        assert client.post(url+"/bind", headers=headers, json=fresh).status_code == 410

    monkeypatch.setenv("AIUDITOR_ROLE", "witness")
    with pytest.raises(ValueError):
        runtime.create_app()
