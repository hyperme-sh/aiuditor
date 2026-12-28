"""Single-Plane operator process for Host machine credentials."""
import hmac
import os
import re
import time
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

from aiuditor_service.machine_identity import Lookup, Revoke, actor, validate_audience
from aiuditor_service.machine_proof import Proof, access_allowed, issue, verified_proof
from aiuditor_service.role import AiuditorRole, resolve_role

PREFIX = "/api/v1/aiuditor/machine"


def create_app():
    tenant = UUID(os.environ["MARKETPLACE_TENANT_ID"])
    origin = os.environ["AIUDITOR_MACHINE_PLANE_URL"]
    token = os.environ["AIUDITOR_MACHINE_PLANE_TOKEN"]
    inbound = os.environ["AIUDITOR_INTERNAL_TOKEN"]
    if (resolve_role() != AiuditorRole.OPERATOR or not tenant.int
            or os.getenv("AIUDITOR_ID", "local") != "local"
            or os.getenv("AIUDITOR_CONTROL_PLANE_TOKENS")
            or origin != "http://plane:8000"
            or not all(re.fullmatch("[a-f0-9]{64}", k) for k in (token, inbound))
            or hmac.compare_digest(token, inbound)):
        raise ValueError("Expected local operator and distinct Plane credentials")
    base = f"{origin}/api/v1/hypermesh/internal/aiuditor/{tenant}/machines"
    app = FastAPI(openapi_url=None)
    app.state.aiuditor_role = AiuditorRole.OPERATOR

    def scope(request, response, direct=False):
        response.headers["Cache-Control"] = "no-store"
        if request.headers.getlist("x-tenant-id") != [str(tenant)]:
            raise HTTPException(403, "Tenant differs")
        if not direct:
            if len(request.headers.getlist("x-internal-token")) != 1:
                raise HTTPException(401, "Plane credential required")
            if actor(request) != (tenant, "local"):
                raise HTTPException(403, "Plane differs")

    async def state(method, device, *, revoke=False, **kwargs):
        path = base + "/revoke" if revoke else base
        kwargs.setdefault("params", {})["device"] = str(device)
        headers = {"X-Tenant-ID": str(tenant), "Authorization": "Bearer " + token}
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=4) as client:
                reply = await client.request(method, path, headers=headers, **kwargs)
                if reply.status_code in (404, 409):
                    raise HTTPException(reply.status_code, "Machine registration changed")
                reply.raise_for_status()
                return reply.json()
        except (httpx.HTTPError, ValueError):
            raise HTTPException(503, "Plane machine state unavailable") from None

    @app.get("/api/v1/health/")
    async def health():
        return {"status": "Ok"}

    @app.post(PREFIX + "/configuration")
    async def configuration(request: Request, response: Response):
        scope(request, response)
        return {"authority_id": "local", "control_plane_id": "local"}

    async def exchange(request, response, body, *, bind=False, direct=False):
        scope(request, response, direct)
        validate_audience(body, "local")
        verified_proof(tenant, body, time.time())
        row = await state("GET", body.device_id)
        if row.get("revoked"):
            raise HTTPException(410, "Machine authority revoked")
        if row["revision"] and row["registration_id"] != str(body.request_id):
            raise HTTPException(401, "Unknown machine registration")
        updated, result = issue(row.get("state"), tenant, body, bind=bind)
        saved = await state("PUT", body.device_id, json=dict(
            revision=row["revision"], registration_id=str(body.request_id), state=updated))
        if saved["revision"] != row["revision"] + 1:
            raise HTTPException(503, "Machine revision differs")
        return result

    @app.post(PREFIX + "/bind")
    async def bind(request: Request, response: Response, body: Proof):
        return await exchange(request, response, body, bind=True)

    @app.post(PREFIX + "/token")
    async def token_exchange(request: Request, response: Response, body: Proof):
        return await exchange(request, response, body)

    @app.post(PREFIX + "/renew")
    async def renew(request: Request, response: Response, body: Proof):
        return await exchange(request, response, body, direct=True)

    @app.post(PREFIX + "/introspect")
    async def introspect(request: Request, response: Response, body: Lookup):
        scope(request, response)
        row = await state("GET", body.device_id)
        bound = bool(row["revision"])
        active = (bound and not row["revoked"] and row["registration_id"] == str(body.request_id)
                  and access_allowed(row["state"], body.digest))
        return {"active": active, "bound": bound}

    @app.post(PREFIX + "/revoke")
    async def revoke(request: Request, response: Response, body: Revoke):
        scope(request, response)
        params = {"registration": str(body.request_id)} if body.request_id else {}
        row = await state("POST", body.device_id, revoke=True, params=params)
        return {"revoked": row["revoked"], "connections_disabled": 0}

    return app


if __name__ == "__main__":
    import socket
    import uvicorn

    uvicorn.run(create_app(), host=socket.gethostname(), port=8000)
