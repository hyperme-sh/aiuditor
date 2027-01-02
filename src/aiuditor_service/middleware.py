"""Per-request DB session + RLS GUC from the bound credential, not the header alone."""

from __future__ import annotations

import asyncio
import os

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

from controlplane_identity.internal_token import request_has_internal_token
from controlplane_tenancy.db_session import (
    get_session_maker,
    reset_db_session,
    set_db_session,
)
from sqlalchemy import event, text

from aiuditor_service.approval_authority import require_active_tenant, require_service_tenant
from aiuditor_service.tenant import rls_tenant_id


class AiuditorServiceDbMiddleware(BaseHTTPMiddleware):
    """Sets app.current_tenant_id from the bound credential for RLS."""

    async def dispatch(self, request: Request, call_next):
        if request.method == "GET" and request.url.path in {"/live", "/ready", "/ready/contract"}:
            return await call_next(request)
        if request.method == "POST" and request.url.path == "/api/v1/aiuditor/workspace-connections/authorize":
            # The broker's signed body binds the tenant before the route borrows
            # a database connection and sets its tenant GUC.
            return await call_next(request)
        if request.method == "POST" and request.url.path in {
            "/api/v1/aiuditor/machine/client-mesh-grant",
            "/api/v1/aiuditor/machine/client-mesh-introspect",
        }:
            # Authenticate the plane or dedicated gateway before opening the
            # route-owned transaction and binding its tenant GUC.
            return await call_next(request)
        # These purpose-authenticated routes own their transaction/GUC. Their
        # service credential cannot authenticate any other AIuditor endpoint.
        if request.url.path.startswith("/api/v1/aiuditor/internal/private-model-admissions"):
            return await call_next(request)
        if request.method == "POST" and request.url.path in {"/api/v1/aiuditor/capabilities/review", "/api/v1/aiuditor/access/preview", "/api/v1/aiuditor/access/read-review", "/api/v1/aiuditor/access/action-review", "/api/v1/aiuditor/access/action-admit", "/api/v1/aiuditor/access/read-admit", "/api/v1/aiuditor/access/dream"}:
            # The machine signature binds the tenant before this route opens
            # its transaction; policy edits still use normal interactive auth.
            return await call_next(request)
        if request.method == "POST" and request.url.path in {
            "/api/v1/aiuditor/envelopes", "/api/v1/aiuditor/envelopes/initial"
        }:
            # The signed lab purpose authenticates tenant binding; its writer
            # owns a separate atomic transaction and sets that exact tenant GUC.
            return await call_next(request)
        try:
            tid = await asyncio.to_thread(rls_tenant_id, request)
            if tid is not None:
                await require_active_tenant(request, tid)
                request.state.live_tenant_id = tid
            elif (request.headers.get("X-Tenant-ID")
                  and not request.url.path.startswith("/api/v1/aiuditor/machine/")
                  and request_has_internal_token(request, os.getenv("AIUDITOR_INTERNAL_TOKEN", ""))):
                from aiuditor_service.approvals import require_hold_actor

                service_tenant = require_hold_actor(request)
                await require_service_tenant(service_tenant)
                request.state.live_tenant_id = service_tenant
        except HTTPException as exc:
            from starlette.responses import JSONResponse

            return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})
        request.state.tenant_id = tid
        maker = get_session_maker()
        async with maker() as session:
            token = set_db_session(session)
            try:
                def bind_tenant(_session, _transaction, connection):
                    connection.execute(
                        text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                        {"tenant": str(tid) if tid is not None else ""},
                    )

                event.listen(session.sync_session, "after_begin", bind_tenant)

                response = await call_next(request)
                await session.commit()
                return response
            except Exception:
                await session.rollback()
                raise
            finally:
                reset_db_session(token)
