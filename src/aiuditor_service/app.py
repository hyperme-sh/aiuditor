from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager

import httpx

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from controlplane_api.exceptions import ForbiddenException, UnauthorizedException
from controlplane_api.logging import configure_logging
from controlplane_api.utils import get_logger
from controlplane_api.config import settings
from controlplane_tenancy.db_session import configure_session_maker
from controlplane_api.service_cors import add_optional_service_cors
from controlplane_api.health import router as health_router
from controlplane_api.version import router as version_router
from controlplane_db.session import normalize_database_url
from aiuditor_service.database_pool import client_limits
from aiuditor_service.hypermesh import (
    HostLookup,
    PlaneHop,
    resolve_host_lookup,
    resolve_plane_hop,
)
from aiuditor_service.interfaces.api.routes import router as aiuditor_router
from aiuditor_service.machine_identity import router as machine_router
from aiuditor_service.phone_mesh import router as phone_mesh_router
from aiuditor_service.capability_routes import router as capability_router
from aiuditor_service.access_routes import router as access_router
from aiuditor_service.access_policy_routes import router as access_policy_router
from aiuditor_service.workspace_connection_routes import router as workspace_connection_router
from aiuditor_service.private_models.routes import router as private_model_router
from aiuditor_service.middleware import AiuditorServiceDbMiddleware
from aiuditor_service.package import (
    resolve_hydrate_tenant,
    witness_uses_memory_persist,
)
from aiuditor_service.parent import ParentHop, resolve_parent_hop, run_hydrate_loop
from aiuditor_service.provider import ProviderHop, resolve_provider_hop
from aiuditor_service.persist import (
    PERSIST_UNAVAILABLE,
    PersistSession,
    PersistUnavailable,
    resolve_persist,
)
from aiuditor_service.role import AiuditorRole, resolve_role, writer_for
from aiuditor_service.store import new_stores
from aiuditor_service.intake_loop import run_crawl_loop
from aiuditor_service.program_bootstrap import run_program_bootstrap

logger = get_logger(__name__)


def create_app(
    *,
    test_event_sink: list | None = None,
    enable_db_middleware: bool = True,
    service_name: str | None = None,
    host_lookup: HostLookup | None = None,
    plane_hop: PlaneHop | None = None,
    provider_hop: ProviderHop | None = None,
    persist_session: PersistSession | None = None,
    role: AiuditorRole | None = None,
    parent_hop: ParentHop | None = None,
) -> FastAPI:
    svc_name = service_name or settings.service_name
    resolved_role = role if role is not None else resolve_role()
    hydrate_tenant_id = resolve_hydrate_tenant(resolved_role)
    use_sql = enable_db_middleware
    if witness_uses_memory_persist(resolved_role):
        use_sql = False

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_logging()
        persist = persist_session or resolve_persist(
            use_sql, settings.database_url, role=resolved_role
        )
        stores = new_stores(persist)
        app.state.aiuditor_persist = persist
        app.state.aiuditor_role = resolved_role
        app.state.aiuditor_writer = writer_for(resolved_role)
        app.state.hydrate_tenant_id = hydrate_tenant_id
        app.state.connection_store = stores.connection_store
        app.state.approval_store = stores.approval_store
        app.state.policy_store = stores.policy_store
        app.state.contract_store = stores.contract_store
        app.state.violation_store = stores.violation_store
        app.state.catalog_store = stores.catalog_store
        app.state.envelope_store = stores.envelope_store
        app.state.suite_store = stores.suite_store
        app.state.admission_store = stores.admission_store
        app.state.candidate_store = stores.candidate_store
        from aiuditor_service.content_review.mode import ContentReviewMode, content_review_mode, validate_review_deadline_config
        from aiuditor_service.content_review.verification import warn_verification_config
        from aiuditor_service.content_review.pipeline import build_content_review_state
        from aiuditor_service.content_review.store import ContentReviewStore

        validate_review_deadline_config()
        mode = content_review_mode()
        if mode != ContentReviewMode.OFF:
            warn_verification_config(shadow=mode == ContentReviewMode.SHADOW)
        app.state.content_review = build_content_review_state(
            store=ContentReviewStore(persist=persist),
            persist=persist,
        )
        logger.info(
            "AIuditor persist backend: %s role=%s writer=%s",
            type(persist).__name__,
            resolved_role.value,
            writer_for(resolved_role),
        )
        app.state.host_lookup = resolve_host_lookup(host_lookup)
        app.state.plane_hop = resolve_plane_hop(plane_hop, role=resolved_role.value)
        app.state.provider_hop = resolve_provider_hop(provider_hop)
        app.state.parent_hop = resolve_parent_hop(parent_hop)
        engine = None
        if use_sql:
            engine = create_async_engine(normalize_database_url(settings.database_url), **client_limits(2))
            maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
            configure_session_maker(maker)
            app.state.async_engine = engine

        persist.event_sink = test_event_sink

        program_stop = asyncio.Event()
        program_task = asyncio.create_task(run_program_bootstrap(app, stop=program_stop))
        app.state.program_bootstrap_task = program_task

        hydrate_stop = asyncio.Event()
        app.state.hydrate_stop = hydrate_stop
        hydrate_task = asyncio.create_task(run_hydrate_loop(app, stop=hydrate_stop))
        app.state.hydrate_task = hydrate_task
        crawl_stop = asyncio.Event()
        app.state.crawl_stop = crawl_stop
        crawl_task = asyncio.create_task(run_crawl_loop(app, stop=crawl_stop))
        app.state.crawl_task = crawl_task

        try:
            yield
        finally:
            program_stop.set()
            crawl_stop.set()
            hydrate_stop.set()
            crawl_task.cancel()
            hydrate_task.cancel()
            try:
                program, *workers = await asyncio.gather(
                    program_task, crawl_task, hydrate_task, return_exceptions=True
                )
                if isinstance(program, BaseException):
                    raise program
                for result in workers:
                    if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                        raise result
            finally:
                if engine is not None:
                    await engine.dispose()

    app = FastAPI(
        lifespan=lifespan,
        title="AIuditor",
        description=(
            "Enterprise grant plane: connections, approval inbox, org policy, "
            "spine §D contracts, service catalog, and the model cert program "
            "(class envelopes, core suite, admission). "
            "Edge prefix /api/v1/aiuditor. Hypermesh stays measurement, leases, "
            "and catalog stamps. Site inbox stays /api/v1/auditor. "
            "The door stays hypermesh-gateway."
        ),
        version="0.1.1",
    )
    app.state.aiuditor_role = resolved_role
    app.state.aiuditor_writer = writer_for(resolved_role)

    from fastapi.exceptions import RequestValidationError
    from fastapi.exception_handlers import request_validation_exception_handler

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, ex: RequestValidationError):
        if request.url.path.startswith("/api/v1/aiuditor/capabilities/"):
            return JSONResponse(
                status_code=422, content={"error": "Invalid capability request"},
                headers={"Cache-Control": "no-store"},
            )
        if request.url.path.startswith("/api/v1/aiuditor/workspace-connections"):
            return JSONResponse(
                status_code=422, content={"error": "Invalid workspace connector request"},
                headers={"Cache-Control": "no-store"},
            )
        return await request_validation_exception_handler(request, ex)

    @app.exception_handler(UnauthorizedException)
    async def _unauthorized(_: Request, ex: UnauthorizedException) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": ex.message},
        )

    @app.exception_handler(ForbiddenException)
    async def _forbidden(_: Request, ex: ForbiddenException) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"error": ex.message},
        )

    @app.exception_handler(PersistUnavailable)
    async def _persist_unavailable(_: Request, ex: PersistUnavailable) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"error": str(ex) or PERSIST_UNAVAILABLE},
        )

    def custom_openapi() -> dict:
        if app.openapi_schema:
            return app.openapi_schema
        from fastapi.openapi.utils import get_openapi

        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description or "",
            routes=app.routes,
        )
        schema.setdefault("components", {}).setdefault("securitySchemes", {})[
            "BearerAuth"
        ] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "Tenant-session or purpose=service exchange JWT. X-Tenant-ID is a cross-check.",
        }
        app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = custom_openapi

    if use_sql:
        app.add_middleware(AiuditorServiceDbMiddleware)
    @app.get("/live", include_in_schema=False)
    async def live() -> Response:
        return Response(status_code=200)

    contract_lock = asyncio.Lock()
    contract_verified = False

    @app.get("/ready/contract", include_in_schema=False)
    @app.get("/ready", include_in_schema=False)
    async def ready() -> Response:
        nonlocal contract_verified
        try:
            async with asyncio.timeout(2):
                if use_sql:
                    async with app.state.async_engine.connect() as connection:
                        await connection.execute(text("SELECT 1"))
                if not contract_verified:
                    async with contract_lock:
                        if not contract_verified:
                            # Qualify this replica's real routing and authorization before ingress.
                            async with httpx.AsyncClient(transport=httpx.ASGITransport(
                                app=app, raise_app_exceptions=False), base_url="http://localhost"
                            ) as client:
                                live_result = await client.get("/live")
                                denied = await client.get("/api/v1/aiuditor/connections",
                                                          headers={"X-Tenant-ID": str(uuid.uuid4())})
                            contract_verified = live_result.status_code == 200 and denied.status_code in (401, 403)
        except (SQLAlchemyError, OSError, TimeoutError, httpx.HTTPError):
            return Response(status_code=503)
        return Response(status_code=200 if contract_verified else 503)

    app.include_router(health_router, prefix="/api/v1")
    app.include_router(version_router)
    app.include_router(machine_router, prefix="/api/v1")
    app.include_router(phone_mesh_router, prefix="/api/v1")
    app.include_router(capability_router, prefix="/api/v1")
    app.include_router(access_router, prefix="/api/v1")
    app.include_router(access_policy_router, prefix="/api/v1")
    app.include_router(workspace_connection_router, prefix="/api/v1")
    app.include_router(aiuditor_router, prefix="/api/v1")
    app.include_router(private_model_router, prefix="/api/v1")
    add_optional_service_cors(app, env_var="AIUDITOR_SERVICE_CORS_ORIGINS")
    logger.info(
        "AIuditor: health + connections + inbox + policy + contracts + catalog + optional CORS"
    )
    from controlplane_api.metrics import install_http_metrics

    install_http_metrics(app)
    return app


app = create_app()
