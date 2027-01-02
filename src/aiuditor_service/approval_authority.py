"""Current approval authority through Plane or User; interactive proof remains local."""

import os
import ssl
from urllib.parse import urlsplit
import uuid

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt
from aiuditor_service.tenant import bearer_secret


class AuthorityReply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: StrictInt
    request_id: uuid.UUID
    action: str
    network: str | None
    tenant_id: uuid.UUID
    organization_id: uuid.UUID | None
    subject: str
    allowed: StrictBool


class PlaneTenantStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: StrictInt
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    tenant_active: StrictBool


class PlaneTenantAuthority(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: StrictInt
    tenant_id: uuid.UUID
    subject: str
    tenant_active: StrictBool
    member_active: StrictBool
    approval_allowed: StrictBool


def _https_origin(value: str) -> str:
    origin = value.rstrip("/")
    target = urlsplit(origin)
    if (
        target.scheme != "https"
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or target.path
        or target.query
        or target.fragment
    ):
        raise ValueError("Verified authority origin required")
    return origin


def _caller_auth(request):
    token = bearer_secret(request)
    if not token:
        raise HTTPException(401, "Verified tenant session required")
    return {"Authorization": "Bearer " + token}


async def _plane_fact(auth, tenant, origin, path, model, *, params=None):
    try:
        origin = _https_origin(origin)
        context = ssl.create_default_context(
            cafile=os.environ.get("AIUDITOR_TENANCY_PLANE_CA_FILE") or None
        )
        async with httpx.AsyncClient(
            timeout=8, follow_redirects=False, trust_env=False, verify=context
        ) as client:
            response = await client.get(
                origin + "/api/v1/hypermesh/aiuditor/" + path,
                params=params,
                headers={
                    **auth,
                    "X-Tenant-ID": str(tenant),
                    "Cache-Control": "no-cache, no-store",
                },
            )
            if response.status_code in (401, 403):
                raise HTTPException(response.status_code, "Current tenant authority required")
            if response.status_code != 200:
                raise ValueError("Unexpected Plane authority response")
            fact = model.model_validate(response.json())
        if fact.version != 1 or fact.tenant_id != tenant:
            raise ValueError("Plane authority response binding differs")
        return fact
    except (OSError, UnicodeError, ValueError, TypeError, httpx.HTTPError, httpx.InvalidURL):
        raise HTTPException(503, "Plane tenant authority is unavailable") from None


async def require_active_tenant(request, tenant: uuid.UUID):
    await _check_status(_caller_auth(request), tenant, os.environ.get("AIUDITOR_TENANCY_PLANE_URL", ""),
                        "tenant-status")


async def require_service_tenant(tenant: uuid.UUID):
    """Only after purpose authentication. Never forward the caller's credential."""
    token = os.environ.get("HYPERMESH_INTERNAL_TOKEN", "").strip()
    if not token:
        raise HTTPException(503, "Plane service authority is unavailable")
    await _check_status({"X-Internal-Token": token}, tenant, os.environ.get("HYPERMESH_SERVICE_URL", ""),
                        "internal/tenant-status")


async def _check_status(auth, tenant, origin, path):
    nonce = uuid.uuid4()
    fact = await _plane_fact(
        auth, tenant, origin, path, PlaneTenantStatus, params={"request_id": str(nonce)},
    )
    if fact.request_id != nonce:
        raise HTTPException(503, "Plane tenant authority is unavailable")
    if not fact.tenant_active:
        raise HTTPException(403, "Current tenant authority required")


async def require_plane_approval(request, tenant: uuid.UUID, subject: str, origin: str):
    fact = await _plane_fact(_caller_auth(request), tenant, origin, "tenant-authority", PlaneTenantAuthority)
    if fact.subject != subject:
        raise HTTPException(503, "Plane tenant authority is unavailable")
    if not (fact.tenant_active and fact.member_active and fact.approval_allowed):
        raise HTTPException(403, "Current network or tenant approval authority required")


async def require_current_approval(request, tenant, subject):
    return await require_authority(request, tenant, subject, 'approval.resolve')


async def require_authority(request, tenant, subject, action, organization=None):
    try:
        token = bearer_secret(request)
        if not token:
            raise ValueError("Verified caller required")
        origin = _https_origin(os.environ.get("USER_AUTHORITY_URL", ""))
        nonce = uuid.uuid4()
        context = ssl.create_default_context(
            cafile=os.environ.get("USER_AUTHORITY_CA_FILE") or None
        )
        async with httpx.AsyncClient(
            timeout=8, follow_redirects=False, trust_env=False, verify=context
        ) as client:
            response = await client.post(
                origin + "/api/v1/authority/check",
                json={
                    "version": 1,
                    "request_id": str(nonce),
                    "action": action,
                    **({"organization_id": str(organization)} if organization is not None else {}),
                    "tenant_id": str(tenant),
                },
                headers={
                    "Authorization": "Bearer " + token,
                    "X-Tenant-ID": str(tenant),
                },
            )
            if response.status_code in (401, 403):
                raise HTTPException(
                    response.status_code,
                    "Current network or tenant approval authority required",
                )
            response.raise_for_status()
            fact = AuthorityReply.model_validate(response.json())
        if (
            fact.version != 1
            or fact.request_id != nonce
            or fact.action != action
            or fact.network is not None
            or fact.organization_id != organization
            or fact.tenant_id != tenant
            or fact.subject != subject
        ):
            raise ValueError("Approval authority response binding differs")
        if not fact.allowed:
            raise HTTPException(
                403, "Current network or tenant approval authority required"
            )
    except (OSError, UnicodeError, ValueError, TypeError, httpx.HTTPError):
        raise HTTPException(503, "Approval authority is unavailable") from None
