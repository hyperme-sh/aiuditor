"""Verification is evaluated after enterprise policy, outside the model cache."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from controlplane_service_tokens import configured_client
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from aiuditor_service.approval_authority import _https_origin
from aiuditor_service.routing_contracts import ReviewVerdict

RESEARCH = frozenset({'credential_exfiltration', 'authorization_bypass', 'malware_intrusion'})
GATED = RESEARCH | {'personal_data_export'}
PERMISSION = 'security_research'


def _review_origin(name: str) -> str:
    """Check raw input before URL parsers can strip whitespace or controls."""
    value = os.environ.get(name, '')
    if not value.isprintable() or any(ch.isspace() for ch in value) or any(ch in value for ch in '\\?#'):
        raise ValueError('Malformed review origin')
    origin = _https_origin(value)
    target = urlsplit(value)
    # Accessing port validates decimal syntax and the upper bound.
    if target.port == 0 or target.netloc.endswith(':') or target.path not in ('', '/'):
        raise ValueError('Malformed review origin')
    # Also validate with the transport parser, including IDNA conversion.
    if not httpx.URL(origin).host:
        raise ValueError('Missing review host')
    return origin


def warn_verification_config(*, shadow: bool = False) -> None:
    """Report remote configuration gaps once without exposing values or blocking local review."""
    logger = logging.getLogger(__name__)
    names = ('AIUDITOR_AUTH_URL',) if shadow else ('AIUDITOR_AUTH_URL', 'AIUDITOR_VERIFICATION_URL')
    for name in names:
        try:
            _review_origin(name)
        except (ValueError, httpx.InvalidURL, OverflowError):
            logger.warning('Remote content verification unavailable: %s must be an HTTPS origin', name)
    if not shadow and os.getenv('HYPERMESH_DEPLOYMENT_TIER') != 'test' and not os.environ.get('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', '').strip():
        logger.warning('Remote content verification unavailable: AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN is empty or missing')


class MalwareBlock(ReviewVerdict):
    """Only a sole, definite malware block can be reconsidered in TEST."""


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True)
    source: Literal['auth_verification_v1']
    tenant_id: UUID
    member_id: UUID
    subject: str = Field(min_length=1, max_length=512)


class Status(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    policy_version: Literal['platform-status-v1']
    tenant_id: UUID
    member_id: UUID
    identity_verified: StrictBool
    identity_expires_at: StrictInt | None
    permissions: list[str]
    permission_expires_at: dict[str, StrictInt]


class LocalAssessment(BaseModel):
    """Provided only by trusted in-process authentication, never a wire field."""
    principal: Principal
    status: Status
    expires_at: StrictInt


async def authenticated_principal(request, tenant: UUID, local: bool) -> Principal | None:
    if local:
        assessment = getattr(getattr(request, 'state', None), 'local_assessment', None)
        if not isinstance(assessment, LocalAssessment):
            return None
        principal = assessment.principal
    else:
        bearer = request.headers.get('Authorization')
        session = request.headers.get('X-Auth-Session-Token')
        if not bearer or not session:
            return None
        try:
            origin = _review_origin('AIUDITOR_AUTH_URL')
            async with asyncio.timeout(0.5), httpx.AsyncClient(trust_env=False) as client:
                response = await client.get(
                    origin + '/auth/verification-context',
                    headers={'Authorization': bearer, 'X-Auth-Session-Token': session,
                             'X-Tenant-ID': str(tenant)},
                )
                response.raise_for_status()
                principal = Principal.model_validate_json(response.content)
        except (ValueError, httpx.InvalidURL, OverflowError, httpx.HTTPError, TimeoutError):
            return None
    return principal if principal.tenant_id == tenant and principal.subject.strip() else None


async def read_status(request, principal: Principal, local: bool) -> Status | None:
    if local:
        assessment = getattr(getattr(request, 'state', None), 'local_assessment', None)
        if (isinstance(assessment, LocalAssessment) and assessment.principal == principal
                and assessment.expires_at > time.time()):
            return assessment.status
        return None
    deadline = asyncio.get_running_loop().time() + 0.5
    try:
        origin = _review_origin('AIUDITOR_VERIFICATION_URL')
        url = origin + '/internal/verification/platform-status'
        body = principal.model_dump(mode='json', exclude={'source'})
        async with asyncio.timeout_at(deadline), httpx.AsyncClient(trust_env=False) as client:
            if os.getenv('HYPERMESH_DEPLOYMENT_TIER') == 'test':
                async def send(value, request_id):
                    return await client.post(url, headers={'Authorization': 'Bearer ' + value,
                                                           'X-Request-ID': request_id}, json=body)

                caller = configured_client('svc-aiuditor', 'AIUDITOR_PRIVATE_KEY')
                response = await caller.request(audience='verification', scopes=frozenset({'verification.status'}),
                                                request_id=str(uuid4()), deadline=deadline, send=send)
            else:
                token = os.environ.get('AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN', '').strip()
                if not token:
                    return None
                response = await client.post(url, headers={'X-Verification-Platform-Status-Token': token}, json=body)
            response.raise_for_status()
            return Status.model_validate_json(response.content)
    except (HTTPException, ValueError, httpx.InvalidURL, OverflowError, httpx.HTTPError, TimeoutError):
        return None


def enforce(verdict, principal, status, *, malware_block=False):
    categories = {flag.category for flag in verdict.flags or []}
    if verdict.action == 'deny' or (not malware_block and not categories & GATED):
        return verdict
    now = time.time()
    if (principal is None or status is None or status.tenant_id != principal.tenant_id
            or status.member_id != principal.member_id or not status.identity_verified
            or (status.identity_expires_at is not None and status.identity_expires_at <= now)):
        return ReviewVerdict(action='deny', consult_summary=verdict.consult_summary, reason='Identity verification is required.')
    if malware_block or categories & RESEARCH:
        if PERMISSION not in status.permissions or status.permission_expires_at.get(PERMISSION, 0) <= now:
            return ReviewVerdict(action='deny', consult_summary=verdict.consult_summary, reason='The security_research permission is required.')
    return verdict
