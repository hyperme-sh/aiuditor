"""Opt-in TEST relay for an isolated AIuditor deployment."""

import asyncio
import hashlib
import hmac
from typing import Literal
from uuid import UUID

from controlplane_events.envelope import ControlPlaneEventEnvelope
from sqlalchemy import text
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from aiuditor_service.events import (
    APPROVAL_RESOLVED_V1, CONTRACT_VIOLATED_V1, POLICY_CREATED_V1,
)
from .transport import deliver

Purpose = Literal["approval", "enforcement", "audit"]
KINDS = {
    APPROVAL_RESOLVED_V1: ("approval", "decision", {"allow_once", "allow_session", "deny"}),
    CONTRACT_VIOLATED_V1: ("enforcement", "action", {"suspend", "stop", "refund"}),
    POLICY_CREATED_V1: ("audit", "disposition", {"allow", "hold", "deny"}),
}


class Enrollment(BaseModel):
    """Provisioned by the TEST operator, never read from message fields."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    host: str = Field(max_length=253, pattern=r"^[a-z0-9]+([.-][a-z0-9]+)*$")
    tenant: UUID
    instance: UUID
    token: SecretStr = Field(min_length=32, max_length=256)
    purposes: frozenset[Purpose] = Field(min_length=1)


class Notice(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant: UUID
    instance: UUID
    operation: UUID
    subject: UUID
    purpose: Purpose
    kind: str
    outcome: str

    @model_validator(mode="after")
    def validate_kind(self):
        rule = KINDS.get(self.kind)
        if not rule or rule[0] != self.purpose or self.outcome not in rule[2]:
            raise ValueError("Message outside purpose")
        return self

    def authorize(self, grant: Enrollment):
        if (self.tenant != grant.tenant or self.instance != grant.instance
                or self.purpose not in grant.purposes):
            raise PermissionError("Message outside enrollment scope")

    def receipt(self):
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


def project(grant, event_id, envelope):
    payload = envelope.payload
    if (envelope.service != "aiuditor" or envelope.tenant_id != grant.tenant
            or payload.get("tenant_id") != str(grant.tenant)):
        raise PermissionError("Unexpected event owner")
    purpose, field, _ = KINDS[envelope.event_type]
    notice = Notice(tenant=grant.tenant, instance=grant.instance, operation=event_id,
                    subject=payload["id"], purpose=purpose, kind=envelope.event_type,
                    outcome=payload[field])
    notice.authorize(grant)
    return notice


def authenticate(grant: Enrollment | None, authorization: str, body: bytes):
    """The peer looks up current enrollment on every request, including retries."""
    if grant is None or not hmac.compare_digest(
        authorization.encode(), b"Bearer " + grant.token.get_secret_value().encode()
    ):
        raise PermissionError("Inactive enrollment")
    notice = Notice.model_validate_json(body)
    notice.authorize(grant)
    return notice


# Provision only in the isolated TEST fixture. No production outbox acknowledgements.
QUEUE = """
CREATE TABLE test_aiuditor_pending (
    tenant uuid NOT NULL, instance uuid NOT NULL, operation uuid NOT NULL,
    purpose text NOT NULL, body text NOT NULL, delivered boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant, instance, operation)
)
"""


def enqueue(db, grant, event_id, envelope):
    """Stage in the caller's transaction. Retain receipts for producer retries."""
    notice = project(grant, event_id, envelope)
    params = {"tenant": notice.tenant, "instance": notice.instance,
              "operation": notice.operation, "purpose": notice.purpose, "body": notice.model_dump_json()}
    stored = db.scalar(text("""
        INSERT INTO test_aiuditor_pending (tenant, instance, operation, purpose, body)
        VALUES (:tenant, :instance, :operation, :purpose, :body)
        ON CONFLICT (tenant, instance, operation) DO UPDATE
        SET body = test_aiuditor_pending.body RETURNING body
    """), params)
    if stored != params["body"]:
        raise ValueError("Operation has conflicting facts")


async def drain_test_batch(engine, grant: Enrollment, *, ca_file=None):
    """A lost reply or interrupted worker leaves the operation pending."""

    scope = {"tenant": grant.tenant, "instance": grant.instance}

    def pending():
        with engine.connect() as db:
            return db.execute(text("""
                SELECT operation, body FROM test_aiuditor_pending
                WHERE tenant=:tenant AND instance=:instance AND NOT delivered
                  AND purpose = ANY(:purposes)
                ORDER BY operation LIMIT 8
            """), dict(scope, purposes=list(grant.purposes))).all()

    def acknowledge(operation):
        with engine.begin() as db:
            db.execute(text("""
                UPDATE test_aiuditor_pending SET delivered=true
                WHERE tenant=:tenant AND instance=:instance AND operation=:operation
            """), dict(scope, operation=operation))

    rows = await asyncio.to_thread(pending)
    for operation, body in rows:
        notice = Notice.model_validate_json(body)
        notice.authorize(grant)
        if notice.operation != operation:
            raise ValueError("Queue operation mismatch")
        await deliver(grant.host, grant.token.get_secret_value(),
                      notice.model_dump_json().encode(), notice.receipt(), ca_file)
        await asyncio.to_thread(acknowledge, operation)
    return len(rows)


def stage_test_batch(engine, grant):
    """Copy metadata from an isolated owner without acknowledging internal delivery."""
    with engine.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                   {"tenant": str(grant.tenant)})
        kinds = [kind for kind, rule in KINDS.items() if rule[0] in grant.purposes]
        rows = db.execute(text("""
            SELECT o.id, o.envelope FROM service_outbox AS o
            WHERE o.tenant_id = :tenant AND o.envelope->>'event_type' = ANY(:kinds)
              AND NOT EXISTS (
                SELECT 1 FROM test_aiuditor_pending AS p
                WHERE p.tenant=o.tenant_id AND p.instance=:instance AND p.operation=o.id)
            ORDER BY o.created_at, o.id LIMIT 8
        """), {"tenant": grant.tenant, "instance": grant.instance, "kinds": kinds})
        for operation, payload in rows.all():
            enqueue(db, grant, operation, ControlPlaneEventEnvelope.model_validate(payload))


async def run_once(engine, grant: Enrollment | None = None, *, ca_file=None):
    if grant is None:
        return 0
    await asyncio.to_thread(stage_test_batch, engine, grant)
    return await drain_test_batch(engine, grant, ca_file=ca_file)
