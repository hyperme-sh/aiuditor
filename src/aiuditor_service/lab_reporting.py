"""Purpose-authenticated lab receipts. Only the measurement owner signs reports."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aiuditor_service.domain.models import (
    ClassEnvelope,
    ClassEnvelopeCreate,
    LEGACY_MEASUREMENT_PROTOCOL,
    SustainedDecodeSeries,
    SustainedDecodeMeasurement,
)

from aiuditor_service.runtime_images import measurement_for_storage

PURPOSE = b"aiuditor.lab-envelope.v1\n"
SUSTAINED_PURPOSE = b"aiuditor.lab-envelope.v2\n"
SERIES_PURPOSE = b"aiuditor.lab-envelope.v3\n"
MAX_AGE = timedelta(hours=24)
QUALIFICATION_MAX_AGE = timedelta(days=7)


class Measurement(ClassEnvelopeCreate):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    file_hash: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    fit: bool = Field(default=True, strict=True)

    @model_validator(mode="after")
    def timed_success(self):
        if self.fit and (self.decode_tok_s is None or self.decode_tok_s <= 0):
            raise ValueError("A successful lab report requires a positive measured rate")
        return self


class LabEnvelopeReport(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    protocol_version: Literal[1] = 1
    tenant_id: uuid.UUID
    origin: Literal["path_b", "qualification"]
    job_id: uuid.UUID
    device_id: uuid.UUID
    binding_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    measured_at: datetime
    issued_at: datetime
    envelope: Measurement
    mode: Literal["create", "replace"] = "create"
    expected_revision: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @field_validator("measured_at", "issued_at")
    @classmethod
    def aware(cls, value):
        if value.tzinfo is None:
            raise ValueError("An explicit timezone is required")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def conditional(self):
        if (self.mode == "replace") != (self.expected_revision is not None):
            raise ValueError("Replacement requires an expected revision")
        return self

    def evidence_hash(self):
        # Transport time and CAS intent can change on retry; evidence cannot.
        value = self.model_dump(mode="json", exclude={"issued_at", "mode", "expected_revision"})
        if "measurement" in value:
            value["measurement"] = measurement_for_storage(value["measurement"])
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


class SustainedEnvelope(Measurement):
    context: int = Field(strict=True, ge=512, le=131072)
    decode_tok_s: float = Field(strict=True, gt=0)


class SustainedLabEnvelopeReport(LabEnvelopeReport):
    protocol_version: Literal[2]
    origin: Literal["qualification"]
    measurement_protocol: Literal["sustained-decode-v2"]
    measurement: SustainedDecodeMeasurement
    envelope: SustainedEnvelope

    @model_validator(mode="after")
    def coherent_measurement(self):
        sample = self.measurement
        if not self.envelope.fit:
            raise ValueError("Sustained qualification requires verified context fit")
        if sample.context_prompt_tokens + sample.context_generated_tokens != self.envelope.context:
            raise ValueError("Context fit counts must span the declared context")
        expected = sample.decode_tokens * 1000 / sample.decode_elapsed_ms
        if not math.isclose(self.envelope.decode_tok_s, expected, rel_tol=1e-9):
            raise ValueError("Sustained decode rate must match the measured tokens and elapsed time")
        return self


class SeriesLabEnvelopeReport(LabEnvelopeReport):
    protocol_version: Literal[3]
    origin: Literal["qualification"]
    measurement_protocol: Literal["sustained-decode-v3"]
    measurement: SustainedDecodeSeries
    envelope: SustainedEnvelope

    @model_validator(mode="after")
    def coherent_series(self):
        series = self.measurement
        if not self.envelope.fit or series.context_prompt_tokens + series.context_generated_tokens != self.envelope.context:
            raise ValueError("Sustained qualification requires verified full context fit")
        if not math.isclose(self.envelope.decode_tok_s, series.summary()["median_tok_s"], rel_tol=1e-9):
            raise ValueError("Decode rate must match the series median")
        return self


LabReport = LabEnvelopeReport | SustainedLabEnvelopeReport | SeriesLabEnvelopeReport

async def authenticate(request: Request, report: LabReport):
    key = os.environ.get("AIUDITOR_LAB_REPORT_KEY", "")
    generic = [os.environ.get(name, "") for name in
               ("AIUDITOR_INTERNAL_TOKEN", "HYPERMESH_INTERNAL_TOKEN", "AIUDITOR_MODEL_ADMISSION_TOKEN")]
    if len(key) < 32 or key in [token for token in generic if token]:
        raise HTTPException(503, "Dedicated lab reporting authority is not configured")
    signature = request.headers.get("X-Lab-Signature", "")
    purpose = {1: PURPOSE, 2: SUSTAINED_PURPOSE, 3: SERIES_PURPOSE}[report.protocol_version]
    expected = hmac.new(key.encode(), purpose + await request.body(), hashlib.sha256).hexdigest()
    if re.fullmatch(r"[a-f0-9]{64}", signature) is None or not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Authenticated lab report required")
    if request.headers.get("X-Tenant-ID") != str(report.tenant_id):
        raise HTTPException(403, "Lab report tenant mismatch")
    now = datetime.now(UTC)
    if not -timedelta(seconds=30) <= now - report.issued_at <= timedelta(minutes=5):
        raise HTTPException(401, "Lab report authentication expired")
    none_match, match = request.headers.get("If-None-Match"), request.headers.get("If-Match")
    if none_match not in (None, "*") or (none_match is not None and match is not None):
        raise HTTPException(400, "Invalid envelope preconditions")
    if report.mode == "create":
        if match is not None:
            raise HTTPException(400, "Creation cannot supply If-Match")
    elif request.url.path.endswith("/initial") or none_match is not None or match != f'"{report.expected_revision}"':
        raise HTTPException(412, "Replacement requires its signed If-Match revision")
    return now


def _new_row(report, existing, now):
    max_age = QUALIFICATION_MAX_AGE if report.origin == "qualification" else MAX_AGE
    if report.measured_at > now + timedelta(seconds=30) or report.measured_at < now - max_age:
        raise HTTPException(409, "A fresh completed lab run is required")
    if report.mode == "create" and existing is not None:
        raise HTTPException(409, "Reference envelope already exists")
    if report.mode == "replace" and (existing is None or existing.revision != report.expected_revision):
        raise HTTPException(412, "Envelope revision changed")
    if existing is not None and existing.measurement_verified and report.measured_at <= existing.measured_at:
        raise HTTPException(409, "A newer lab measurement is required")
    if existing is not None and existing.context is not None and report.origin == "path_b":
        raise HTTPException(409, "A context-qualified baseline requires a complete qualification run")
    data = report.envelope.model_dump()
    if isinstance(report, (SustainedLabEnvelopeReport, SeriesLabEnvelopeReport)):
        data.update(measurement_protocol=report.measurement_protocol, measurement=report.measurement)
    return ClassEnvelope(
        id=existing.id if existing else uuid.uuid4(), tenant_id=report.tenant_id,
        **data, created_at=existing.created_at if existing else now,
        # Freshness is observation time, never the time an old result is retried.
        updated_at=report.measured_at, measured_at=report.measured_at,
        lab_origin=report.origin, lab_job_id=report.job_id, lab_device_id=report.device_id,
        binding_sha256=report.binding_sha256, report_sha256=report.evidence_hash(),
    )


def _replay(receipt, digest):
    if receipt["payload_sha256"] != digest:
        raise HTTPException(409, "Lab run already binds different evidence")
    return ClassEnvelope.model_validate(receipt["accepted_envelope"]), False


def event_for(row):
    """One durable event identity per immutable accepted measurement receipt."""
    from controlplane_events import ControlPlaneEventEnvelope
    from controlplane_events.contracts import validate_event_envelope
    from aiuditor_service.events import ENVELOPE_RECORDED_V1, ENVELOPE_RECORDED_V2, ENVELOPE_RECORDED_V3

    version, event_type = {
        "legacy-http-v1": (1, ENVELOPE_RECORDED_V1),
        "sustained-decode-v2": (2, ENVELOPE_RECORDED_V2),
        "sustained-decode-v3": (3, ENVELOPE_RECORDED_V3),
    }[row.measurement_protocol]
    payload = row.to_sustained_event_payload() if version > 1 else row.to_event_payload()
    identity = f"aiuditor.lab-envelope.v{version}:{row.tenant_id}:{row.lab_origin}:{row.lab_job_id}:{row.report_sha256}"
    event_id = uuid.uuid5(uuid.NAMESPACE_URL, identity)
    envelope = ControlPlaneEventEnvelope(event_type=event_type,
        service="aiuditor", tenant_id=row.tenant_id, occurred_at=row.measured_at,
        correlation_id=str(event_id), payload=payload)
    validate_event_envelope(envelope)
    return event_id, envelope


def enqueue_event(session, row, *, replay):
    """Commit with the receipt; recover missing old events without republishing them."""
    from sqlalchemy import text, bindparam
    from sqlalchemy.dialects.postgresql import JSONB
    from controlplane_events.outbox import enqueue
    event_id, envelope = event_for(row)
    existing = session.scalar(text("SELECT envelope FROM service_outbox WHERE tenant_id=:tenant AND id=:id"),
        {"tenant":row.tenant_id, "id":event_id})
    if existing is not None:
        if existing != envelope.model_dump(mode="json"):
            raise ValueError("Lab event identity binds different facts")
        return
    if replay:
        # An interrupted TEST publication may have a random ID and no correlation.
        # Preserve an
        # already queued/delivered event with the exact public domain facts.
        # Ambiguous stored events must be reconciled explicitly, never guessed.
        query = text("""SELECT id FROM service_outbox WHERE tenant_id=:tenant
            AND envelope->>'event_type'=:kind AND envelope->>'correlation_id' IS NULL
            AND envelope->'payload'=:payload LIMIT 2""").bindparams(bindparam("payload", type_=JSONB))
        old = session.execute(query, {"tenant":row.tenant_id,
            "kind":envelope.event_type,"payload":envelope.payload}).scalars().all()
        if len(old)>1:
            raise HTTPException(409,"Ambiguous historical lab event requires owner reconciliation")
        if old:
            return
    enqueue(session, envelope, event_id=event_id)


def persist_report(persist, report, now):
    """Serialize each job and target; receipt + envelope commit atomically."""
    from aiuditor_service.persist import MemoryPersistSession, dump_for_persist, sql_row
    digest = report.evidence_hash()
    protocol = getattr(report, "measurement_protocol", LEGACY_MEASUREMENT_PROTOCOL)
    sustained = protocol != LEGACY_MEASUREMENT_PROTOCOL
    table = "sustained_envelopes" if sustained else "envelopes"
    if isinstance(persist, MemoryPersistSession):
        with persist._lab_report_lock:
            tid = str(report.tenant_id)
            key = f"{report.origin}:{report.job_id}"
            receipts = persist.rows.setdefault("envelope_reports", {}).setdefault(tid, {})
            if key in receipts:
                row, fresh = _replay(receipts[key], digest)
                event_id, envelope = event_for(row)
                events = persist.rows.setdefault("service_outbox", {}).setdefault(tid, {})
                event_value = envelope.model_dump(mode="json")
                if str(event_id) in events and events[str(event_id)] != event_value:
                    raise HTTPException(409, "Lab event identity binds different facts")
                events.setdefault(str(event_id), event_value)
                return row, fresh
            other_origin = "path_b" if report.origin == "qualification" else "qualification"
            previous = receipts.get(f"{other_origin}:{report.job_id}")
            if previous and (sustained or previous["accepted_envelope"].get("measurement_protocol", LEGACY_MEASUREMENT_PROTOCOL) != LEGACY_MEASUREMENT_PROTOCOL):
                raise HTTPException(409, "Lab run already binds another measurement protocol or origin")
            bucket = persist.rows.setdefault(table, {}).setdefault(tid, {})
            existing = next((ClassEnvelope.model_validate(r) for r in bucket.values()
                             if r["class_id"] == report.envelope.class_id and r["catalog_id"] == report.envelope.catalog_id
                             and r.get("measurement_protocol", LEGACY_MEASUREMENT_PROTOCOL) == protocol), None)
            row = _new_row(report, existing, now)
            accepted = row.dump_for_storage(mode="json")
            event_id, envelope = event_for(row)
            event_value = envelope.model_dump(mode="json")
            bucket[str(row.id)] = dump_for_persist(row)
            receipts[key] = {"payload_sha256": digest, "accepted_envelope": accepted}
            persist.rows.setdefault("service_outbox", {}).setdefault(tid, {})[str(event_id)] = event_value
            return row, True

    from sqlalchemy import select, text
    from aiuditor_service.models import AiuditorEnvelope, AiuditorEnvelopeReport, AiuditorSustainedEnvelope
    model = AiuditorSustainedEnvelope if sustained else AiuditorEnvelope
    with persist._session_factory() as session, session.begin():
        session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(report.tenant_id)})
        for key in (f"lab-job:{report.tenant_id}:{report.job_id}",
                    f"lab-report:{report.tenant_id}:{report.origin}:{report.job_id}",
                    f"lab-envelope:{report.tenant_id}:{report.envelope.class_id}:{report.envelope.catalog_id}"
                    + (f":{protocol}" if sustained else "")):
            session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key,0))"), {"key": key})
        receipt = session.get(AiuditorEnvelopeReport, (report.tenant_id, report.origin, report.job_id))
        if receipt is not None:
            row, fresh = _replay({"payload_sha256": receipt.payload_sha256, "accepted_envelope": receipt.accepted_envelope}, digest)
            enqueue_event(session, row, replay=True)
            return row, fresh
        other_origin = "path_b" if report.origin == "qualification" else "qualification"
        previous = session.get(AiuditorEnvelopeReport, (report.tenant_id, other_origin, report.job_id))
        if previous and (sustained or previous.accepted_envelope.get("measurement_protocol", LEGACY_MEASUREMENT_PROTOCOL) != LEGACY_MEASUREMENT_PROTOCOL):
            raise HTTPException(409, "Lab run already binds another measurement protocol or origin")
        query = select(model).where(
            model.tenant_id == report.tenant_id,
            model.class_id == report.envelope.class_id,
            model.catalog_id == report.envelope.catalog_id)
        if sustained:
            query = query.where(AiuditorSustainedEnvelope.measurement_protocol == protocol)
        old = session.scalar(query.with_for_update())
        existing = ClassEnvelope.model_validate({c.name: getattr(old, c.name) for c in old.__table__.columns}) if old else None
        row = _new_row(report, existing, now)
        values = sql_row(table, dump_for_persist(row))
        if old:
            for key, value in values.items():
                setattr(old, key, value)
        else:
            session.add(model(**values))
        session.add(AiuditorEnvelopeReport(tenant_id=report.tenant_id, origin=report.origin,
            job_id=report.job_id, payload_sha256=digest,
            accepted_envelope=row.dump_for_storage(mode="json"), received_at=now))
        enqueue_event(session, row, replay=False)
        return row, True
