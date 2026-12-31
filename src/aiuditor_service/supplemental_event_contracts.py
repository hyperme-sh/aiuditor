"""Validate events registered in newer controlplane-events than our pinned dependency."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from controlplane_events.contracts import validate_event_envelope as _validate_event_envelope
from controlplane_events.contracts import validate_event_payload as _validate_event_payload
from controlplane_events.envelope import ControlPlaneEventEnvelope
from controlplane_events.topics import CONTROLPLANE_EVENTS_V1

from aiuditor_service.events import REVIEW_RULES_ONLY_V1

_SUPPLEMENTAL = frozenset({REVIEW_RULES_ONLY_V1})


@lru_cache(maxsize=1)
def _rules_only_validator() -> Draft202012Validator:
    schema_text = resources.files('aiuditor_service.schemas').joinpath(
        'aiuditor.review.rules_only.v1.json',
    ).read_text()
    schema = json.loads(schema_text)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_event_payload(event_type: str, payload: dict[str, Any]) -> None:
    if event_type in _SUPPLEMENTAL:
        _rules_only_validator().validate(payload)
        return
    _validate_event_payload(event_type, payload)


def validate_event_envelope(
    envelope: ControlPlaneEventEnvelope,
    *,
    topic: str = CONTROLPLANE_EVENTS_V1,
) -> None:
    if topic != CONTROLPLANE_EVENTS_V1:
        raise ValueError('event contract requires controlplane.events.v1')
    validate_event_payload(envelope.event_type, envelope.payload)
    from controlplane_events.payloads.accounting_events import ACCOUNTING_MODELS

    if envelope.event_type in ACCOUNTING_MODELS:
        if envelope.event_id != envelope.payload['event_id']:
            raise ValueError('accounting envelope event_id must match payload')
    tenant_id = envelope.payload.get('tenant_id')
    if tenant_id is not None and str(envelope.tenant_id) != str(tenant_id):
        raise ValueError('event payload tenant does not match envelope tenant')
    subject = envelope.payload.get('subject')
    if isinstance(subject, dict):
        subject_tenant = subject.get('tenant_id')
        if subject_tenant is not None and str(envelope.tenant_id) != str(subject_tenant):
            raise ValueError('event payload tenant does not match envelope tenant')