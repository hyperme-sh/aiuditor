"""Rules-only monitoring events must match the published controlplane-events contract."""
import uuid
from datetime import UTC, datetime

import pytest
from aiuditor_service.supplemental_event_contracts import validate_event_envelope, validate_event_payload
from controlplane_events.envelope import ControlPlaneEventEnvelope

from aiuditor_service.events import REVIEW_RULES_ONLY_V1


def test_rules_only_payload_matches_published_schema():
    tenant_id = uuid.uuid4()
    payload = {
        'reason': 'no_qualifying_reviewer',
        'review_class': 'aiuditor.review',
        'request_id': str(uuid.uuid4()),
        'policy_version': 'policy:none',
        'heuristic_version': 'heuristics:999',
        'model_config_version': 'unset',
        'outcome': 'allow_flagged',
        'triggered_categories': ['malware_intrusion'],
        'occurred_at': datetime.now(UTC).isoformat(),
        'subject': {
            'tenant_id': str(tenant_id),
            'organization_id': None,
            'lease_id': None,
            'task_id': None,
            'user_id': None,
            'local_only': False,
        },
    }
    validate_event_payload(REVIEW_RULES_ONLY_V1, payload)
    envelope = ControlPlaneEventEnvelope(
        service='aiuditor',
        event_type=REVIEW_RULES_ONLY_V1,
        tenant_id=tenant_id,
        payload=payload,
    )
    validate_event_envelope(envelope)


def test_rules_only_event_rejects_subject_tenant_mismatch():
    tenant_id = uuid.uuid4()
    payload = {
        'reason': 'deterministic_only',
        'review_class': 'aiuditor.internal_evaluation',
        'request_id': str(uuid.uuid4()),
        'policy_version': 'policy:1',
        'heuristic_version': 'heuristics:1',
        'model_config_version': 'models:1',
        'outcome': 'deny',
        'triggered_categories': ['self_harm'],
        'occurred_at': datetime.now(UTC).isoformat(),
        'subject': {
            'tenant_id': str(tenant_id),
            'organization_id': None,
            'lease_id': None,
            'task_id': None,
            'user_id': None,
            'local_only': True,
        },
    }
    envelope = ControlPlaneEventEnvelope(
        service='aiuditor',
        event_type=REVIEW_RULES_ONLY_V1,
        tenant_id=uuid.uuid4(),
        payload=payload,
    )
    with pytest.raises(ValueError, match='tenant'):
        validate_event_envelope(envelope)