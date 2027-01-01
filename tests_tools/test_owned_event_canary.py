"""Exercise the native canary's real publisher without a PostgreSQL connection."""

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock
import uuid

from sqlalchemy.orm import Session

from aiuditor_service.domain.models import ApprovalPolicy
from aiuditor_service.events import POLICY_CREATED_V1
from api.infrastructure.messaging.tenant_event_publisher import resolve_event_publisher


def test_policy_operation_identity(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "integration"))
    from owned_event_canary import publish_policy

    publisher = resolve_event_publisher(
        service_name="aiuditor", service_bus_connection_string=None, database_url="postgresql://localhost/unused"
    )
    policy = ApprovalPolicy(
        id=uuid.uuid4(), tenant_id=uuid.uuid4(), purpose="chat",
        disposition="hold", created_at=datetime.now(UTC),
    )
    session = Mock(spec=Session)
    session.in_transaction.return_value = True

    def insert(statement, params):
        result = Mock()
        result.scalar_one_or_none.return_value = params["id"]
        return result

    session.execute.side_effect = insert

    def publish(row):
        event_id = publish_policy(publisher, session, row)
        params = session.execute.call_args.args[1]
        assert params["id"] == event_id
        assert params["tenant"] == row.tenant_id
        envelope = params["envelope"]
        assert envelope["service"] == "aiuditor"
        assert envelope["event_type"] == POLICY_CREATED_V1
        assert envelope["correlation_id"] == str(row.id)
        assert envelope["payload"] == row.to_event_payload()
        return event_id

    original = publish(policy)
    assert publish(policy.model_copy()) == original
    assert publish(policy.model_copy(update={"id": uuid.uuid4()})) != original
    assert publish(policy.model_copy(update={"tenant_id": uuid.uuid4()})) != original
