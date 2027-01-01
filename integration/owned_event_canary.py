"""Policy creation input shared by the native canary and its PR contract test."""

from aiuditor_service.events import POLICY_CREATED_V1


def publish_policy(publisher, session, policy):
    return publisher.publish_in_session(
        session,
        tenant_id=policy.tenant_id,
        event_type=POLICY_CREATED_V1,
        payload=policy.to_event_payload(),
        correlation_id=str(policy.id),
    )
