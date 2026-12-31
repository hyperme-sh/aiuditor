"""Wire payload for aiuditor.review.rules_only.v1 (controlplane-events v0.1.13+)."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from aiuditor_service.content_review.contracts import ReviewClass, ReviewSubject

RulesOnlyOutcome = Literal['deny', 'allow_flagged']


def rules_only_event_payload(
    *,
    reason: str,
    review_class: ReviewClass,
    request_id: uuid.UUID,
    subject: ReviewSubject,
    policy_version: str,
    heuristic_version: str,
    model_config_version: str,
    outcome: RulesOnlyOutcome,
    triggered_categories: list[str],
    occurred_at: datetime,
) -> dict:
    return {
        'reason': reason,
        'review_class': review_class,
        'request_id': str(request_id),
        'policy_version': policy_version,
        'heuristic_version': heuristic_version,
        'model_config_version': model_config_version,
        'outcome': outcome,
        'triggered_categories': triggered_categories,
        'occurred_at': occurred_at.isoformat(),
        'subject': subject.model_dump(mode='json'),
    }