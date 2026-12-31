"""Wire validation for aiuditor events pending controlplane-events registry publication."""
from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aiuditor_service.content_review.contracts import ReviewClass, RulesOnlyOutcome
from aiuditor_service.events import REVIEW_RULES_ONLY_V1


class ReviewRulesOnlySubjectWire(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tenant_id: uuid.UUID
    organization_id: uuid.UUID | None = None
    lease_id: uuid.UUID | None = None
    task_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    local_only: bool = False


class ReviewRulesOnlyEventWire(BaseModel):
    model_config = ConfigDict(extra='forbid')
    reason: str = Field(min_length=1, max_length=256)
    review_class: ReviewClass
    request_id: uuid.UUID
    policy_version: str = Field(min_length=1, max_length=128)
    heuristic_version: str = Field(min_length=1, max_length=128)
    model_config_version: str = Field(min_length=1, max_length=128)
    outcome: RulesOnlyOutcome
    triggered_categories: list[str] = Field(default_factory=list)
    occurred_at: str = Field(min_length=1, max_length=64)
    subject: ReviewRulesOnlySubjectWire


_PENDING_VALIDATORS: dict[str, type[BaseModel]] = {
    REVIEW_RULES_ONLY_V1: ReviewRulesOnlyEventWire,
}


def validate_aiuditor_wire_event(event_type: str, payload: dict) -> None:
    model = _PENDING_VALIDATORS.get(event_type)
    if model is None:
        raise KeyError(event_type)
    model.model_validate(payload)