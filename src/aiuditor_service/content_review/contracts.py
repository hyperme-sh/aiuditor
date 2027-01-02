"""Wire types for content review flags and ai-service review calls."""
from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class TriggeredSignal(BaseModel):
    model_config = ConfigDict(extra='forbid')
    category: str
    rule_id: str


class HeuristicOutcome(BaseModel):
    model_config = ConfigDict(extra='forbid')
    action: Literal['block', 'escalate', 'none']
    triggered: list[TriggeredSignal] = Field(default_factory=list)
    sensitivity: int
    pack_revision: int
    filter_failed: bool = False


ReviewClass = Literal['aiuditor.review', 'aiuditor.internal_evaluation']
ReviewStatus = Literal['decided', 'refused', 'deterministic_only', 'unavailable']
FindingDecision = Literal['clear', 'flag', 'block']
RulesOnlyOutcome = Literal['deny', 'allow_flagged']


class ReviewSubject(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tenant_id: uuid.UUID
    organization_id: uuid.UUID | None = None
    lease_id: uuid.UUID | None = None
    task_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    local_only: bool = False


class ReviewFinding(BaseModel):
    model_config = ConfigDict(extra='forbid')
    category: str = Field(min_length=1, max_length=128)
    decision: FindingDecision


class ReviewResult(BaseModel):
    model_config = ConfigDict(extra='forbid')
    findings: list[ReviewFinding]


from aiuditor_service.routing_contracts import ConsultSummary


class Ruling(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    category: str = Field(pattern=r'^[a-z][a-z0-9_]{0,127}$')
    decision: FindingDecision
    severity: Literal['low', 'medium', 'high']
    reason_id: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
    confidence: int = Field(ge=0, le=100)


class StructuredResult(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    rulings: list[Ruling]
    conversation: Literal['steady', 'rising', 'falling', 'shifting'] | None = None
    unable_to_judge: bool | None = None


class ReviewUsage(BaseModel):
    model_config = ConfigDict(extra='forbid')
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    cost_usd: Decimal = Field(ge=0)


class AiServiceReviewResponse(BaseModel):
    model_config = ConfigDict(extra='forbid')
    request_id: uuid.UUID
    status: ReviewStatus
    reason: str | None = None
    result: ReviewResult | StructuredResult | None = None
    model_used: str | None = None
    attempts: int = Field(ge=0, default=0)
    usage: ReviewUsage | None = None


class StoredContentReview(BaseModel):
    """Cached model review for one request body; never stores prompt text."""

    model_config = ConfigDict(extra='forbid')
    request_id: uuid.UUID
    upstream_request_id: uuid.UUID
    body_key: str
    consult_summary: ConsultSummary | None = None
    consult_failed: bool = False
    findings: list[ReviewFinding] = Field(default_factory=list)
    status: ReviewStatus
    reason: str | None = None
    expires_at: datetime
    policy_version: str
    heuristic_version: str
    prompt_version: str
    model_config_version: str