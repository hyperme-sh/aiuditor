"""Client for ai-service POST /internal/v1/reviews."""
from __future__ import annotations

import logging
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from aiuditor_service.content_review.contracts import (
    AiServiceReviewResponse,
    ReviewClass,
    ReviewSubject,
)


class ReviewModelCaller(Protocol):
    async def review(
        self,
        *,
        request_id: uuid.UUID,
        review_class: ReviewClass,
        subject: ReviewSubject,
        review_input: dict[str, Any],
        prompt_version: str,
        deadline_at: datetime | None,
        tenant_id: uuid.UUID,
        reviewer_role: str | None = None,
    ) -> AiServiceReviewResponse:
        pass


@dataclass
class AiServiceReviewClient:
    base_url: str
    token: str
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def from_env(cls) -> AiServiceReviewClient | None:
        base = (os.environ.get('AI_SERVICE_URL') or os.environ.get('AIUDITOR_AI_SERVICE_URL') or '').strip().rstrip('/')
        token = (os.environ.get('AIUDITOR_AI_SERVICE_TOKEN') or os.environ.get('AI_SERVICE_TOKEN') or '').strip()
        if not base or len(token) < 32:
            missing = []
            if not base:
                missing.append('AI_SERVICE_URL / AIUDITOR_AI_SERVICE_URL')
            if len(token) < 32:
                missing.append('AIUDITOR_AI_SERVICE_TOKEN / AI_SERVICE_TOKEN')
            logging.getLogger(__name__).warning('Missing or invalid review settings: %s', ', '.join(missing))
            return None
        return cls(base_url=base, token=token)

    async def review(
        self,
        *,
        request_id: uuid.UUID,
        review_class: ReviewClass,
        subject: ReviewSubject,
        review_input: dict[str, Any],
        prompt_version: str,
        deadline_at: datetime | None,
        tenant_id: uuid.UUID,
        reviewer_role: str | None = None,
    ) -> AiServiceReviewResponse:
        body = {
            'request_id': str(request_id),
            'review_class': review_class,
            'subject': subject.model_dump(mode='json'),
            'input': {'review_input': review_input, 'prompt_version': prompt_version},
        }
        if reviewer_role:
            body['reviewer_role'] = reviewer_role
        if deadline_at is not None:
            body['deadline_at'] = deadline_at.astimezone().isoformat()
        headers = {'Authorization': f'Bearer {self.token}', 'X-Tenant-ID': str(tenant_id)}
        url = f'{self.base_url}/internal/v1/reviews'
        if deadline_at is not None:
            remaining = max(0.001, (deadline_at.astimezone(UTC) - datetime.now(UTC)).total_seconds())
        else:
            remaining = 4.0
        timeout = httpx.Timeout(remaining, connect=min(2.0, remaining))
        async with httpx.AsyncClient(
            transport=self.transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            response = await client.post(url, json=body, headers=headers)
        if response.status_code >= 500:
            return AiServiceReviewResponse(
                request_id=request_id,
                status='unavailable',
                reason='ai-service unavailable',
                attempts=0,
                usage=None,
            )
        if response.status_code == 409:
            parsed = AiServiceReviewResponse.model_validate(response.json())
            return parsed
        response.raise_for_status()
        return AiServiceReviewResponse.model_validate(response.json())