"""Once-per-body content review cache; stores findings, never prompt text."""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from aiuditor_service.content_review.contracts import AiServiceReviewResponse, ReviewFinding, StoredContentReview

DEFAULT_REUSE_WINDOW = timedelta(minutes=10)


def body_cache_key(
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID | None,
    protocol: str,
    body: dict,
    locality: str,
    policy_version: str,
    heuristic_version: str,
    prompt_version: str,
    model_config_version: str,
) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(',', ':'))
    digest = hashlib.sha256(
        json.dumps(
            [
                str(tenant_id),
                str(user_id or uuid.UUID(int=0)),
                protocol,
                hashlib.sha256(canonical.encode()).hexdigest(),
                locality,
                policy_version,
                heuristic_version,
                prompt_version,
                model_config_version,
            ],
            separators=(',', ':'),
        ).encode(),
    ).hexdigest()
    return digest


@dataclass
class ContentReviewStore:
    persist_table: str = 'content_reviews'
    reuse_window: timedelta = DEFAULT_REUSE_WINDOW
    _memory: dict[tuple[str, str], StoredContentReview] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _inflight: dict[tuple[str, str], threading.Event] = field(default_factory=dict)
    persist: object | None = None

    def _bucket_key(self, tenant_id: uuid.UUID, body_key: str) -> tuple[str, str]:
        return str(tenant_id), body_key

    def _expired(self, row: StoredContentReview, now: datetime) -> bool:
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return expires <= now

    def read(self, tenant_id: uuid.UUID, body_key: str, *, now: datetime | None = None) -> StoredContentReview | None:
        stamp = now or datetime.now(UTC)
        key = self._bucket_key(tenant_id, body_key)
        with self._lock:
            row = self._memory.get(key)
            if row is None and self.persist is not None:
                loaded = self.persist.load_rows(self.persist_table, tenant_id).get(body_key)  # type: ignore[attr-defined]
                if loaded:
                    row = StoredContentReview.model_validate(loaded)
                    self._memory[key] = row
            if row is None or self._expired(row, stamp):
                return None
            return row

    def put(self, tenant_id: uuid.UUID, row: StoredContentReview) -> StoredContentReview:
        key = self._bucket_key(tenant_id, row.body_key)
        with self._lock:
            self._memory[key] = row
            if self.persist is not None:
                self.persist.upsert(self.persist_table, tenant_id, row.body_key, row.model_dump(mode='json'))  # type: ignore[attr-defined]
            waiter = self._inflight.pop(key, None)
            if waiter is not None:
                waiter.set()
        return row

    def wait_or_register(self, tenant_id: uuid.UUID, body_key: str) -> threading.Event | None:
        key = self._bucket_key(tenant_id, body_key)
        with self._lock:
            if key in self._memory:
                return None
            event = self._inflight.get(key)
            if event is None:
                event = threading.Event()
                self._inflight[key] = event
                return event
            return event

    def store_model_response(
        self,
        *,
        tenant_id: uuid.UUID,
        body_key: str,
        request_id: uuid.UUID,
        response: AiServiceReviewResponse,
        policy_version: str,
        heuristic_version: str,
        prompt_version: str,
        model_config_version: str,
        now: datetime | None = None,
    ) -> StoredContentReview:
        stamp = now or datetime.now(UTC)
        findings = list(response.result.findings) if response.result is not None else []
        row = StoredContentReview(
            request_id=request_id,
            body_key=body_key,
            findings=findings,
            status=response.status,
            reason=response.reason,
            expires_at=stamp + self.reuse_window,
            policy_version=policy_version,
            heuristic_version=heuristic_version,
            prompt_version=prompt_version,
            model_config_version=model_config_version,
        )
        return self.put(tenant_id, row)

    def findings_for_replay(
        self,
        *,
        tenant_id: uuid.UUID,
        body_key: str,
        triggered_categories: set[str],
        stored: StoredContentReview,
    ) -> list[ReviewFinding]:
        if stored.status == 'decided' and stored.findings:
            return [finding for finding in stored.findings if finding.category in triggered_categories]
        return []