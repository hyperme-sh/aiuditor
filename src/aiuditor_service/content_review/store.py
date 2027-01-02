"""Once-per-body content review cache backed by AIuditor persistence."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from aiuditor_service.content_review.contracts import AiServiceReviewResponse, ReviewFinding, StoredContentReview

REFUSAL_LIMIT = 1024
OVERFLOW_KEY = hashlib.sha256(b'aiuditor:refusal-overflow:v1').hexdigest()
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
    heuristic_sensitivity: int,
    review_class: str,
    conversation_id: str | None = None,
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
                f'sensitivity:{heuristic_sensitivity}',
                f'review_class:{review_class}',
                *([f'conversation:{conversation_id}'] if conversation_id else []),
            ],
            separators=(',', ':'),
        ).encode(),
    ).hexdigest()
    return digest


class ReviewCompletion(asyncio.Event):
    """Share a rules-only outcome only with callers already waiting."""

    rules_only_reason: str | None = None


@dataclass
class _Inflight:
    event: ReviewCompletion
    upstream_request_id: uuid.UUID


@dataclass
class ContentReviewStore:
    reuse_window: timedelta = DEFAULT_REUSE_WINDOW
    _memory: dict[tuple[str, str], StoredContentReview] = field(default_factory=dict)
    _thread_lock: threading.Lock = field(default_factory=threading.Lock)
    _inflight: dict[tuple[str, str], _Inflight] = field(default_factory=dict)
    persist: object | None = None

    def _bucket_key(self, tenant_id: uuid.UUID, body_key: str) -> tuple[str, str]:
        return str(tenant_id), body_key

    def _expired(self, row: StoredContentReview, now: datetime) -> bool:
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return expires <= now

    def _load_persisted(self, tenant_id: uuid.UUID, body_key: str) -> StoredContentReview | None:
        if self.persist is None:
            return None
        loader = getattr(self.persist, 'get_content_review', None)
        if loader is None:
            return None
        raw = loader(tenant_id, body_key)
        if raw is None:
            return None
        return StoredContentReview.model_validate(raw)

    def _save_persisted(self, tenant_id: uuid.UUID, row: StoredContentReview) -> None:
        if self.persist is None:
            return
        saver = getattr(self.persist, 'upsert_content_review', None)
        if saver is None:
            return
        purger = getattr(self.persist, 'purge_expired_content_reviews', None)
        if purger is not None:
            purger(tenant_id)
        payload = row.model_dump(mode='json')
        payload.pop('expires_at', None)
        saver(tenant_id, row.body_key, row.upstream_request_id, row.expires_at, payload)

    def evict_expired(self, *, now: datetime | None = None) -> None:
        stamp = now or datetime.now(UTC)
        with self._thread_lock:
            expired = [key for key, row in self._memory.items() if self._expired(row, stamp)]
            for key in expired:
                self._memory.pop(key, None)

    def record_refusals(self, tenant_id, keys):
        stamp = datetime.now(UTC)

        def marker(key):
            request_id = uuid.uuid4()
            return StoredContentReview(
                request_id=request_id, upstream_request_id=request_id, body_key=key, status='refused',
                expires_at=stamp + self.reuse_window, policy_version='refusal', heuristic_version='-',
                prompt_version='-', model_config_version='-',
            )

        overflow = marker(OVERFLOW_KEY)
        rows = [overflow] if keys is None or len(keys) > 64 else [marker(key) for key in sorted(keys)]
        if not rows:
            return
        if self.persist is not None:
            self.persist.save_refusals(tenant_id, rows, overflow, REFUSAL_LIMIT)
            return
        self.evict_expired(now=stamp)
        with self._thread_lock:
            active = {key for (tenant, key), row in self._memory.items()
                      if tenant == str(tenant_id) and row.policy_version == 'refusal'}
            if len(active | {row.body_key for row in rows}) > REFUSAL_LIMIT:
                rows = [overflow]
            self._memory.update({self._bucket_key(tenant_id, row.body_key): row for row in rows})

    def suppress_consults(self, tenant_id):
        # Keep a local, expiring fail-closed marker even if SQL is unavailable.
        key = self._bucket_key(tenant_id, OVERFLOW_KEY)
        request_id = uuid.uuid4()
        expiry = datetime.now(UTC) + self.reuse_window
        with self._thread_lock:
            self._memory[key] = StoredContentReview(
                request_id=request_id, upstream_request_id=request_id, body_key=OVERFLOW_KEY,
                status='refused', expires_at=expiry, policy_version='refusal',
                heuristic_version='-', prompt_version='-', model_config_version='-',
            )

    def refusal_keys(self, tenant_id: uuid.UUID, keys: set[str]) -> set[str]:
        now = datetime.now(UTC)
        query = keys | {OVERFLOW_KEY}
        with self._thread_lock:
            found = {key for key in query if (row := self._memory.get(self._bucket_key(tenant_id, key)))
                     and not self._expired(row, now)}
        if self.persist is not None and OVERFLOW_KEY not in found:
            found.update(self.persist.active_content_keys(tenant_id, query))
        return query if OVERFLOW_KEY in found else found

    def read(self, tenant_id: uuid.UUID, body_key: str, *, now: datetime | None = None) -> StoredContentReview | None:
        stamp = now or datetime.now(UTC)
        self.evict_expired(now=stamp)
        key = self._bucket_key(tenant_id, body_key)
        with self._thread_lock:
            row = self._memory.get(key)
            if row is None:
                row = self._load_persisted(tenant_id, body_key)
                if row is not None:
                    self._memory[key] = row
            if row is None or self._expired(row, stamp):
                return None
            return row

    def put(self, tenant_id: uuid.UUID, row: StoredContentReview) -> StoredContentReview:
        self.evict_expired()
        key = self._bucket_key(tenant_id, row.body_key)
        with self._thread_lock:
            self._memory[key] = row
            self._save_persisted(tenant_id, row)
        return row

    async def begin_upstream(
        self,
        tenant_id: uuid.UUID,
        body_key: str,
        *,
        triggered_categories: set[str] | None = None,
    ) -> tuple[StoredContentReview | None, uuid.UUID | None, ReviewCompletion | None]:
        """Return cached row, or upstream_request_id + waiter event for followers."""

        key = self._bucket_key(tenant_id, body_key)
        with self._thread_lock:
            cached = self._memory.get(key)
            if cached is None:
                cached = self._load_persisted(tenant_id, body_key)
                if cached is not None:
                    self._memory[key] = cached
            if (
                cached is not None
                and not self._expired(cached, datetime.now(UTC))
                and (not triggered_categories or self.cache_covers_triggered(cached, triggered_categories))
            ):
                return cached, None, None
            inflight = self._inflight.get(key)
            if inflight is None:
                inflight = _Inflight(event=ReviewCompletion(), upstream_request_id=uuid.uuid4())
                self._inflight[key] = inflight
                return None, inflight.upstream_request_id, None
            return None, None, inflight.event

    async def wait_for_peer(self, event: asyncio.Event, *, timeout: float) -> bool:
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def finish_upstream(
        self, tenant_id: uuid.UUID, body_key: str, owner: uuid.UUID, *, rules_only_reason: str | None = None,
    ) -> None:
        key = self._bucket_key(tenant_id, body_key)
        with self._thread_lock:
            inflight = self._inflight.get(key)
            if inflight is None or inflight.upstream_request_id != owner:
                return
            del self._inflight[key]
        inflight.event.rules_only_reason = rules_only_reason
        inflight.event.set()

    def store_model_response(
        self,
        *,
        tenant_id: uuid.UUID,
        body_key: str,
        upstream_request_id: uuid.UUID,
        response: AiServiceReviewResponse,
        policy_version: str,
        heuristic_version: str,
        prompt_version: str,
        model_config_version: str,
        consult_summary=None,
        consult_failed: bool = False,
        now: datetime | None = None,
    ) -> StoredContentReview:
        stamp = now or datetime.now(UTC)
        findings = list(response.result.findings) if response.result is not None else []
        row = StoredContentReview(
            request_id=response.request_id,
            upstream_request_id=upstream_request_id,
            body_key=body_key,
            findings=findings,
            consult_summary=consult_summary,
            consult_failed=consult_failed,
            status=response.status,
            reason=None,  # Upstream diagnostics may contain request content.
            expires_at=stamp + self.reuse_window,
            policy_version=policy_version,
            heuristic_version=heuristic_version,
            prompt_version=prompt_version,
            model_config_version=model_config_version,
        )
        self.put(tenant_id, row)
        return row

    @staticmethod
    def cache_covers_triggered(stored: StoredContentReview, triggered_categories: set[str]) -> bool:
        if stored.status in {'refused', 'unavailable'}:
            return not stored.findings
        if stored.status != 'decided' or not stored.findings or not triggered_categories:
            return False
        covered = {finding.category for finding in stored.findings}
        return triggered_categories.issubset(covered)

    def findings_for_replay(
        self,
        *,
        tenant_id: uuid.UUID,
        body_key: str,
        triggered_categories: set[str],
        stored: StoredContentReview,
    ) -> list[ReviewFinding]:
        if not self.cache_covers_triggered(stored, triggered_categories):
            return []
        return [finding for finding in stored.findings if finding.category in triggered_categories]