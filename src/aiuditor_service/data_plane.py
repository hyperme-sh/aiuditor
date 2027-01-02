"""Internal persistence port behind AIuditor's HTTP resources."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from controlplane_db.session import normalize_database_url
from controlplane_tenancy.db_session import configure_session_maker
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine


class RequestStore:
    """Share one owner engine across request-scoped aggregate repositories."""

    def configure_requests(self, url: str) -> AsyncEngine:
        engine = create_async_engine(normalize_database_url(url))
        configure_session_maker(async_sessionmaker(engine, expire_on_commit=False, autoflush=False))
        return engine


@runtime_checkable
class AiuditorStore(Protocol):
    def configure_requests(self, url: str) -> AsyncEngine:
        raise NotImplementedError

    def accept_lab_report(self, report, now):
        raise NotImplementedError

    def consume_approval(self, tenant_id: uuid.UUID, approval_id: uuid.UUID, now: datetime) -> bool:
        raise NotImplementedError

    def hydrate(self, stores: Any) -> None:
        raise NotImplementedError

    def upsert(self, table: str, tenant_id: uuid.UUID, key: object, payload: dict[str, Any]) -> None:
        raise NotImplementedError

    def create_envelope(self, payload: dict[str, Any]) -> bool:
        raise NotImplementedError

    def candidate_scope(self):
        raise NotImplementedError

    def program_bootstrap_scope(self, tenant_id: uuid.UUID):
        raise NotImplementedError

    def checkout_contract_scope(self, tenant_id: uuid.UUID, lease_id: uuid.UUID, contract_id: uuid.UUID | None):
        raise NotImplementedError

    def delete(self, table: str, tenant_id: uuid.UUID, key: object) -> None:
        raise NotImplementedError

    def snapshot(self) -> dict[str, Any]:
        raise NotImplementedError

    def load_rows(self, table: str, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]:
        raise NotImplementedError

    def get_content_review(self, tenant_id: uuid.UUID, cache_key: str) -> dict[str, Any] | None:
        """Return cached content review metadata for ``cache_key``, or ``None`` if missing."""
        raise NotImplementedError

    def upsert_content_review(
        self,
        tenant_id: uuid.UUID,
        cache_key: str,
        request_id: uuid.UUID,
        expires_at: object,
        record: dict[str, Any],
    ) -> None:
        """Store or replace cached content review metadata for ``cache_key``."""
        raise NotImplementedError

    def replace_parent_snapshot(self, tenant_id, parent_id, exported_at, snapshot_sha256, rows):
        raise NotImplementedError

    def save_refusals(self, tenant_id: uuid.UUID, rows: list) -> None:
        raise NotImplementedError

    def active_content_keys(self, tenant_id: uuid.UUID, keys: set[str]) -> set[str]:
        raise NotImplementedError

    def purge_expired_content_reviews(
        self, tenant_id: uuid.UUID, *, session=None, limit: int = 32,
    ) -> None:
        raise NotImplementedError
