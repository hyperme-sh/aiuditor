"""AIuditor persist session. A bounce must not lose grant rows.

SQLAlchemy + Alembic + tenant_id + RLS live in controlplane-db (0025 + 0029).
Tests use MemoryPersistSession so they run without Postgres. Production hydrates
from SQL when DATABASE_URL is a real server. Prompt bodies, signed tickets, and
sibling TURN/oracle/payment rows stay off these tables.
"""

from __future__ import annotations

import logging
import os
import uuid
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from datetime import datetime
from typing import Any, Protocol

from aiuditor_service.domain.models import (
    Admission,
    Approval,
    ApprovalPolicy,
    CatalogService,
    ClassEnvelope,
    Connection,
    Contract,
    ContractViolation,
    CrawlCandidate,
    SuiteMember,
)

logger = logging.getLogger(__name__)

PERSIST_UNAVAILABLE = "AIuditor persist requires a real DATABASE_URL"

# Task-local session so one candidate's writes share a transaction without
# leaking into another request that awaits on the same process.
_SCOPE: ContextVar[Any] = ContextVar("aiuditor_persist_scope", default=None)


class PersistUnavailable(RuntimeError):
    """Compose/VM must have a reachable DATABASE_URL. Tests set enable_sql=False."""

TABLES = (
    "connections",
    "approvals",
    "policies",
    "contracts",
    "violations",
    "catalog",
    "envelopes",
    "sustained_envelopes",
    "suite_members",
    "admissions",
    "candidates",
)

_DOMAIN = {
    "connections": Connection,
    "approvals": Approval,
    "policies": ApprovalPolicy,
    "contracts": Contract,
    "violations": ContractViolation,
    "catalog": CatalogService,
    "envelopes": ClassEnvelope,
    "sustained_envelopes": ClassEnvelope,
    "suite_members": SuiteMember,
    "admissions": Admission,
    "candidates": CrawlCandidate,
}

_BANNED = ("credential", "prompt", "ticket", "messages", "hmac")

_ALLOWED = {
    "connections": {
        "pending_auditor_grant",
        "control_plane_id",
        "id",
        "tenant_id",
        "kind",
        "purpose",
        "device_id",
        "endpoint",
        "credential_ref",
        "lease_id",
        "status",
        "created_at",
    },
    "approvals": {
        "id",
        "tenant_id",
        "lease_id",
        "connection_id",
        "purpose",
        "who",
        "why",
        "prompt_class",
        "status",
        "decision",
        "resolved_by",
        "created_at",
        "expires_at",
        "resolved_at",
        "consumed_at",
    },
    "policies": {
        "routing_policy",
        "id",
        "tenant_id",
        "purpose",
        "prompt_class",
        "connection_id",
        "disposition",
        "created_at",
    },
    "contracts": {
        "accounting_backend", "accounting_ref", "accounting_commit_id", "accounting_commit_hash",
        "id",
        "tenant_id",
        "parties",
        "meters",
        "rail",
        "until",
        "dispute_tip",
        "connection_id",
        "lease_id",
        "status",
        "signed_by",
        "created_at",
        "signed_at",
    },
    "violations": {
        "enforcement_completed_at", "enforcement_attempts",
        "id",
        "tenant_id",
        "contract_id",
        "lease_id",
        "kind",
        "action",
        "reason",
        "created_at",
    },
    "catalog": {
        "id",
        "tenant_id",
        "title",
        "backend",
        "class_id",
        "catalog_id",
        "connection_id",
        "meters",
        "created_at",
    },
    "envelopes": {
        "id",
        "tenant_id",
        "class_id",
        "catalog_id",
        "file_hash",
        "quant",
        "runtime",
        "context",
        "fit",
        "decode_tok_s",
        "thermal_c",
        "created_at",
        "updated_at",
        "lab_job_id", "lab_device_id", "lab_origin", "binding_sha256", "report_sha256", "measured_at",
    },
    "suite_members": {
        "revision",
        "id",
        "tenant_id",
        "class_id",
        "catalog_id",
        "pack_id",
        "created_at",
    },
    "admissions": {
        "lab_assignment",
        "sandbox_report_sha256",
        "id",
        "tenant_id",
        "file_hash",
        "format",
        "quant",
        "license",
        "intended_class",
        "credential_ref",
        "status",
        "verdict",
        "reason",
        "resolved_by",
        "size_bytes",
        "sandbox_soak_ok",
        "sandbox_egress_ok",
        "sandbox_egress_reason",
        "created_at",
        "resolved_at",
    },
    "candidates": {
        "id",
        "tenant_id",
        "repo",
        "revision",
        "file_name",
        "size_bytes",
        "license",
        "quant",
        "file_hash",
        "publisher",
        "catalog_id",
        "class_id",
        "status",
        "soak_job_id",
        "created_at",
        "updated_at",
    },
}
_ALLOWED["sustained_envelopes"] = _ALLOWED["envelopes"] | {"measurement_protocol", "measurement"}


def _parse_uuid(value: object) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def _plain(value: object) -> object:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="python")
    if isinstance(value, list):
        return [_plain(item) for item in value]
    enum_value = getattr(value, "value", None)
    if enum_value is not None and not isinstance(value, (str, uuid.UUID, datetime)):
        return enum_value
    return value


def dump_for_persist(obj: Any) -> dict[str, Any]:
    data = obj.dump_for_storage() if isinstance(obj, ClassEnvelope) else obj.model_dump()
    if isinstance(obj, Connection):
        data["pending_auditor_grant"] = obj.pending_auditor_grant
    for banned in _BANNED:
        data.pop(banned, None)
    return data


def row_from_payload(table: str, payload: dict[str, Any]) -> Any:
    return _DOMAIN[table].model_validate(payload)


def sql_row(table: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = dict(payload)
    for banned in _BANNED:
        data.pop(banned, None)
    if table == "contracts":
        data["parties"] = _plain(data.get("parties") or [])
        data["meters"] = list(data.get("meters") or [])
    if table == "policies" and data.get("routing_policy") is not None:
        data["routing_policy"] = _plain(data["routing_policy"])
    if table == "catalog":
        data["meters"] = list(data.get("meters") or [])
    for key in (
        "kind",
        "purpose",
        "status",
        "why",
        "decision",
        "disposition",
        "rail",
        "backend",
        "action",
        "verdict",
        "format",
    ):
        if key in data and data[key] is not None:
            data[key] = _plain(data[key])
    allowed = _ALLOWED[table]
    return {key: data[key] for key in allowed if key in data}


class PersistSession(Protocol):
    def accept_lab_report(self, report, now): ...

    def consume_approval(self, tenant_id: uuid.UUID, approval_id: uuid.UUID, now: datetime) -> bool: ...

    def hydrate(self, stores: Any) -> None: ...

    def upsert(self, table: str, tenant_id: uuid.UUID, key: object, payload: dict[str, Any]) -> None: ...

    def create_envelope(self, payload: dict[str, Any]) -> bool: ...

    def candidate_scope(self): ...

    def program_bootstrap_scope(self, tenant_id: uuid.UUID): ...

    def checkout_contract_scope(self, tenant_id: uuid.UUID, lease_id: uuid.UUID, contract_id: uuid.UUID | None): ...

    def delete(self, table: str, tenant_id: uuid.UUID, key: object) -> None: ...

    def snapshot(self) -> dict[str, Any]: ...

    def load_rows(self, table: str, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]: ...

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

    def replace_parent_snapshot(self, tenant_id, parent_id, exported_at, snapshot_sha256, rows): ...


class MemoryPersistSession:
    """In-process row store. A new store on the same session reloads rows."""

    @property
    def rows(self):
        from aiuditor_service.atomic_events import memory_rows
        return memory_rows(self, self._rows)

    @rows.setter
    def rows(self, value):
        self._rows = value

    def accept_lab_report(self, report, now):
        from aiuditor_service.lab_reporting import persist_report
        return persist_report(self, report, now)

    def __init__(self, rows: dict[str, dict[str, dict[str, Any]]] | None = None) -> None:
        from threading import Lock, RLock
        self._parent_lock = RLock()
        self._parent_snapshots = {}
        self._approval_lock = Lock()
        self._lab_report_lock = Lock()
        self.rows: dict[str, dict[str, dict[str, Any]]] = rows or {table: {} for table in TABLES}
        self._content_reviews: dict[tuple[str, str], dict[str, Any]] = {}

    def save_refusals(self, tenant_id, rows, overflow, limit):
        from datetime import UTC

        self.purge_expired_content_reviews(tenant_id)
        now = datetime.now(UTC)
        with self._parent_lock:
            active = {key for (tenant, key), record in self._content_reviews.items()
                      if tenant == str(tenant_id) and record.get('policy_version') == 'refusal'
                      and record['expires_at'] > now}
            if len(active | {row.body_key for row in rows}) > limit:
                rows = [overflow]
            for row in rows:
                self._content_reviews[(str(tenant_id), row.body_key)] = row.model_dump()

    def active_content_keys(self, tenant_id: uuid.UUID, keys: set[str]) -> set[str]:
        from datetime import UTC, datetime

        now = datetime.now(UTC)
        with self._parent_lock:
            return {key for key in keys if (row := self._content_reviews.get((str(tenant_id), key)))
                    and row['expires_at'] > now}

    def get_content_review(self, tenant_id: uuid.UUID, cache_key: str) -> dict[str, Any] | None:
        from datetime import UTC, datetime

        self.purge_expired_content_reviews(tenant_id)
        with self._parent_lock:
            row = self._content_reviews.get((str(tenant_id), cache_key))
            if row is None:
                return None
            expires = row['expires_at']
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            if expires <= datetime.now(UTC):
                return None
            return row

    def purge_expired_content_reviews(
        self,
        tenant_id: uuid.UUID,
        *,
        session=None,
        limit: int = 32,
    ) -> None:
        from datetime import UTC, datetime

        _ = session
        now = datetime.now(UTC)
        bounded = max(1, min(limit, 256))
        with self._parent_lock:
            expired_keys = [
                key
                for key, row in self._content_reviews.items()
                if key[0] == str(tenant_id) and row['expires_at'] <= now
            ][:bounded]
            for key in expired_keys:
                self._content_reviews.pop(key, None)

    def upsert_content_review(
        self,
        tenant_id: uuid.UUID,
        cache_key: str,
        request_id: uuid.UUID,
        expires_at: object,
        record: dict[str, Any],
    ) -> None:
        from datetime import UTC, datetime

        self.purge_expired_content_reviews(tenant_id)
        expiry = expires_at
        if not isinstance(expiry, datetime):
            expiry = datetime.fromisoformat(str(expiry).replace('Z', '+00:00'))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=UTC)
        payload = dict(record)
        payload.pop('expires_at', None)
        with self._parent_lock:
            self._content_reviews[(str(tenant_id), cache_key)] = {
                **payload,
                'request_id': str(request_id),
                'expires_at': expiry,
            }

    def consume_approval(self, tenant_id, approval_id, now):
        from datetime import UTC
        with self._approval_lock:
            row = self.rows.get("approvals", {}).get(str(tenant_id), {}).get(str(approval_id))
            if row is None:
                return False
            approval = row_from_payload("approvals", row)
            expiry = approval.expires_at.replace(tzinfo=UTC) if approval.expires_at.tzinfo is None else approval.expires_at
            if (approval.status != "allowed" or approval.decision != "allow_once"
                    or approval.consumed_at is not None or expiry <= now):
                return False
            self.upsert("approvals", tenant_id, approval_id,
                        dump_for_persist(approval.model_copy(update={"consumed_at": now})))
            return True

    def snapshot(self) -> dict[str, Any]:
        with self._parent_lock:
            return {
                table: {tid: dict(items) for tid, items in by_tenant.items()}
                for table, by_tenant in self.rows.items()
            }

    def upsert(self, table: str, tenant_id: uuid.UUID, key: object, payload: dict[str, Any]) -> None:
        with self._parent_lock:
            bucket = self.rows.setdefault(table, {}).setdefault(str(tenant_id), {})
            body = dict(payload)
            for banned in _BANNED:
                body.pop(banned, None)
            bucket[str(key)] = body

    def create_envelope(self, payload: dict[str, Any]) -> bool:
        with self._parent_lock:
            # Memory mode is used within the synchronous service event-loop path.
            tenant = str(payload["tenant_id"])
            bucket = self.rows.setdefault("envelopes", {}).setdefault(tenant, {})
            if any(row["class_id"] == payload["class_id"] and row["catalog_id"] == payload["catalog_id"]
                   for row in bucket.values()):
                return False
            bucket[str(payload["id"])] = dict(payload)
            return True

    @contextmanager
    def candidate_scope(self):
        """In-memory writes have no SQL transaction. The crawl still isolates errors."""

        yield

    @contextmanager
    def checkout_contract_scope(self, tenant_id, lease_id, contract_id):
        # Memory mode is the synchronous event-loop test stand-in.
        import copy
        previous = copy.deepcopy(self.rows.get("contracts", {}))
        try:
            yield
        except Exception:
            self.rows["contracts"] = previous
            raise

    @contextmanager
    def program_bootstrap_scope(self, tenant_id: uuid.UUID):
        yield

    def delete(self, table: str, tenant_id: uuid.UUID, key: object) -> None:
        with self._parent_lock:
            bucket = self.rows.setdefault(table, {}).setdefault(str(tenant_id), {})
            bucket.pop(str(key), None)

    def hydrate(self, stores: Any) -> None:
        apply_snapshot(stores, self.rows)

    def load_rows(self, table: str, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]:
        with self._parent_lock:
            bucket = self.rows.get(table, {}).get(str(tenant_id), {})
            return {key: dict(payload) for key, payload in bucket.items()}

    def replace_parent_snapshot(self, tenant_id, parent_id, exported_at, snapshot_sha256, rows):
        import copy
        from aiuditor_service.parent_state import SnapshotConflict, replay_receipt
        key = (str(tenant_id), parent_id)
        with self._parent_lock:
            previous = self._parent_snapshots.get(key)
            if replay_receipt(previous, exported_at, snapshot_sha256):
                return
            owned = copy.deepcopy(previous['owned_rows']) if previous else {}
            staged = copy.deepcopy(self.rows)
            for table, payloads in rows.items():
                bucket = staged.setdefault(table, {}).setdefault(str(tenant_id), {})
                old_ids = set(owned.get(table, []))
                new_ids = {str(row['id']) for row in payloads}
                other_ids = {rid for source, receipt in self._parent_snapshots.items()
                             if source[0] == key[0] and source != key
                             for rid in receipt['owned_rows'].get(table, [])}
                if (old_ids | new_ids).intersection(other_ids):
                    raise SnapshotConflict('Snapshot row identity belongs to another parent')
                if (new_ids - old_ids).intersection(bucket):
                    raise SnapshotConflict('Parent snapshot conflicts with locally owned rows')
                for rid in old_ids - new_ids:
                    bucket.pop(rid, None)
                for row in payloads:
                    bucket[str(row['id'])] = copy.deepcopy(row)
                owned[table] = sorted(new_ids)
            self.rows = staged
            self._parent_snapshots[key] = dict(exported_at=exported_at,
                snapshot_sha256=snapshot_sha256, owned_rows=owned)


def apply_snapshot(stores: Any, rows: dict[str, Any]) -> None:
    mapping = (
        ("connections", "connection_store"),
        ("approvals", "approval_store"),
        ("policies", "policy_store"),
        ("contracts", "contract_store"),
        ("violations", "violation_store"),
        ("catalog", "catalog_store"),
        ("envelopes", "envelope_store"),
        ("sustained_envelopes", "envelope_store"),
        ("suite_members", "suite_store"),
        ("admissions", "admission_store"),
        ("candidates", "candidate_store"),
    )
    for table, attr in mapping:
        store = getattr(stores, attr, None)
        if store is None:
            continue
        store._hydrating = True
        try:
            for _tid, items in rows.get(table, {}).items():
                for payload in items.values():
                    store.put(row_from_payload(table, payload))
        finally:
            store._hydrating = False


def _sql_models():
    from aiuditor_service.models import (
        AiuditorAdmission,
        AiuditorApproval,
        AiuditorCatalog,
        AiuditorCandidate,
        AiuditorConnection,
        AiuditorContract,
        AiuditorEnvelope,
        AiuditorSustainedEnvelope,
        AiuditorPolicy,
        AiuditorSuiteMember,
        AiuditorViolation,
    )

    return {
        "connections": AiuditorConnection,
        "approvals": AiuditorApproval,
        "policies": AiuditorPolicy,
        "contracts": AiuditorContract,
        "violations": AiuditorViolation,
        "catalog": AiuditorCatalog,
        "envelopes": AiuditorEnvelope,
        "sustained_envelopes": AiuditorSustainedEnvelope,
        "suite_members": AiuditorSuiteMember,
        "admissions": AiuditorAdmission,
        "candidates": AiuditorCandidate,
    }


def _sql_hydrate_tenant_gucs(session) -> list[str]:
    from controlplane_tenancy.tenant_registry import tenant_ids_sync

    # Every persisted owner row is tenant-bound. An empty GUC is not a global
    # scope and cannot safely be cast by the frozen UUID RLS policies.
    # Registry failures must abort hydration before replacing cached stores.
    return list(dict.fromkeys(str(tenant_id) for tenant_id in tenant_ids_sync(session)))


class SqlPersistSession:
    """Write-through SQLAlchemy persist. Sets RLS GUC per tenant on each write."""

    @contextmanager
    def write_session(self):
        scoped = _SCOPE.get()
        if scoped is not None:
            with scoped.begin_nested():
                yield scoped
        else:
            with self._session_factory() as session, session.begin():
                yield session

    def accept_lab_report(self, report, now):
        from aiuditor_service.lab_reporting import persist_report
        return persist_report(self, report, now)

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    @classmethod
    def from_url(cls, url: str) -> SqlPersistSession:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        sync = url.replace("postgresql+asyncpg://", "postgresql+psycopg://")
        if sync.startswith("postgresql://") and "+" not in sync.split("://", 1)[0]:
            sync = "postgresql+psycopg://" + sync.split("postgresql://", 1)[1]
        from aiuditor_service.database_pool import client_limits
        engine = create_engine(sync, **client_limits(4))
        return cls(sessionmaker(engine, expire_on_commit=False))

    def create_envelope(self, payload: dict[str, Any]) -> bool:
        """Unique-key insertion is atomic across all writers and replicas."""
        from sqlalchemy import text
        from sqlalchemy.dialects.postgresql import insert
        model = _sql_models()["envelopes"]
        with self.write_session() as session:
            session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                            {"tid": str(payload["tenant_id"])})
            inserted = session.execute(insert(model).values(**sql_row("envelopes", payload))
                .on_conflict_do_nothing(constraint="uq_aiuditor_envelope_class_catalog")
                .returning(model.id)).scalar_one_or_none()
            return inserted is not None

    def ping(self) -> None:
        from sqlalchemy import text

        with self._session_factory() as session:
            session.execute(text("SELECT 1"))

    def snapshot(self) -> dict[str, Any]:
        memory = MemoryPersistSession()
        self._copy_sql_into(memory)
        return memory.snapshot()

    def hydrate(self, stores: Any) -> None:
        memory = MemoryPersistSession()
        self._copy_sql_into(memory)
        memory.hydrate(stores)

    def _copy_sql_into(self, memory: MemoryPersistSession) -> None:
        from sqlalchemy import select, text

        models = _sql_models()
        with self._session_factory() as session:
            for tenant_guc in _sql_hydrate_tenant_gucs(session):
                session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": tenant_guc},
                )
                for table, model in models.items():
                    rows = session.execute(select(model)).scalars().all()
                    for row in rows:
                        payload = {c.key: getattr(row, c.key) for c in row.__table__.columns}
                        memory.upsert(table, row.tenant_id, row.id, payload)

    @contextmanager
    def candidate_scope(self, *, connection=None):
        """One transaction per crawl candidate. Each upsert is a savepoint.

        Do not share this session across tasks. The context var is task-local.
        A failed savepoint rolls back that write; the caller rolls the
        candidate back and the next candidate opens a new transaction.
        """

        if _SCOPE.get() is not None:
            yield
            return
        session = self._session_factory(bind=connection) if connection is not None else self._session_factory()
        with session:
            token = _SCOPE.set(session)
            try:
                yield
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                _SCOPE.reset(token)

    @contextmanager
    def program_bootstrap_scope(self, tenant_id: uuid.UUID):
        """Serialize default program initialization across writer replicas."""
        from sqlalchemy import text

        with self.candidate_scope():
            session = _SCOPE.get()
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"aiuditor-core-suite:{tenant_id}"},
            )
            yield

    @contextmanager
    def checkout_contract_scope(self, tenant_id, lease_id, contract_id):
        """Owner transaction serializes lease replay and named-contract binding."""
        from sqlalchemy import text
        keys = [f"aiuditor-checkout-lease:{tenant_id}:{lease_id}"]
        if contract_id is not None:
            keys.append(f"aiuditor-checkout-contract:{tenant_id}:{contract_id}")
        with (self.candidate_scope() if _SCOPE.get() is None else nullcontext()):
            session = _SCOPE.get()
            for key in sorted(keys):
                session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": key})
            yield

    def _apply(
        self,
        session,
        model,
        tenant_id: uuid.UUID,
        row_data: dict[str, Any],
        *,
        savepoint: bool,
    ) -> None:
        from contextlib import nullcontext

        from sqlalchemy import text

        # Inside a candidate transaction each write is a savepoint, so one
        # bad upsert does not abort the session. A lone upsert is its own
        # transaction and does not need a nested one.
        ctx = session.begin_nested() if savepoint else nullcontext()
        with ctx:
            session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            _ = session.merge(model(**row_data))

    def consume_approval(self, tenant_id, approval_id, now):
        """One conditional database write grants at most one caller authority."""
        from sqlalchemy import update, text
        from sqlalchemy.exc import SQLAlchemyError
        model = _sql_models()["approvals"]
        try:
            with self.write_session() as session:
                session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_id)})
                result = session.execute(update(model).where(
                    model.tenant_id == tenant_id, model.id == approval_id,
                    model.status == "allowed", model.decision == "allow_once",
                    model.consumed_at.is_(None), model.expires_at > now,
                ).values(consumed_at=now))
                claimed = result.rowcount == 1
                return claimed
        except SQLAlchemyError as exc:
            raise PersistUnavailable("Approval consumption unavailable") from exc

    def upsert(self, table: str, tenant_id: uuid.UUID, key: object, payload: dict[str, Any]) -> None:
        model = _sql_models()[table]
        body = dict(payload)
        body.setdefault("tenant_id", tenant_id)
        body.setdefault("id", key)
        row_data = sql_row(table, body)
        scoped = _SCOPE.get()
        if scoped is not None:
            self._apply(scoped, model, tenant_id, row_data, savepoint=True)
            return
        with self._session_factory() as session:
            self._apply(session, model, tenant_id, row_data, savepoint=False)
            session.commit()

    def load_rows(self, table: str, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]:
        try:
            from sqlalchemy import select, text

            model = _sql_models()[table]
            memory = MemoryPersistSession()
            scoped = _SCOPE.get()
            if scoped is not None:
                scoped.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_id)})
                rows = scoped.execute(select(model).where(model.tenant_id == tenant_id)).scalars().all()
                for row in rows:
                    memory.upsert(table, row.tenant_id, row.id, {c.key: getattr(row, c.key) for c in row.__table__.columns})
                return memory.load_rows(table, tenant_id)
            with self._session_factory() as session:
                session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                rows = (
                    session.execute(select(model).where(model.tenant_id == tenant_id))
                    .scalars()
                    .all()
                )
                for row in rows:
                    payload = {c.key: getattr(row, c.key) for c in row.__table__.columns}
                    memory.upsert(table, row.tenant_id, row.id, payload)
            return memory.load_rows(table, tenant_id)
        except PersistUnavailable:
            raise
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def replace_parent_snapshot(self, tenant_id, parent_id, exported_at, snapshot_sha256, rows):
        import copy
        from sqlalchemy import delete, select, text
        from sqlalchemy.dialects.postgresql import insert
        from aiuditor_service.models import AiuditorParentSnapshot
        from aiuditor_service.parent_state import SnapshotConflict, replay_receipt
        try:
            with self._session_factory() as session, session.begin():
                session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"), {'tid': str(tenant_id)})
                # Serialize all parent sources for this tenant, including first
                # receipts. A missing receipt cannot itself provide a row lock.
                if not session.scalar(text('SELECT pg_try_advisory_xact_lock(hashtextextended(:key,0))'),
                                      {'key': f'aiuditor-parent-snapshot:{tenant_id}'}):
                    raise SnapshotConflict('Parent snapshot reconciliation in progress; retry')
                receipts = session.scalars(select(AiuditorParentSnapshot).where(
                    AiuditorParentSnapshot.tenant_id == tenant_id)).all()
                receipt = next((item for item in receipts if item.parent_id == parent_id), None)
                previous = None if receipt is None else dict(exported_at=receipt.exported_at,
                    snapshot_sha256=receipt.snapshot_sha256, owned_rows=receipt.owned_rows)
                if replay_receipt(previous, exported_at, snapshot_sha256):
                    return
                owned = copy.deepcopy(previous['owned_rows']) if previous else {}
                models = _sql_models()
                for table, payloads in rows.items():
                    model = models[table]
                    old_ids = set(owned.get(table, []))
                    new_ids = {str(row['id']) for row in payloads}
                    other_ids = {rid for item in receipts if item.parent_id != parent_id
                                 for rid in item.owned_rows.get(table, [])}
                    if (old_ids | new_ids).intersection(other_ids):
                        raise SnapshotConflict('Snapshot row identity belongs to another parent')
                    for row in payloads:
                        values = sql_row(table, row)
                        statement = insert(model).values(**values)
                        if str(row['id']) in old_ids:
                            statement = statement.on_conflict_do_update(index_elements=[model.id],
                                set_={k: v for k, v in values.items() if k not in {'id', 'tenant_id'}},
                                where=model.tenant_id == tenant_id)
                        else:
                            # Never adopt or overwrite an untracked local row,
                            # even if it is inserted after selection begins.
                            statement = statement.on_conflict_do_nothing(index_elements=[model.id])
                        if session.execute(statement.returning(model.id)).scalar_one_or_none() is None:
                            raise SnapshotConflict('Parent snapshot conflicts with locally owned rows')
                    removed = old_ids - new_ids
                    if removed:
                        session.execute(delete(model).where(model.tenant_id == tenant_id,
                            model.id.in_([uuid.UUID(rid) for rid in removed])))
                    owned[table] = sorted(new_ids)
                if receipt is None:
                    receipt = AiuditorParentSnapshot(tenant_id=tenant_id, parent_id=parent_id)
                    session.add(receipt)
                receipt.exported_at = exported_at
                receipt.snapshot_sha256 = snapshot_sha256
                receipt.owned_rows = owned
        except (SnapshotConflict, PersistUnavailable):
            raise
        except Exception as exc:
            raise PersistUnavailable('Parent snapshot persistence unavailable') from exc

    def _content_review_row(
        self,
        session,
        tenant_id: uuid.UUID,
        cache_key: str,
    ) -> dict[str, Any] | None:
        from datetime import UTC, datetime

        from sqlalchemy import text

        from aiuditor_service.models import AiuditorContentReview

        session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_id)},
        )
        row = session.get(AiuditorContentReview, (tenant_id, cache_key))
        if row is None:
            return None
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires <= datetime.now(UTC):
            return None
        record = dict(row.record)
        record.setdefault('body_key', cache_key)
        record['request_id'] = row.request_id
        record['upstream_request_id'] = row.request_id
        record['expires_at'] = expires
        return record

    def save_refusals(self, tenant_id, rows, overflow, limit):
        """One independent transaction on the worker thread, including expiry cleanup."""
        from sqlalchemy import func, select, text
        from sqlalchemy.dialects.postgresql import insert
        from aiuditor_service.models import AiuditorContentReview as Review

        try:
            with self._session_factory() as session, session.begin():
                session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                                {"tid": str(tenant_id)})
                session.execute(text("SET LOCAL statement_timeout = '500ms'"))
                # Serialize the budget check across workers, including when the
                # tenant has no marker rows yet. Release on commit or rollback.
                session.execute(text("SELECT pg_advisory_xact_lock(189, hashtext(:tenant))"),
                                {"tenant": str(tenant_id)})
                active = set(session.scalars(
                    select(Review.cache_key).where(
                        Review.tenant_id == tenant_id,
                        Review.record['policy_version'].astext == 'refusal',
                        Review.expires_at > func.statement_timestamp(),
                    ).limit(limit + 1)
                ))
                if len(active | {row.body_key for row in rows}) > limit:
                    rows = [overflow]
                stmt = insert(Review)
                stmt = stmt.on_conflict_do_update(
                    index_elements=[Review.tenant_id, Review.cache_key],
                    set_={'expires_at': stmt.excluded.expires_at},
                )
                session.execute(stmt.values([
                    dict(tenant_id=tenant_id, cache_key=row.body_key, request_id=row.request_id,
                         expires_at=row.expires_at, record=row.model_dump(mode='json', exclude={'expires_at'}))
                    for row in rows
                ]))
                self.purge_expired_content_reviews(tenant_id, session=session)
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def active_content_keys(self, tenant_id: uuid.UUID, keys: set[str]) -> set[str]:
        """Read bounded refusal markers together, without loading any review records."""
        from datetime import UTC, datetime
        from sqlalchemy import select, text
        from aiuditor_service.models import AiuditorContentReview as Review

        try:
            with self._session_factory() as session:
                session.execute(text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                                {"tid": str(tenant_id)})
                query = select(Review.cache_key).where(
                    Review.tenant_id == tenant_id, Review.cache_key.in_(keys),
                    Review.expires_at > datetime.now(UTC),
                )
                return set(session.scalars(query))
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def get_content_review(self, tenant_id: uuid.UUID, cache_key: str) -> dict[str, Any] | None:
        try:
            session = _SCOPE.get()
            if session is not None:
                return self._content_review_row(session, tenant_id, cache_key)
            with self._session_factory() as session:
                return self._content_review_row(session, tenant_id, cache_key)
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def upsert_content_review(
        self,
        tenant_id: uuid.UUID,
        cache_key: str,
        request_id: uuid.UUID,
        expires_at: object,
        record: dict[str, Any],
    ) -> None:
        from sqlalchemy import text
        from sqlalchemy.dialects.postgresql import insert

        from aiuditor_service.models import AiuditorContentReview

        values = {
            'tenant_id': tenant_id,
            'cache_key': cache_key,
            'request_id': request_id,
            'expires_at': expires_at,
            'record': record,
        }
        try:
            def write(sess) -> None:
                sess.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                stmt = insert(AiuditorContentReview).values(**values)
                stmt = stmt.on_conflict_do_update(
                    index_elements=[AiuditorContentReview.tenant_id, AiuditorContentReview.cache_key],
                    set_={
                        'request_id': stmt.excluded.request_id,
                        'expires_at': stmt.excluded.expires_at,
                        'record': stmt.excluded.record,
                    },
                )
                sess.execute(stmt)
                self.purge_expired_content_reviews(tenant_id, session=sess)

            with self.write_session() as scoped:
                write(scoped)
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def purge_expired_content_reviews(
        self,
        tenant_id: uuid.UUID,
        *,
        session=None,
        limit: int = 32,
    ) -> None:
        from datetime import UTC, datetime

        from sqlalchemy import text

        bounded = max(1, min(limit, 256))

        def purge(sess) -> None:
            sess.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            sess.execute(
                text(
                    """
                    DELETE FROM aiuditor_content_reviews
                    WHERE ctid IN (
                        SELECT ctid FROM aiuditor_content_reviews
                        WHERE expires_at < :now
                        LIMIT :limit
                    )
                    """
                ),
                {'now': datetime.now(UTC), 'limit': bounded},
            )

        if session is not None:
            purge(session)
            return
        try:
            with self.write_session() as scoped:
                purge(scoped)
        except Exception as exc:
            raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc

    def delete(self, table: str, tenant_id: uuid.UUID, key: object) -> None:
        from sqlalchemy import text

        model = _sql_models()[table]
        with self.write_session() as session:
            session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            row = session.get(model, _parse_uuid(key))
            if row is not None:
                session.delete(row)


def resolve_persist(
    enable_sql: bool,
    database_url: str | None = None,
    *,
    role: object | None = None,
) -> PersistSession:
    from aiuditor_service.package import witness_uses_memory_persist
    from aiuditor_service.role import AiuditorRole

    if not enable_sql:
        return MemoryPersistSession()
    if isinstance(role, AiuditorRole) and witness_uses_memory_persist(role, database_url):
        logger.info("aiuditor persist: MemoryPersistSession (witness copy)")
        return MemoryPersistSession()
    url = database_url if database_url is not None else os.environ.get("DATABASE_URL", "")
    if not url or "localhost:1" in url:
        raise PersistUnavailable(PERSIST_UNAVAILABLE)
    try:
        persist = SqlPersistSession.from_url(url)
        persist.ping()
    except PersistUnavailable:
        raise
    except Exception as exc:
        raise PersistUnavailable(PERSIST_UNAVAILABLE) from exc
    logger.info("aiuditor persist: SqlPersistSession")
    return persist
