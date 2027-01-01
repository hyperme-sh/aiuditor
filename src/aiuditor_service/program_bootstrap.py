"""Provision documented marketplace suite membership, never certification evidence."""
from __future__ import annotations

import asyncio
import logging
import os
import uuid

from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID
from aiuditor_service.domain.models import SuiteMemberCreate
from aiuditor_service.program import CORE_SUITE_SEED, _put_suite_member
from aiuditor_service.role import AiuditorRole
from aiuditor_service.store import SuiteStore

logger = logging.getLogger(__name__)


HALO_TEST_SUITE = tuple(
    (hardware, "native-llama-3.1-8b-q4-" + hardware, "pack-v1")
    for hardware in ("amd-ryzen-ai-max-395", "amd-ryzen-ai-max-495")
)


def bootstrap_core_suite(store: SuiteStore, tenant_id: uuid.UUID, members=CORE_SUITE_SEED) -> int:
    """Fill empty default classes; retain an operator's entire existing suite."""
    count = 0
    with store.persist.program_bootstrap_scope(tenant_id):
        for class_id, catalog_id, pack_id in members:
            if store.list_for(tenant_id, class_id=class_id):
                continue
            # The outer scope already owns this tenant lock/transaction.
            _put_suite_member(store, tenant_id, SuiteMemberCreate(
                class_id=class_id, catalog_id=catalog_id, pack_id=pack_id,
            ))
            count += 1
    return count


async def run_program_bootstrap(app, *, stop: asyncio.Event, retry_s: float = 5) -> None:
    """Retry tenant creation races without withholding the service's read APIs."""
    role = app.state.aiuditor_role
    if role is AiuditorRole.OPERATOR and os.getenv("HYPERMESH_DEPLOYMENT_TIER") == "test":
        # This private TEST fixture does not change public core or Jetson programs.
        args = (HALO_TEST_SUITE,)
    elif role is AiuditorRole.GLOBAL and os.getenv("AIUDITOR_BOOTSTRAP_CORE_SUITE", "").lower() == "true":
        args = ()
    else:
        return
    while not stop.is_set():
        try:
            count = await asyncio.to_thread(
                bootstrap_core_suite, SuiteStore(persist=app.state.suite_store.persist),
                MARKETPLACE_TENANT_ID, *args,
            )
            logger.info("core suite initialized tenant=%s created=%s",
                        MARKETPLACE_TENANT_ID, *args, count)
            return
        except Exception as exc:
            # DB errors can include connection details; report only the type.
            logger.warning("core suite initialization pending tenant=%s error=%s",
                           MARKETPLACE_TENANT_ID, *args, type(exc).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=retry_s)
        except TimeoutError:
            continue
