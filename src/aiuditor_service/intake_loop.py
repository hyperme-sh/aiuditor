"""Daily metadata crawl loop. Control-plane only — not a pull on every host."""

from __future__ import annotations

import asyncio
import logging
import os
import threading

from aiuditor_service.crawl import (
    HuggingFaceMetadataSource,
    StaticMetadataSource,
    default_seed_repos,
)
from aiuditor_service.intake import resolve_crawl_every_s, resolve_crawl_tenant, run_intake
from aiuditor_service.domain.models import SUSTAINED_MEASUREMENT_PROTOCOL
from aiuditor_service.hypermesh import ClosedPlaneHop, HostLookupUnavailable, HttpPlaneHop
from aiuditor_service.role import AiuditorRole

logger = logging.getLogger(__name__)

_MAX_LOGGED_ERRORS = 10


def _log_crawl_errors(errors: tuple[str, ...]) -> None:
    """Warning log of crawl failures. Bounded. No headers or tokens."""

    if not errors:
        return
    shown = list(errors[:_MAX_LOGGED_ERRORS])
    rest = len(errors) - len(shown)
    logger.warning(
        "aiuditor crawl errors count=%s rest=%s errors=%s",
        len(errors),
        rest,
        shown,
    )


def _repos_from_env() -> tuple[str, ...]:
    raw = (os.environ.get("AIUDITOR_CRAWL_REPOS") or "").strip()
    if not raw:
        return default_seed_repos()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


async def _join_worker(worker):
    """Join a thread task through repeated cancellation; report cancellation later."""
    cancelled = None
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError as exc:
            cancelled = exc
        except Exception:
            break
    return cancelled


async def _run_worker(function, *args):
    worker = asyncio.create_task(asyncio.to_thread(function, *args))
    cancelled = await _join_worker(worker)
    if cancelled is not None:
        if not worker.cancelled() and worker.exception() is not None:
            logger.warning("aiuditor crawl worker failed during shutdown")
        raise cancelled
    return worker.result()


async def queue_missing_sustained_baselines(tenant_id, suites, envelopes, plane):
    """Ask Plane for one non-preemptive qualification per missing core reference."""
    queued = 0
    failures = 0
    ready = {
        (row.class_id, row.catalog_id)
        for row in envelopes.list_for(tenant_id, measurement_protocol=SUSTAINED_MEASUREMENT_PROTOCOL)
        if row.measurement_verified and row.fit
    }
    for member in suites.list_for(tenant_id):
        if (member.class_id, member.catalog_id) in ready:
            continue
        try:
            job_id = await plane.queue_sustained_lab_soak(
                tenant_id, class_id=member.class_id, catalog_id=member.catalog_id,
            )
        except HostLookupUnavailable:
            failures += 1
        else:
            queued += job_id is not None
    return queued, failures


async def _crawl(app, tenant_id, *, candidate_scope=None):
    plane = getattr(app.state, "plane_hop", None)
    lab_hop = None if isinstance(plane, ClosedPlaneHop) else plane
    benchmark_failures = 0
    if isinstance(plane, HttpPlaneHop):
        queued, benchmark_failures = await queue_missing_sustained_baselines(
            tenant_id, app.state.suite_store, app.state.envelope_store, plane,
        )
        if queued or benchmark_failures:
            logger.info("aiuditor sustained lab benchmarks queued=%s failed=%s", queued, benchmark_failures)
    source_name = (os.environ.get("AIUDITOR_CRAWL_SOURCE") or "hf").strip().lower()
    if source_name == "static":
        source = StaticMetadataSource([])
    else:
        source = HuggingFaceMetadataSource(_repos_from_env())
    report = await run_intake(
        tenant_id=tenant_id,
        source=source,
        candidates=app.state.candidate_store,
        envelopes=app.state.envelope_store,
        lab_hop=lab_hop,
        candidate_scope=candidate_scope,
    )
    logger.info(
        "aiuditor crawl tenant=%s crawled=%s queued=%s dropped=%s skipped=%s",
        tenant_id,
        report.crawled,
        report.queued,
        report.dropped_no_fit,
        report.skipped_fresh,
    )
    _log_crawl_errors(report.errors)
    return len(report.errors) + benchmark_failures


def _renew_until_done(lease, done):
    from aiuditor_service.crawl_schedule import LEASE_DURATION

    while not done.wait(LEASE_DURATION.total_seconds() / 4):
        lease.renew()


async def _run_claimed_crawl(app, tenant_id, lease):
    if not hasattr(lease, "renew"):
        return await _crawl(app, tenant_id)
    done = threading.Event()
    async with asyncio.TaskGroup() as workers:
        workers.create_task(_run_worker(_renew_until_done, lease, done))
        try:
            errors = await _crawl(app, tenant_id, candidate_scope=lease.candidate_scope)
        finally:
            done.set()
    return errors


async def run_crawl_loop(app, *, stop: asyncio.Event, sleep=asyncio.sleep) -> None:
    """Re-crawl daily on the global or operator writer. Witness returns immediately.

    The tenant is AIUDITOR_CRAWL_TENANT_ID, or the marketplace tenant the
    hypermesh seed already uses when that variable is unset.
    """

    role = getattr(app.state, "aiuditor_role", None)
    tenant_id = resolve_crawl_tenant()
    if role is AiuditorRole.WITNESS or tenant_id is None:
        return
    from aiuditor_service.crawl_schedule import resolve_crawl_schedule

    schedule = getattr(app.state, "crawl_schedule", None)
    if schedule is None:
        schedule = resolve_crawl_schedule(getattr(app.state, "aiuditor_persist", None))
        app.state.crawl_schedule = schedule
    every = resolve_crawl_every_s()
    while not stop.is_set():
        lease = None
        try:
            acquiring = asyncio.create_task(asyncio.to_thread(schedule.claim_due, tenant_id, every))
            cancelled = await _join_worker(acquiring)
            try:
                decision = acquiring.result()
            except Exception:
                if cancelled is not None:
                    raise cancelled
                raise
            if cancelled is not None:
                # A thread cannot be canceled. Join it and release any claim
                # before propagating shutdown, including repeated cancellation.
                if decision.lease is not None:
                    try:
                        await _run_worker(decision.lease.close)
                    except asyncio.CancelledError:
                        pass  # The close worker has finished; preserve the first cancellation.
                    except Exception:
                        logger.warning("aiuditor crawl acquisition cleanup failed")
                raise cancelled
            if decision.lease is None:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=decision.wait_s)
                except TimeoutError:
                    pass
                continue
            lease = decision.lease
            errors = await _run_claimed_crawl(app, tenant_id, lease)
            await _run_worker(lease.finish, errors)
        except Exception as exc:  # noqa: BLE001
            logger.warning("aiuditor crawl failed: %s", exc)
            if lease is not None:
                try:
                    await _run_worker(lease.finish, 1)
                except Exception:
                    logger.warning("aiuditor crawl completion could not be recorded")
        finally:
            if lease is not None:
                try:
                    await _run_worker(lease.close)
                except Exception:
                    logger.warning("aiuditor crawl cleanup failed; retrying after interval")
        try:
            await asyncio.wait_for(stop.wait(), timeout=every)
            break
        except TimeoutError:
            continue
        except Exception:
            await sleep(every)
