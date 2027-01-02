from __future__ import annotations

import asyncio
import logging
import math
import socket
import uuid
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime

from dapr_ledger.ops.change_requests import SubjectChangeRequestService
from dapr_ledger.ops.diagnostics import FleetOverview
from dapr_ledger.ops.recovery_ops import RecoveryOpsService
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.reconcile_reports import VerificationReportStore

logger = logging.getLogger(__name__)
__all__ = ["OpsScheduler", "SchedulerStats", "format_ops_prometheus_metrics"]


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _pos_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and > 0")
    return float(value)


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@dataclass
class SchedulerStats:
    """Mutable counters and timestamps tracking OpsScheduler execution."""

    ticks: int = 0
    runs_completed: int = 0
    runs_failed: int = 0
    lock_skipped: int = 0
    requests_executed: int = 0
    requests_failed: int = 0
    last_run_at: dict[str, str] = field(default_factory=dict)
    last_full_verify_at: dict[str, str] = field(default_factory=dict)
    last_ok: dict[str, bool] = field(default_factory=dict)


class OpsScheduler:
    """Periodic verification scheduler with per-app and Azure Blob distributed locking."""

    def __init__(
        self, registry: ManagedAppRegistry, recovery_ops: RecoveryOpsService,
        report_store: VerificationReportStore | None = None, *,
        change_requests: SubjectChangeRequestService | None = None,
        poll_interval_seconds: float = 10.0, lock_ttl_seconds: float = 300.0,
        clock: Callable[[], datetime] | None = None, owner_id: str | None = None,
        verify_enabled: bool = True,
    ) -> None:  # fmt: skip
        self._poll_interval = _pos_finite("poll_interval_seconds", poll_interval_seconds)
        self._lock_ttl = _pos_finite("lock_ttl_seconds", lock_ttl_seconds)
        self._registry, self._recovery_ops, self._report_store = (
            registry,
            recovery_ops,
            report_store,
        )
        self._change_requests = change_requests
        self._verify_enabled = verify_enabled
        self._clock: Callable[[], datetime] = (
            (lambda: datetime.now(UTC)) if clock is None else clock
        )
        self._owner_id = owner_id or f"ops-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self._app_locks: dict[str, asyncio.Lock] = {}
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self.stats = SchedulerStats()

    async def start(self) -> None:
        """Start the background scheduler loop if not already running."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop(), name="ops-scheduler")

    async def stop(self) -> None:
        """Signal the background scheduler loop to exit and await completion."""
        self._stop_event.set()
        if self._task is not None:
            task, self._task = self._task, None
            with suppress(asyncio.CancelledError):
                await task

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            await self.run_once()
            with suppress(TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval)

    async def _due_mode(self, app_id: str, app: AppResources, now: datetime) -> bool | None:
        inc_int, full_int = (
            app.config.verify_interval_seconds,
            app.config.full_verify_interval_seconds,
        )
        if inc_int is None and full_int is None:
            return None
        last_inc = self.stats.last_run_at.get(app_id)
        last_full = self.stats.last_full_verify_at.get(app_id)
        if self._report_store and (
            last_inc is None or (full_int is not None and last_full is None)
        ):
            recent = await self._report_store.list_runs(app_id, limit=50)
            if recent and last_inc is None:
                last_inc = recent[0].finished_at
            if full_int is not None and last_full is None:
                last_full = next((r.finished_at for r in recent if r.full_verify), None)
        if full_int is not None and (
            last_full is None
            or (now - _to_utc(datetime.fromisoformat(last_full))).total_seconds() >= full_int
        ):
            return True
        if inc_int is not None and (
            last_inc is None
            or (now - _to_utc(datetime.fromisoformat(last_inc))).total_seconds() >= inc_int
        ):
            return False
        return None

    async def _run_app_locked(
        self, app_id: str, app: AppResources, *, full_verify: bool, now: datetime
    ) -> None:
        blobs = app.watermark_blobs if app.config.watermark_backend == "azure" else None
        blob_name = f"locks/scheduler/{app_id}.lock"
        if blobs is not None and not await blobs.try_acquire_lock_blob(
            app.config.watermark_container, blob_name, self._owner_id,
            ttl_seconds=self._lock_ttl, now=now.timestamp(),
        ):  # fmt: skip
            self.stats.lock_skipped += 1
            return
        try:
            res = await self._recovery_ops.run_verify(
                app_id, full_verify=full_verify, actor=self._owner_id, trigger="scheduler"
            )
            done = _to_utc(self._clock()).isoformat()
            self.stats.last_run_at[app_id] = done
            if full_verify:
                self.stats.last_full_verify_at[app_id] = done
            self.stats.last_ok[app_id] = bool(res["ok"])
            self.stats.runs_completed += 1
        except Exception:
            logger.exception("Scheduled verification failed for %s", app_id)
            self.stats.last_run_at[app_id] = _to_utc(self._clock()).isoformat()
            self.stats.last_ok[app_id] = False
            self.stats.runs_failed += 1
        finally:
            if blobs is not None:
                await blobs.release_lock_blob(
                    app.config.watermark_container, blob_name, self._owner_id
                )

    async def _run_due_change_requests(self) -> None:
        if self._change_requests is None:
            return
        try:
            outcomes = await self._change_requests.execute_due_requests()
            for req in outcomes:
                if req.status == "executed":
                    self.stats.requests_executed += 1
                else:
                    self.stats.requests_failed += 1
        except Exception:
            logger.exception("Scheduled change-request execution failed")
            self.stats.requests_failed += 1

    async def run_once(self) -> SchedulerStats:
        """Evaluate every managed app once and execute due verification runs and requests."""
        self.stats.ticks += 1
        now = _to_utc(self._clock())
        if self._verify_enabled:
            for app_id, app in self._registry.apps.items():
                full_verify = await self._due_mode(app_id, app, now)
                if full_verify is None:
                    continue
                lock = self._app_locks.setdefault(app_id, asyncio.Lock())
                if lock.locked():
                    self.stats.lock_skipped += 1
                    continue
                async with lock:
                    await self._run_app_locked(app_id, app, full_verify=full_verify, now=now)
        await self._run_due_change_requests()
        return self.stats


def _metric(
    lines: list[str], name: str, kind: str, help_text: str, value: int | None = None
) -> None:
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {kind}")
    if value is not None:
        lines.append(f"{name} {value}")


def format_ops_prometheus_metrics(
    overview: FleetOverview, stats: SchedulerStats | None = None
) -> str:
    """Render fleet health and optional scheduler counters in Prometheus 0.0.4 text format."""
    lines: list[str] = []
    _metric(lines, "dapr_ledger_ops_apps_total", "gauge", "Total managed apps.", len(overview.apps))
    _metric(
        lines,
        "dapr_ledger_ops_apps_healthy",
        "gauge",
        "Healthy managed apps.",
        overview.healthy_apps,
    )
    _metric(
        lines,
        "dapr_ledger_ops_apps_degraded",
        "gauge",
        "Degraded managed apps.",
        overview.degraded_apps,
    )
    _metric(lines, "dapr_ledger_ops_app_ok", "gauge", "App health (1 or 0).")
    _metric(lines, "dapr_ledger_ops_unpublished_lag", "gauge", "Unpublished outbox entries.")
    _metric(lines, "dapr_ledger_ops_verify_age_seconds", "gauge", "Seconds since last verify.")
    _metric(lines, "dapr_ledger_ops_verify_overdue", "gauge", "Verification overdue (1 or 0).")
    for app in overview.apps:
        lbl = _esc(app.app_id)
        lines.append(f'dapr_ledger_ops_app_ok{{app_id="{lbl}"}} {1 if app.ok else 0}')
        lines.append(f'dapr_ledger_ops_unpublished_lag{{app_id="{lbl}"}} {app.total_unpublished}')
        if app.verify_age_seconds is not None:
            lines.append(
                f'dapr_ledger_ops_verify_age_seconds{{app_id="{lbl}"}} {app.verify_age_seconds:.3f}'
            )
        lines.append(
            f'dapr_ledger_ops_verify_overdue{{app_id="{lbl}"}} {1 if app.verify_overdue else 0}'
        )
    if stats is not None:
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_ticks_total",
            "counter",
            "Scheduler ticks.",
            stats.ticks,
        )
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_runs_completed_total",
            "counter",
            "Runs completed.",
            stats.runs_completed,
        )
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_runs_failed_total",
            "counter",
            "Runs failed.",
            stats.runs_failed,
        )
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_lock_skipped_total",
            "counter",
            "Runs skipped due to locks.",
            stats.lock_skipped,
        )
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_requests_executed_total",
            "counter",
            "Change requests executed.",
            stats.requests_executed,
        )
        _metric(
            lines,
            "dapr_ledger_ops_scheduler_requests_failed_total",
            "counter",
            "Change requests failed.",
            stats.requests_failed,
        )
    return "\n".join(lines) + "\n"
