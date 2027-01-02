from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from dapr_ledger._internal import parse_env_bool, validate_pos_int
from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.errors import BlobAlreadyExistsError, StorageUnavailableError
from dapr_ledger.file_storage import atomic_write_bytes, file_lock
from dapr_ledger.models import validate_identifier
from dapr_ledger.storage import encode_storage_segment

logger = logging.getLogger(__name__)

_RUN_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_COMPACT_TS_FMT = "%Y%m%dT%H%M%S%fZ"

__all__ = [
    "AzureBlobReportStore",
    "FileReportStore",
    "InMemoryReportStore",
    "StoredVerificationRun",
    "VerificationReportStore",
    "build_verification_run",
    "maybe_save_gate_run",
]


def _validate_app_id(app_id: str) -> str:
    return validate_identifier(app_id, field_name="app_id")


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or ".." in run_id or _RUN_ID_RE.fullmatch(run_id) is None:
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return run_id


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _format_compact_ts(raw_iso: str) -> str:
    return _to_utc(datetime.fromisoformat(raw_iso)).strftime(_COMPACT_TS_FMT)


def _report_filename(run: StoredVerificationRun) -> str:
    rid = _validate_run_id(run.run_id)
    ts = _format_compact_ts(run.started_at)
    return f"{ts}_{rid}.json"


def _extract_run_id(filename: str) -> str | None:
    if not filename.endswith(".json") or "_" not in filename:
        return None
    _, rid = filename[:-5].split("_", 1)
    return rid or None


class StoredVerificationRun(BaseModel):
    """Persisted outcome and JSON forensic report for one reconciliation gate run."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    app_id: str
    trigger: Literal["cron", "scheduler", "manual"]
    triggered_by: str
    mode: Literal["verify", "restore"]
    full_verify: bool
    started_at: str
    finished_at: str
    duration_ms: float
    ok: bool
    exit_code: int
    total_streams: int
    problem_streams: int
    report: dict[str, Any]


class VerificationReportStore(Protocol):
    """Persistence protocol for verification run history keyed by app_id and run_id."""

    async def save_run(self, run: StoredVerificationRun) -> str: ...

    async def list_runs(self, app_id: str, *, limit: int = 50) -> list[StoredVerificationRun]: ...

    async def get_run(self, app_id: str, run_id: str) -> StoredVerificationRun | None: ...

    async def latest_run(self, app_id: str) -> StoredVerificationRun | None: ...

    async def close(self) -> None: ...


class InMemoryReportStore:
    """Async-safe in-memory VerificationReportStore with per-app FIFO pruning."""

    def __init__(self, max_runs_per_app: int = 200) -> None:
        validate_pos_int("max_runs_per_app", max_runs_per_app)
        self._max_runs_per_app = max_runs_per_app
        self._lock = asyncio.Lock()
        self._by_app: dict[str, dict[str, StoredVerificationRun]] = {}

    async def save_run(self, run: StoredVerificationRun) -> str:
        app_id = _validate_app_id(run.app_id)
        fname = _report_filename(run)
        stored = run.model_copy(deep=True)
        async with self._lock:
            bucket = self._by_app.setdefault(app_id, {})
            bucket[fname] = stored
            if len(bucket) > self._max_runs_per_app:
                for old_key in sorted(bucket)[: -self._max_runs_per_app]:
                    del bucket[old_key]
        return stored.run_id

    async def list_runs(self, app_id: str, *, limit: int = 50) -> list[StoredVerificationRun]:
        clean_app = _validate_app_id(app_id)
        validate_pos_int("limit", limit)
        async with self._lock:
            bucket = self._by_app.get(clean_app, {})
            keys = sorted(bucket, reverse=True)[:limit]
            return [bucket[k].model_copy(deep=True) for k in keys]

    async def get_run(self, app_id: str, run_id: str) -> StoredVerificationRun | None:
        clean_app = _validate_app_id(app_id)
        clean_rid = _validate_run_id(run_id)
        async with self._lock:
            bucket = self._by_app.get(clean_app, {})
            for fname in sorted(bucket, reverse=True):
                if _extract_run_id(fname) == clean_rid:
                    return bucket[fname].model_copy(deep=True)
            return None

    async def latest_run(self, app_id: str) -> StoredVerificationRun | None:
        runs = await self.list_runs(app_id, limit=1)
        return runs[0] if runs else None

    async def close(self) -> None:
        return None


class FileReportStore:
    """Atomic local-directory VerificationReportStore guarded by thread and file locks."""

    def __init__(self, report_dir: Path | str, *, max_runs_per_app: int = 200) -> None:
        validate_pos_int("max_runs_per_app", max_runs_per_app)
        self.report_dir = Path(report_dir)
        self._max_runs_per_app = max_runs_per_app
        self._lock = threading.Lock()

    def _app_dir(self, app_id: str) -> Path:
        return self.report_dir / encode_storage_segment(_validate_app_id(app_id))

    def _save_sync(self, run: StoredVerificationRun) -> str:
        app_dir = self._app_dir(run.app_id)
        fname = _report_filename(run)
        payload = run.model_dump_json().encode("utf-8")
        lock_path = app_dir / ".reports.lock"
        with self._lock, file_lock(lock_path):
            atomic_write_bytes(app_dir / fname, payload)
            entries = sorted(p for p in app_dir.iterdir() if p.is_file() and p.suffix == ".json")
            if len(entries) > self._max_runs_per_app:
                for old in entries[: -self._max_runs_per_app]:
                    old.unlink(missing_ok=True)
        return run.run_id

    def _list_sync(self, app_id: str, limit: int) -> list[StoredVerificationRun]:
        app_dir = self._app_dir(app_id)
        if not app_dir.is_dir():
            return []
        runs: list[StoredVerificationRun] = []
        with self._lock:
            files = sorted(
                (p for p in app_dir.iterdir() if p.is_file() and p.suffix == ".json"),
                reverse=True,
            )
            for path in files:
                if len(runs) >= limit:
                    break
                try:
                    runs.append(StoredVerificationRun.model_validate_json(path.read_bytes()))
                except (ValidationError, ValueError, OSError) as exc:
                    logger.warning("Skipping unreadable report file %s: %s", path.name, exc)
        return runs

    def _get_sync(self, app_id: str, run_id: str) -> StoredVerificationRun | None:
        app_dir = self._app_dir(app_id)
        clean_rid = _validate_run_id(run_id)
        if not app_dir.is_dir():
            return None
        with self._lock:
            files = sorted(
                (p for p in app_dir.iterdir() if p.is_file() and p.suffix == ".json"),
                reverse=True,
            )
            for path in files:
                if _extract_run_id(path.name) == clean_rid:
                    return StoredVerificationRun.model_validate_json(path.read_bytes())
        return None

    async def save_run(self, run: StoredVerificationRun) -> str:
        return await asyncio.to_thread(self._save_sync, run)

    async def list_runs(self, app_id: str, *, limit: int = 50) -> list[StoredVerificationRun]:
        validate_pos_int("limit", limit)
        return await asyncio.to_thread(self._list_sync, app_id, limit)

    async def get_run(self, app_id: str, run_id: str) -> StoredVerificationRun | None:
        return await asyncio.to_thread(self._get_sync, app_id, run_id)

    async def latest_run(self, app_id: str) -> StoredVerificationRun | None:
        runs = await self.list_runs(app_id, limit=1)
        return runs[0] if runs else None

    async def close(self) -> None:
        return None


class AzureBlobReportStore:
    """Mutable-container Azure Blob VerificationReportStore with per-app pruning."""

    def __init__(
        self,
        *,
        blobs: AzureBlobClient | None = None,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "reconcile-state",
        max_runs_per_app: int = 200,
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name must be non-empty")
        validate_pos_int("max_runs_per_app", max_runs_per_app)
        self._owns_blobs = blobs is None
        self._blobs = (
            blobs
            if blobs is not None
            else AzureBlobClient(
                connection_string=connection_string,
                account_url=account_url,
                caller_name="AzureBlobReportStore",
            )
        )
        self.container_name = clean_container
        self._max_runs_per_app = max_runs_per_app

    def _app_prefix(self, app_id: str) -> str:
        return f"reports/{encode_storage_segment(_validate_app_id(app_id))}/"

    async def save_run(self, run: StoredVerificationRun) -> str:
        prefix = self._app_prefix(run.app_id)
        blob_name = f"{prefix}{_report_filename(run)}"
        payload = run.model_dump_json().encode("utf-8")
        await self._blobs.upload_blob_if_absent(
            self.container_name, blob_name, payload, label="verification report"
        )
        names = sorted(
            n
            for n in await self._blobs.list_blob_names(
                self.container_name,
                prefix,
                label="verification reports",
                ignore_missing_container=True,
            )
            if n.endswith(".json")
        )
        if len(names) > self._max_runs_per_app:
            for old in names[: -self._max_runs_per_app]:
                await self._blobs.delete_blob(
                    self.container_name,
                    old,
                    label="verification report",
                    ignore_missing=True,
                )
        return run.run_id

    async def list_runs(self, app_id: str, *, limit: int = 50) -> list[StoredVerificationRun]:
        validate_pos_int("limit", limit)
        prefix = self._app_prefix(app_id)
        names = sorted(
            (
                n
                for n in await self._blobs.list_blob_names(
                    self.container_name,
                    prefix,
                    label="verification reports",
                    ignore_missing_container=True,
                )
                if n.endswith(".json")
            ),
            reverse=True,
        )[:limit]
        if not names:
            return []
        downloaded = await self._blobs.download_blobs(
            self.container_name,
            names,
            label="verification reports",
            ignore_missing_blob=True,
        )
        runs: list[StoredVerificationRun] = []
        for _, raw in downloaded:
            if raw is None:
                continue
            runs.append(StoredVerificationRun.model_validate_json(raw))
        return runs

    async def get_run(self, app_id: str, run_id: str) -> StoredVerificationRun | None:
        prefix = self._app_prefix(app_id)
        clean_rid = _validate_run_id(run_id)
        names = sorted(
            (
                n
                for n in await self._blobs.list_blob_names(
                    self.container_name,
                    prefix,
                    label="verification reports",
                    ignore_missing_container=True,
                )
                if _extract_run_id(n.rsplit("/", 1)[-1]) == clean_rid
            ),
            reverse=True,
        )
        if not names:
            return None
        raw = await self._blobs.download_blob(
            self.container_name, names[0], label="verification report"
        )
        return StoredVerificationRun.model_validate_json(raw) if raw is not None else None

    async def latest_run(self, app_id: str) -> StoredVerificationRun | None:
        runs = await self.list_runs(app_id, limit=1)
        return runs[0] if runs else None

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()


def build_verification_run(
    *,
    app_id: str,
    trigger: Literal["cron", "scheduler", "manual"],
    triggered_by: str,
    mode: Literal["verify", "restore"],
    full_verify: bool,
    started_at: datetime,
    finished_at: datetime | None = None,
    report: Any,
    exit_code: int,
    run_id: str | None = None,
) -> StoredVerificationRun:
    """Build a StoredVerificationRun summary envelope around a GateRunReport."""
    clean_app = _validate_app_id(app_id)
    rid = uuid.uuid4().hex if run_id is None else _validate_run_id(run_id)
    start_utc = _to_utc(started_at)
    fin_utc = _to_utc(datetime.now(UTC) if finished_at is None else finished_at)
    duration_ms = max(0.0, (fin_utc - start_utc).total_seconds() * 1000.0)
    ledgers = getattr(report, "ledgers", ())
    total_streams = 0
    problem_streams = 0
    for ledger in ledgers:
        for st in getattr(ledger, "streams", ()):
            total_streams += 1
            if not st.ok:
                problem_streams += 1
    return StoredVerificationRun(
        run_id=rid,
        app_id=clean_app,
        trigger=trigger,
        triggered_by=triggered_by,
        mode=mode,
        full_verify=full_verify,
        started_at=start_utc.isoformat(),
        finished_at=fin_utc.isoformat(),
        duration_ms=duration_ms,
        ok=bool(report.ok),
        exit_code=exit_code,
        total_streams=total_streams,
        problem_streams=problem_streams,
        report=report.model_dump(mode="json"),
    )


def _open_azure_report_store(
    cfg: Any,
    resources: Any,
    container_name: str,
) -> AzureBlobReportStore | None:
    blobs = getattr(resources, "azure_blobs", None)
    if blobs is not None:
        return AzureBlobReportStore(blobs=blobs, container_name=container_name)
    azure_cfg = getattr(cfg, "azure", None)
    if azure_cfg is None:
        return None
    return AzureBlobReportStore(
        connection_string=getattr(azure_cfg, "connection_string", None),
        account_url=getattr(azure_cfg, "account_url", None),
        container_name=container_name,
    )


def _resolve_report_store(
    cfg: Any,
    environ: Mapping[str, str],
    resources: Any,
) -> VerificationReportStore | None:
    report_dir = environ.get("RECONCILE_REPORT_DIR", "").strip()
    if report_dir:
        return FileReportStore(report_dir)
    report_container = environ.get("RECONCILE_REPORT_CONTAINER", "").strip()
    if report_container:
        return _open_azure_report_store(cfg, resources, report_container)
    watermark = getattr(cfg, "watermark", None)
    if watermark is not None:
        wm_kind = type(watermark).__name__
        if wm_kind == "FileWatermarkSpec":
            return FileReportStore(Path(watermark.path).parent / "reports")
        if wm_kind == "AzureBlobWatermarkSpec":
            return _open_azure_report_store(cfg, resources, watermark.container)
    return _open_azure_report_store(cfg, resources, "reconcile-state")


async def maybe_save_gate_run(
    cfg: Any,
    report: Any,
    *,
    exit_code: int,
    started_at: datetime,
    environ: Mapping[str, str] | None = None,
    resources: Any = None,
) -> str | None:
    """Persist a gate run report when RECONCILE_SAVE_REPORTS is enabled; never crash the gate."""
    env = os.environ if environ is None else environ
    if not parse_env_bool(env.get("RECONCILE_SAVE_REPORTS"), default=False):
        return None
    store: VerificationReportStore | None = None
    try:
        store = _resolve_report_store(cfg, env, resources)
        if store is None:
            logger.warning(
                "RECONCILE_SAVE_REPORTS is enabled for %s, but no report store backend matched",
                getattr(cfg, "app_id", "unknown"),
            )
            return None
        run = build_verification_run(
            app_id=cfg.app_id,
            trigger="cron",
            triggered_by="dapr-ledger-reconcile",
            mode=cfg.mode,
            full_verify=bool(getattr(cfg, "full_verify", False)),
            started_at=started_at,
            report=report,
            exit_code=exit_code,
        )
        return await store.save_run(run)
    except (StorageUnavailableError, BlobAlreadyExistsError, OSError, ValueError, ImportError) as e:
        logger.warning("Failed to persist verification report for %s: %s", cfg.app_id, e)
        return None
    finally:
        if store is not None:
            await store.close()
