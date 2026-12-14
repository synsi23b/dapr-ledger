from __future__ import annotations

import asyncio
import inspect
import logging
import math
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self, TypeVar, overload

from pydantic import BaseModel

from dapr_ledger.errors import (
    LedgerNotConfiguredError,
    LedgerRollbackError,
)
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import validate_identifier
from dapr_ledger.publisher import DaprEventPublisher, EventPublisher
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TModel = TypeVar("TModel", bound=BaseModel)


@dataclass
class BackgroundWorkerStats:
    """Counters tracking work performed by a LedgerRuntime background worker."""

    outbox_ticks: int = 0
    retried_published: int = 0
    attest_ticks: int = 0
    attestations_published: int = 0
    errors: int = 0


class BackgroundWorker:
    """Asyncio background loop draining unpublished entries and publishing attestations."""

    def __init__(
        self,
        *,
        runtime: LedgerRuntime,
        outbox_interval: float | None,
        attest_interval: float | None,
        ledger_ids: tuple[str, ...] | None,
        on_error: Callable[[str, str, Exception], Any] | None,
        run_on_start: bool = True,
    ) -> None:
        self._runtime = runtime
        self._outbox_interval = outbox_interval
        self._attest_interval = attest_interval
        self._ledger_ids = ledger_ids
        self._on_error = on_error
        self._run_on_start = run_on_start
        self._stop_event = asyncio.Event()
        self._stats = BackgroundWorkerStats()
        self._tasks: list[asyncio.Task[None]] = []
        self._bootstrapped_ledgers: set[str] = set()
        self._bootstrap_tasks: set[asyncio.Task[None]] = set()

    async def _run_op(self, op: str, ledger: Ledger[Any]) -> None:
        try:
            if op == "retry_unpublished":
                self._stats.retried_published += await ledger.retry_unpublished()
            else:
                self._stats.attestations_published += await ledger.publish_head_attestation()
        except Exception as exc:
            await self._handle_error(op, ledger.ledger_id, exc)

    def _bump_tick(self, op: str) -> None:
        if op == "retry_unpublished":
            self._stats.outbox_ticks += 1
        else:
            self._stats.attest_ticks += 1

    async def _bootstrap_ledger(self, ledger: Ledger[Any]) -> None:
        for op, interval in (
            ("retry_unpublished", self._outbox_interval),
            ("publish_head_attestation", self._attest_interval),
        ):
            if self._stop_event.is_set():
                return
            if interval is not None:
                await self._run_op(op, ledger)
                self._bump_tick(op)

    def notify_ledger_registered(self, ledger: Ledger[Any]) -> None:
        if not self._run_on_start or self._stop_event.is_set() or not self.is_running:
            return
        if self._ledger_ids is not None and ledger.ledger_id not in self._ledger_ids:
            return
        if ledger.ledger_id in self._bootstrapped_ledgers:
            return
        self._bootstrapped_ledgers.add(ledger.ledger_id)
        task = asyncio.create_task(
            self._bootstrap_ledger(ledger),
            name=f"dapr-ledger-startup-{ledger.ledger_id}",
        )
        self._bootstrap_tasks.add(task)
        task.add_done_callback(self._bootstrap_tasks.discard)

    def start(self) -> None:
        if self._outbox_interval is not None:
            self._tasks.append(
                asyncio.create_task(
                    self._loop("retry_unpublished", self._outbox_interval),
                    name="dapr-ledger-outbox-worker",
                )
            )
        if self._attest_interval is not None:
            self._tasks.append(
                asyncio.create_task(
                    self._loop("publish_head_attestation", self._attest_interval),
                    name="dapr-ledger-attest-worker",
                )
            )
        if self._run_on_start:
            for ledger in self._target_ledgers():
                self.notify_ledger_registered(ledger)

    @property
    def is_running(self) -> bool:
        return any(not task.done() for task in (*self._tasks, *self._bootstrap_tasks))

    @property
    def stats(self) -> BackgroundWorkerStats:
        return self._stats

    def _target_ledgers(self) -> list[Ledger[Any]]:
        if self._ledger_ids is None:
            return list(self._runtime._ledgers.values())
        return [
            self._runtime._ledgers[lid] for lid in self._ledger_ids if lid in self._runtime._ledgers
        ]

    async def _handle_error(self, op: str, ledger_id: str, exc: Exception) -> None:
        self._stats.errors += 1
        if isinstance(exc, LedgerRollbackError):
            logger.error("Background %s rollback detected for %s: %s", op, ledger_id, exc)
        else:
            logger.warning("Background %s failed for %s: %s", op, ledger_id, exc)
        if self._on_error is not None:
            try:
                res = self._on_error(op, ledger_id, exc)
                if inspect.isawaitable(res):
                    await res
            except Exception:
                logger.exception("Background worker on_error callback raised")

    async def _run_tick(self, op: str) -> None:
        for ledger in self._target_ledgers():
            if self._stop_event.is_set():
                return
            await self._run_op(op, ledger)
        self._bump_tick(op)

    async def _loop(self, op: str, interval: float) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                break
            except TimeoutError:
                pass
            if self._stop_event.is_set():
                break
            await self._run_tick(op)

    def cancel_nowait(self) -> None:
        self._stop_event.set()
        for task in (*self._tasks, *self._bootstrap_tasks):
            if not task.done():
                task.cancel()

    async def stop(self) -> None:
        """Signal loops to stop and await clean task termination (idempotent)."""
        self._stop_event.set()
        pending = [task for task in (*self._tasks, *self._bootstrap_tasks) if not task.done()]
        if pending:
            try:
                await asyncio.gather(*pending, return_exceptions=True)
            except BaseException:
                for task in pending:
                    if not task.done():
                        task.cancel()
                raise
        self._tasks.clear()
        self._bootstrap_tasks.clear()


@dataclass
class _RuntimeConfig:
    app_id: str
    storage: LedgerStorage
    signer: Signer
    publisher: EventPublisher
    topic: str
    ledger_module_version: str
    key_resolver: KeyResolver | None = None
    allowed_key_ids: frozenset[str] | None = None
    snapshot_interval: int | None = None
    owns_publisher: bool = False
    background_worker: bool = True
    outbox_interval: float | None = 5.0
    attest_interval: float | None = 300.0
    run_on_start: bool = True
    worker_on_error: Callable[[str, str, Exception], Any] | None = None


def _validate_interval(name: str, interval: float | None) -> None:
    if interval is not None and (not math.isfinite(interval) or interval <= 0):
        raise ValueError(f"{name} must be finite and > 0 (or None)")


def _resolve_app_id(app_id: str | None) -> str:
    if app_id and app_id.strip():
        return validate_identifier(app_id.strip(), field_name="app_id")
    env_val = os.getenv("DAPR_APP_ID", "").strip() or os.getenv("APP_ID", "").strip()
    if env_val:
        return validate_identifier(env_val, field_name="app_id")
    raise ValueError("app_id is required (pass app_id=... or set DAPR_APP_ID / APP_ID)")


class LedgerRuntime:
    """Instantiable ledger runtime holding storage, signer, publisher, and cached Ledgers."""

    def __init__(self) -> None:
        self._config: _RuntimeConfig | None = None
        self._ledgers: dict[str, Ledger[Any]] = {}
        self._worker: BackgroundWorker | None = None
        self._worker_stopped_by_user: bool = False
        self._closing_tasks: set[asyncio.Task[Any]] = set()

    @classmethod
    def create(
        cls,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
        background_worker: bool = True,
        outbox_interval: float | None = 5.0,
        attest_interval: float | None = 300.0,
        run_on_start: bool = True,
        worker_on_error: Callable[[str, str, Exception], Any] | None = None,
    ) -> LedgerRuntime:
        """Create and configure an isolated LedgerRuntime with transactional storage."""
        runtime = cls()
        runtime.configure(
            storage=storage,
            signer=signer,
            app_id=app_id,
            publisher=publisher,
            pubsub=pubsub,
            topic=topic,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            snapshot_interval=snapshot_interval,
            background_worker=background_worker,
            outbox_interval=outbox_interval,
            attest_interval=attest_interval,
            run_on_start=run_on_start,
            worker_on_error=worker_on_error,
        )
        return runtime

    def _track_task(self, task: asyncio.Task[Any]) -> None:
        if not task.done():
            self._closing_tasks.add(task)
            task.add_done_callback(self._closing_tasks.discard)

    def _retire_prev_state(
        self, prev_cfg: _RuntimeConfig | None, prev_worker: BackgroundWorker | None
    ) -> None:
        if prev_worker is not None:
            prev_worker.cancel_nowait()
            for task in (*prev_worker._tasks, *prev_worker._bootstrap_tasks):
                self._track_task(task)
        if prev_cfg is None or not prev_cfg.owns_publisher:
            return
        http = getattr(prev_cfg.publisher, "_http", None)
        if http is not None:
            owned = getattr(http, "_owned_client", None)
            if owned is None or owned.is_closed:
                return
        close_fn = getattr(prev_cfg.publisher, "close", None)
        if not callable(close_fn):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            client_loop = getattr(http, "_client_loop", None)
            if client_loop is not None and not client_loop.is_closed():
                if client_loop.is_running():
                    asyncio.run_coroutine_threadsafe(close_fn(), client_loop)
                else:
                    client_loop.run_until_complete(close_fn())
                return
            res = close_fn()
            if inspect.isawaitable(res):
                asyncio.run(res)
            return
        res = close_fn()
        if inspect.isawaitable(res):
            self._track_task(loop.create_task(res))

    def configure(
        self,
        *,
        storage: LedgerStorage,
        signer: Signer,
        app_id: str | None = None,
        publisher: EventPublisher | None = None,
        pubsub: str = "pubsub",
        topic: str = "ledger-entries",
        dapr_http_url: str | None = None,
        dapr_api_token: str | None = None,
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
        background_worker: bool = True,
        outbox_interval: float | None = 5.0,
        attest_interval: float | None = 300.0,
        run_on_start: bool = True,
        worker_on_error: Callable[[str, str, Exception], Any] | None = None,
    ) -> None:
        """Configure this runtime."""
        if snapshot_interval is not None and snapshot_interval < 1:
            raise ValueError("snapshot_interval must be >= 1 or None")
        _validate_interval("outbox_interval", outbox_interval)
        _validate_interval("attest_interval", attest_interval)
        resolved_app_id = _resolve_app_id(app_id)
        allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
        owns_publisher = publisher is None
        resolved_publisher = publisher or DaprEventPublisher(
            dapr_http_url=dapr_http_url,
            pubsub_name=pubsub,
            api_token=dapr_api_token,
        )
        prev_cfg, prev_worker = self._config, self._worker
        self._worker = None
        self._worker_stopped_by_user = False
        self._config = _RuntimeConfig(
            app_id=resolved_app_id,
            storage=storage,
            signer=signer,
            publisher=resolved_publisher,
            topic=topic,
            ledger_module_version=ledger_module_version,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_set,
            snapshot_interval=snapshot_interval,
            owns_publisher=owns_publisher,
            background_worker=background_worker,
            outbox_interval=outbox_interval,
            attest_interval=attest_interval,
            run_on_start=run_on_start,
            worker_on_error=worker_on_error,
        )
        self._ledgers.clear()
        self._retire_prev_state(prev_cfg, prev_worker)
        self._ensure_background_worker()

    def _ensure_background_worker(self) -> BackgroundWorker | None:
        if self._worker is not None and self._worker.is_running:
            return self._worker
        if (
            self._config is None
            or not self._config.background_worker
            or self._worker_stopped_by_user
        ):
            return None
        if self._config.outbox_interval is None and self._config.attest_interval is None:
            return None
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return None
        worker = BackgroundWorker(
            runtime=self,
            outbox_interval=self._config.outbox_interval,
            attest_interval=self._config.attest_interval,
            ledger_ids=None,
            on_error=self._config.worker_on_error,
            run_on_start=self._config.run_on_start,
        )
        self._worker = worker
        worker.start()
        return worker

    @property
    def background_worker(self) -> BackgroundWorker | None:
        return self._worker

    @overload
    def get_ledger(
        self,
        ledger_id: str,
        schema: None = None,
        *,
        stream_key: str | None = None,
        topic: str | None = None,
    ) -> Ledger[dict[str, Any]]: ...

    @overload
    def get_ledger(
        self,
        ledger_id: str,
        schema: type[TModel],
        *,
        stream_key: str | None = None,
        topic: str | None = None,
    ) -> Ledger[TModel]: ...

    def get_ledger(
        self,
        ledger_id: str,
        schema: type[BaseModel] | None = None,
        *,
        stream_key: str | None = None,
        topic: str | None = None,
    ) -> Ledger[Any]:
        """Return a configured Ledger instance by ledger_id."""
        if self._config is None:
            raise LedgerNotConfiguredError("dapr_ledger is not configured; call configure() first.")
        clean_id = validate_identifier(ledger_id.strip(), field_name="ledger_id", is_ledger_id=True)
        existing = self._ledgers.get(clean_id)
        if existing is not None:
            if topic is not None and topic != existing.topic_name:
                raise ValueError(f"Ledger {clean_id!r} topic conflict: {existing.topic_name!r}")
            if (
                schema is not None
                and existing._schema is not None
                and schema is not existing._schema
            ):
                raise ValueError(
                    f"Ledger {clean_id!r} schema conflict: {existing._schema.__name__}"
                )
            if stream_key is not None and (
                Ledger._validate_stream_key_field(stream_key, schema or existing._schema)
                != existing.stream_key
            ):
                raise ValueError(
                    f"Ledger {clean_id!r} stream_key conflict: {existing.stream_key!r}"
                )
            if existing._schema is None and schema is not None:
                Ledger._validate_stream_key_field(existing.stream_key, schema)
                existing._schema = schema
            return existing

        if stream_key is None:
            raise ValueError(f"stream_key is required when registering ledger {clean_id!r}")
        resolved_topic = topic or self._config.topic
        ledger: Ledger[Any] = Ledger(
            app_id=self._config.app_id,
            ledger_id=clean_id,
            stream_key=stream_key,
            storage=self._config.storage,
            signer=self._config.signer,
            publisher=self._config.publisher,
            schema=schema,
            topic_name=resolved_topic,
            ledger_module_version=self._config.ledger_module_version,
            key_resolver=self._config.key_resolver,
            allowed_key_ids=self._config.allowed_key_ids,
            snapshot_interval=self._config.snapshot_interval,
            _on_async_activity=self._ensure_background_worker,
        )
        self._ledgers[clean_id] = ledger
        if worker := self._ensure_background_worker():
            worker.notify_ledger_registered(ledger)
        return ledger

    def start_background_worker(
        self,
        *,
        outbox_interval: float | None = 5.0,
        attest_interval: float | None = 300.0,
        ledger_ids: Iterable[str] | None = None,
        on_error: Callable[[str, str, Exception], Any] | None = None,
        run_on_start: bool = True,
    ) -> BackgroundWorker:
        """Start background outbox-retry and head-attestation loops on this runtime."""
        if self._config is None:
            raise LedgerNotConfiguredError("dapr_ledger is not configured; call configure() first.")
        if self._worker is not None and self._worker.is_running:
            raise RuntimeError("Background worker is already running")
        if outbox_interval is None and attest_interval is None:
            raise ValueError("At least one of outbox_interval or attest_interval must be set")
        _validate_interval("outbox_interval", outbox_interval)
        _validate_interval("attest_interval", attest_interval)
        resolved_ids: tuple[str, ...] | None = None
        if ledger_ids is not None:
            resolved_ids = tuple(
                validate_identifier(lid.strip(), field_name="ledger_id", is_ledger_id=True)
                for lid in ledger_ids
            )
        worker = BackgroundWorker(
            runtime=self,
            outbox_interval=outbox_interval,
            attest_interval=attest_interval,
            ledger_ids=resolved_ids,
            on_error=on_error,
            run_on_start=run_on_start,
        )
        self._worker_stopped_by_user = False
        self._worker = worker
        worker.start()
        return worker

    async def stop_background_worker(self) -> None:
        """Stop the runtime's background worker if one is running."""
        self._worker_stopped_by_user = True
        worker = self._worker
        self._worker = None
        if worker is not None:
            await worker.stop()

    def reset(self) -> None:
        """Clear runtime configuration and cached Ledger instances."""
        if self._worker is not None:
            self._worker.cancel_nowait()
            self._worker = None
        self._worker_stopped_by_user = False
        self._config = None
        self._ledgers.clear()

    async def close(self) -> None:
        """Stop background worker, close runtime-owned resources, and reset."""
        cfg = self._config
        try:
            await self.stop_background_worker()
            if cfg is not None and cfg.owns_publisher:
                close_fn = getattr(cfg.publisher, "close", None)
                if callable(close_fn):
                    res = close_fn()
                    if inspect.isawaitable(res):
                        await res
            if self._closing_tasks:
                await asyncio.gather(*list(self._closing_tasks), return_exceptions=True)
                self._closing_tasks.clear()
        finally:
            self.reset()

    async def __aenter__(self) -> Self:
        self._ensure_background_worker()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()


_default_runtime = LedgerRuntime()


def configure(
    *,
    storage: LedgerStorage,
    signer: Signer,
    app_id: str | None = None,
    publisher: EventPublisher | None = None,
    pubsub: str = "pubsub",
    topic: str = "ledger-entries",
    dapr_http_url: str | None = None,
    dapr_api_token: str | None = None,
    ledger_module_version: str = __version__,
    key_resolver: KeyResolver | None = None,
    allowed_key_ids: Iterable[str] | None = None,
    snapshot_interval: int | None = None,
    background_worker: bool = True,
    outbox_interval: float | None = 5.0,
    attest_interval: float | None = 300.0,
    run_on_start: bool = True,
    worker_on_error: Callable[[str, str, Exception], Any] | None = None,
) -> None:
    """Configure dapr-ledger once at startup."""
    _default_runtime.configure(
        storage=storage,
        signer=signer,
        app_id=app_id,
        publisher=publisher,
        pubsub=pubsub,
        topic=topic,
        dapr_http_url=dapr_http_url,
        dapr_api_token=dapr_api_token,
        ledger_module_version=ledger_module_version,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        snapshot_interval=snapshot_interval,
        background_worker=background_worker,
        outbox_interval=outbox_interval,
        attest_interval=attest_interval,
        run_on_start=run_on_start,
        worker_on_error=worker_on_error,
    )


@overload
def get_ledger(
    ledger_id: str,
    schema: None = None,
    *,
    stream_key: str | None = None,
    topic: str | None = None,
) -> Ledger[dict[str, Any]]: ...


@overload
def get_ledger(
    ledger_id: str,
    schema: type[TModel],
    *,
    stream_key: str | None = None,
    topic: str | None = None,
) -> Ledger[TModel]: ...


def get_ledger(
    ledger_id: str,
    schema: type[BaseModel] | None = None,
    *,
    stream_key: str | None = None,
    topic: str | None = None,
) -> Ledger[Any]:
    """Return a configured Ledger instance by ledger_id (analogous to logging.getLogger)."""
    return _default_runtime.get_ledger(ledger_id, schema, stream_key=stream_key, topic=topic)


def reset() -> None:
    """Clear global configuration and cached Ledger instances (intended for tests)."""
    _default_runtime.reset()


async def close() -> None:
    """Close runtime-owned resources on the default runtime and reset global state."""
    await _default_runtime.close()


def start_background_worker(
    *,
    outbox_interval: float | None = 5.0,
    attest_interval: float | None = 300.0,
    ledger_ids: Iterable[str] | None = None,
    on_error: Callable[[str, str, Exception], Any] | None = None,
    run_on_start: bool = True,
) -> BackgroundWorker:
    """Start background outbox-retry and head-attestation loops on the default runtime."""
    return _default_runtime.start_background_worker(
        outbox_interval=outbox_interval,
        attest_interval=attest_interval,
        ledger_ids=ledger_ids,
        on_error=on_error,
        run_on_start=run_on_start,
    )


def get_background_worker() -> BackgroundWorker | None:
    """Return the default runtime's background worker if one has been created."""
    return _default_runtime.background_worker


async def stop_background_worker() -> None:
    """Stop the default runtime's background worker if running."""
    await _default_runtime.stop_background_worker()
