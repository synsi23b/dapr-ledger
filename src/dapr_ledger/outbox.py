from __future__ import annotations

import asyncio
import logging
import socket
import time
import uuid
from collections import defaultdict
from collections.abc import Callable, Sequence
from typing import Any

from dapr_ledger._internal import normalize_timestamp, validate_pos_float, validate_pos_int
from dapr_ledger.models import LedgerEntryAppendedEvent, LedgerEntryData
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.storage import (
    LedgerStorage,
    StoredEntry,
    inspect_stored_entry,
    stored_entry_to_dict,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

DEFAULT_BATCH_SIZE = 50
DEFAULT_STREAM_BATCH_SIZE = 25
DEFAULT_PUBLISH_CONCURRENCY = 16
DEFAULT_LEASE_TTL = 15.0
_MAX_LEASE_CACHE = 10_000


def stored_entry_to_event(
    raw: StoredEntry,
    *,
    default_app_id: str | None = None,
    default_ledger_id: str | None = None,
    default_module_version: str | None = None,
) -> LedgerEntryAppendedEvent:
    """Convert a StoredLedgerEntry or raw dict into a wire LedgerEntryAppendedEvent."""
    doc = stored_entry_to_dict(raw)
    app_id = doc["app_id"] if default_app_id is None else doc.get("app_id", default_app_id)
    lid = doc["ledger_id"] if default_ledger_id is None else doc.get("ledger_id", default_ledger_id)
    lmv = (
        doc["ledger_module_version"]
        if default_module_version is None
        else doc.get("ledger_module_version", default_module_version)
    )
    entry_data = LedgerEntryData(
        app_id=app_id,
        ledger_id=lid,
        ledger_module_version=lmv,
        stream_key=doc["stream_key"],
        version=int(doc["version"]),
        schema_version=doc["schema_version"] if "schema_version" in doc else 0,
        allow_chain_reset=bool(doc.get("allow_chain_reset") is True),
        actor=doc["actor"],
        notes=doc["notes"],
        timestamp=normalize_timestamp(doc["timestamp"]),
        prev_hash=doc.get("prev_hash"),
        payload=doc["payload"],
    )
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=doc["entry_hash"],
        entry=entry_data,
        entry_hash=doc["entry_hash"],
        key_id=doc["key_id"],
        algorithm=doc["algorithm"],
        signature=doc["signature"],
    )


class Outbox:
    """Lease-cached, FIFO-per-Stream outbox drainer between LedgerStorage and EventPublisher."""

    def __init__(
        self,
        storage: LedgerStorage,
        publisher: EventPublisher,
        *,
        app_id: str | None = None,
        ledger_module_version: str = __version__,
        worker_id: str | None = None,
        lease_ttl: float | None = DEFAULT_LEASE_TTL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        validate_pos_float("lease_ttl", lease_ttl, allow_none=True)
        if worker_id is not None and (not isinstance(worker_id, str) or not worker_id.strip()):
            raise ValueError("worker_id must be a non-empty string")
        self._storage = storage
        self._publisher = publisher
        self._app_id = app_id
        self._ledger_module_version = ledger_module_version
        self._worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self._lease_ttl = lease_ttl
        self._clock = clock
        self._lease_cache: dict[tuple[str, str], tuple[float, float]] = {}

    @property
    def worker_id(self) -> str:
        """Identifier used as owner when claiming Stream Leases."""
        return self._worker_id

    async def _acquire_leases(
        self,
        ledger_id: str,
        by_stream: dict[str, list[tuple[int, StoredEntry]]],
        ttl_seconds: float,
    ) -> tuple[dict[str, list[tuple[int, StoredEntry]]], set[str]]:
        now = self._clock()
        active: dict[str, list[tuple[int, StoredEntry]]] = {}
        uncached: list[str] = []
        for sk, items in by_stream.items():
            cached = self._lease_cache.get((ledger_id, sk))
            if cached is not None and now < cached[0] and ttl_seconds <= cached[1]:
                active[sk] = sorted(items, key=lambda x: x[0])
            else:
                uncached.append(sk)
        if not uncached:
            return active, set()

        async def _try_one(sk: str) -> tuple[str, bool]:
            ok = await self._storage.try_acquire_stream_lease(
                ledger_id, sk, self._worker_id, ttl_seconds=ttl_seconds
            )
            return sk, bool(ok)

        try:
            results = await asyncio.gather(*(_try_one(sk) for sk in uncached))
        except BaseException:
            for sk in uncached:
                self._lease_cache.pop((ledger_id, sk), None)
            raise

        unleased: set[str] = set()
        renew_at = now + ttl_seconds * (2.0 / 3.0)
        for sk, ok in results:
            if ok:
                self._lease_cache[(ledger_id, sk)] = (renew_at, ttl_seconds)
                active[sk] = sorted(by_stream[sk], key=lambda x: x[0])
            else:
                self._lease_cache.pop((ledger_id, sk), None)
                unleased.add(sk)
        if len(self._lease_cache) > _MAX_LEASE_CACHE:
            for k in [k for k, (exp, _ttl) in self._lease_cache.items() if exp <= now]:
                self._lease_cache.pop(k, None)
            if len(self._lease_cache) > _MAX_LEASE_CACHE:
                overflow = len(self._lease_cache) - _MAX_LEASE_CACHE
                for k, _ in sorted(self._lease_cache.items(), key=lambda kv: kv[1][0])[:overflow]:
                    self._lease_cache.pop(k, None)
        return active, unleased

    async def _publish_entry(
        self,
        ledger_id: str,
        topic: str,
        sem: asyncio.Semaphore,
        sk: str,
        ver: int,
        raw_entry: StoredEntry,
    ) -> tuple[str, int, bool]:
        async with sem:
            try:
                event = stored_entry_to_event(
                    raw_entry,
                    default_app_id=self._app_id,
                    default_ledger_id=ledger_id,
                    default_module_version=self._ledger_module_version,
                )
                await self._publisher.publish(topic, event)
                return sk, ver, True
            except Exception as exc:
                logger.warning("Outbox publish failed for %s v%s: %s", sk, ver, exc)
                return sk, ver, False

    def _group_batch_by_stream(
        self,
        docs: Sequence[StoredEntry],
        excluded: set[str],
        fail_stream: Any,
    ) -> dict[str, list[tuple[int, StoredEntry]]]:
        by_stream: dict[str, list[tuple[int, StoredEntry]]] = defaultdict(list)
        for raw in docs:
            meta = inspect_stored_entry(raw)
            sk = meta.stream_key or ""
            if sk in excluded:
                continue
            if meta.version is None:
                fail_stream(sk)
                logger.warning("Outbox publish failed for %s: invalid version", sk)
                continue
            by_stream[sk].append((meta.version, raw))
        return by_stream

    async def _drain_active_queues(
        self,
        ledger_id: str,
        topic: str,
        active_queues: dict[str, list[tuple[int, StoredEntry]]],
        stream_batch_size: int,
        sem: asyncio.Semaphore,
        fail_stream: Any,
    ) -> int:
        pending_marks: dict[str, list[int]] = defaultdict(list)
        batch_marked = 0

        async def _flush_marks(sk: str, vers: list[int]) -> int:
            try:
                await self._storage.mark_published(ledger_id, sk, vers)
                return len(vers)
            except Exception as exc:
                fail_stream(sk, drop_queue=True)
                logger.warning("Failed marking published for %s %s: %s", sk, vers, exc)
                return 0

        while active_queues:
            wave = [(sk, q.pop(0)) for sk, q in active_queues.items()]
            wave_results = await asyncio.gather(
                *(
                    self._publish_entry(ledger_id, topic, sem, sk, ver, raw_entry)
                    for sk, (ver, raw_entry) in wave
                )
            )
            flush_tasks: list[Any] = []
            for sk, ver, ok in wave_results:
                if not ok:
                    fail_stream(sk, drop_queue=True)
                    if pending_marks[sk]:
                        flush_tasks.append(_flush_marks(sk, pending_marks.pop(sk)))
                    continue
                pending_marks[sk].append(ver)
                if len(pending_marks[sk]) >= stream_batch_size:
                    flush_tasks.append(_flush_marks(sk, pending_marks.pop(sk)))
                if sk in active_queues and not active_queues[sk]:
                    active_queues.pop(sk)
            if flush_tasks:
                batch_marked += sum(await asyncio.gather(*flush_tasks))

        remaining_flushes = [(sk, vers) for sk, vers in pending_marks.items() if vers]
        if remaining_flushes:
            batch_marked += sum(
                await asyncio.gather(*(_flush_marks(sk, vers) for sk, vers in remaining_flushes))
            )
        return batch_marked

    async def drain(
        self,
        ledger_id: str,
        *,
        topic: str = "ledger-entries",
        stream_keys: Sequence[str] | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        stream_batch_size: int = DEFAULT_STREAM_BATCH_SIZE,
        publish_concurrency: int = DEFAULT_PUBLISH_CONCURRENCY,
        lease_ttl: float | None = None,
        use_lease: bool = False,
    ) -> bool:
        """Drain unpublished Entries in strict per-Stream FIFO waves; return True if clean."""
        validate_pos_int("batch_size", batch_size)
        validate_pos_int("stream_batch_size", stream_batch_size)
        validate_pos_int("publish_concurrency", publish_concurrency)
        validate_pos_float("lease_ttl", lease_ttl, allow_none=True)

        effective_ttl = (self._lease_ttl if lease_ttl is None else lease_ttl) if use_lease else None
        had_failures = False
        excluded: set[str] = set()
        sem = asyncio.Semaphore(publish_concurrency)
        active_queues: dict[str, list[tuple[int, StoredEntry]]] = {}

        def _fail_stream(sk: str, *, drop_queue: bool = False) -> None:
            nonlocal had_failures
            had_failures = True
            excluded.add(sk)
            self._lease_cache.pop((ledger_id, sk), None)
            if drop_queue:
                active_queues.pop(sk, None)

        async for docs in self._storage.iter_unpublished_batches(
            ledger_id,
            limit=batch_size,
            stream_keys=stream_keys,
            exclude_streams=excluded,
        ):
            prev_excluded = len(excluded)
            by_stream = self._group_batch_by_stream(docs, excluded, _fail_stream)

            if effective_ttl is not None and by_stream:
                active_queues, newly_unleased = await self._acquire_leases(
                    ledger_id, by_stream, effective_ttl
                )
                excluded.update(newly_unleased)
            else:
                active_queues = {
                    sk: sorted(items, key=lambda x: x[0]) for sk, items in by_stream.items()
                }

            batch_marked = await self._drain_active_queues(
                ledger_id, topic, active_queues, stream_batch_size, sem, _fail_stream
            )
            if batch_marked == 0 and len(excluded) == prev_excluded:
                break

        return not had_failures
