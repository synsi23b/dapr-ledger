"""Combined DaprStateLedgerStorage: per-stream outbox + background-only batched publishing."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from dapr_ledger import DaprStateLedgerStorage, Ledger
from dapr_ledger.dapr_state import (
    _BULK_GET_CHUNK_SIZE,
    _chunked_bulk_get,
    _first_write_item,
    _ledger_meta,
)
from dapr_ledger.errors import ConcurrentWriteError, PreconditionFailedError
from dapr_ledger.models import HeadAttestationEvent, StoredLedgerEntry
from dapr_ledger.publisher import EventPublisher, PublishableEvent
from dapr_ledger.storage import StoredEntry, _encode_seg, deserialize_stored_entry

logger = logging.getLogger("playground.loadtest_dapr_store_combined.storage")

VALID_DRAIN_SCOPES = ("owned", "lease", "all")


@dataclass
class OutboxStats:
    outbox_cas_writes: int = 0
    outbox_cas_retries: int = 0
    outbox_max_items: int = 0
    outbox_bytes_written: int = 0
    batch_marks: int = 0
    items_marked: int = 0

    def record_outbox_write(self, items: list[Any]) -> None:
        self.outbox_cas_writes += 1
        self.outbox_max_items = max(self.outbox_max_items, len(items))
        self.outbox_bytes_written += len(json.dumps(items, separators=(",", ":")).encode("utf-8"))

    def to_json(self) -> dict[str, int]:
        return {
            "outbox_cas_writes": self.outbox_cas_writes,
            "outbox_cas_retries": self.outbox_cas_retries,
            "outbox_max_items": self.outbox_max_items,
            "outbox_bytes_written": self.outbox_bytes_written,
            "batch_marks": self.batch_marks,
            "items_marked": self.items_marked,
        }


class CombinedDaprStateLedgerStorage(DaprStateLedgerStorage):
    """Per-stream outbox + optional inline mark bypass + batched per-stream outbox clearing."""

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        ignore_inline_mark_published: bool = True,
        mark_concurrency: int = 16,
        **kwargs: Any,
    ) -> None:
        super().__init__(store_name, **kwargs)
        self.ignore_inline_mark_published = ignore_inline_mark_published
        self.mark_concurrency = max(1, mark_concurrency)
        self._known_streams: set[tuple[str, str]] = set()
        self.stats = OutboxStats()

    def _unpub_stream_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:unpub-stream:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _lease_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:unpub-lease:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        max_retries = 5
        doc = {**record.model_dump(mode="json"), "published": False}
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, record.stream_key, record.version)
        hkey = self._head_key(ledger_id, record.stream_key)
        skey = self._streams_key(ledger_id)
        uskey = self._unpub_stream_key(ledger_id, record.stream_key)

        for attempt in range(max_retries):
            head, head_etag = await self._http.state_get(self.store_name, hkey, metadata=meta)
            self._check_head_continuity(head, record)
            if head is None:
                existing_v1, _ = await self._http.state_get(self.store_name, ekey, metadata=meta)
                if existing_v1 is not None:
                    raise ConcurrentWriteError(
                        f"Concurrent update detected for stream {record.stream_key!r}; retry."
                    )

            include_streams = False
            streams: list[str] = []
            streams_etag: str | None = None
            if head is None or (ledger_id, record.stream_key) not in self._known_streams:
                streams_raw, streams_etag = await self._http.state_get(
                    self.store_name, skey, metadata=meta
                )
                streams = list(streams_raw) if isinstance(streams_raw, list) else []
                include_streams = record.stream_key not in streams
                if include_streams:
                    streams.append(record.stream_key)
                    streams.sort()

            unpub_raw, us_etag = await self._http.state_get(self.store_name, uskey, metadata=meta)
            unpub_vers: list[int] = [
                v for v in (unpub_raw if isinstance(unpub_raw, list) else []) if isinstance(v, int)
            ]
            if record.version not in unpub_vers:
                unpub_vers.append(record.version)

            head_val = {"version": record.version, "entry_hash": record.entry_hash}
            ops: list[dict[str, Any]] = [
                {"operation": "upsert", "request": _first_write_item(ekey, doc, None)},
                {"operation": "upsert", "request": _first_write_item(hkey, head_val, head_etag)},
                {"operation": "upsert", "request": _first_write_item(uskey, unpub_vers, us_etag)},
            ]
            if include_streams:
                ops.append(
                    {
                        "operation": "upsert",
                        "request": _first_write_item(skey, streams, streams_etag),
                    }
                )

            try:
                self.stats.record_outbox_write(unpub_vers)
                await self._http.state_transaction(self.store_name, ops, metadata=meta)
                if head_etag is None:
                    committed, _ = await self._http.state_get(self.store_name, hkey, metadata=meta)
                    if committed != head_val:
                        raise ConcurrentWriteError(
                            f"Concurrent genesis write for stream {record.stream_key!r}; retry."
                        )
                self._known_streams.add((ledger_id, record.stream_key))
                return record
            except PreconditionFailedError as exc:
                self.stats.outbox_cas_retries += 1
                self._known_streams.discard((ledger_id, record.stream_key))
                current_head, _ = await self._http.state_get(self.store_name, hkey, metadata=meta)
                if current_head != head or attempt == max_retries - 1:
                    raise ConcurrentWriteError(
                        f"Concurrent update detected for stream {record.stream_key!r}; retry."
                    ) from exc

        raise ConcurrentWriteError(  # pragma: no cover
            f"Concurrent update detected for stream {record.stream_key!r}; retry."
        )

    async def _mark_entry_published(
        self, ledger_id: str, stream_key: str, version: int, meta: dict[str, str]
    ) -> None:
        ekey = self._entry_key(ledger_id, stream_key, version)
        for attempt in range(5):
            doc, etag = await self._http.state_get(self.store_name, ekey, metadata=meta)
            if not isinstance(doc, dict) or doc.get("published") is True:
                return
            doc["published"] = True
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(ekey, doc, etag)], metadata=meta
                )
                return
            except PreconditionFailedError:
                if attempt == 4:
                    raise

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        if self.ignore_inline_mark_published:
            return
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, stream_key, version)
        uskey = self._unpub_stream_key(ledger_id, stream_key)
        for attempt in range(5):
            doc, e_etag = await self._http.state_get(self.store_name, ekey, metadata=meta)
            unpub_raw, us_etag = await self._http.state_get(self.store_name, uskey, metadata=meta)

            ops: list[dict[str, Any]] = []
            if isinstance(doc, dict) and doc.get("published") is not True:
                doc["published"] = True
                ops.append({"operation": "upsert", "request": _first_write_item(ekey, doc, e_etag)})

            current: list[Any] = list(unpub_raw) if isinstance(unpub_raw, list) else []
            filtered = [v for v in current if v != version]
            removing_outbox = len(filtered) != len(current)
            if removing_outbox:
                ops.append(
                    {"operation": "upsert", "request": _first_write_item(uskey, filtered, us_etag)}
                )

            if not ops:
                return
            try:
                if removing_outbox:
                    self.stats.record_outbox_write(filtered)
                await self._http.state_transaction(self.store_name, ops, metadata=meta)
                if removing_outbox:
                    self.stats.items_marked += 1
                return
            except PreconditionFailedError:
                if removing_outbox:
                    self.stats.outbox_cas_retries += 1
                if attempt == 4:
                    raise

    async def mark_published_stream_batch(
        self, ledger_id: str, stream_key: str, versions: list[int]
    ) -> None:
        done_vers = set(versions)
        if not done_vers:
            return
        meta = _ledger_meta(ledger_id)
        sem = asyncio.Semaphore(self.mark_concurrency)

        async def _mark_one(ver: int) -> None:
            async with sem:
                await self._mark_entry_published(ledger_id, stream_key, ver, meta)

        await asyncio.gather(*(_mark_one(ver) for ver in sorted(done_vers)))

        uskey = self._unpub_stream_key(ledger_id, stream_key)
        max_retries = 10
        for attempt in range(max_retries):
            raw, etag = await self._http.state_get(self.store_name, uskey, metadata=meta)
            current: list[Any] = list(raw) if isinstance(raw, list) else []
            filtered = [v for v in current if v not in done_vers]
            if len(filtered) == len(current):
                break
            try:
                self.stats.record_outbox_write(filtered)
                await self._http.state_save(
                    self.store_name, [_first_write_item(uskey, filtered, etag)], metadata=meta
                )
                break
            except PreconditionFailedError:
                self.stats.outbox_cas_retries += 1
                if attempt == max_retries - 1:
                    raise

        self.stats.batch_marks += 1
        self.stats.items_marked += len(done_vers)

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        meta = _ledger_meta(ledger_id)
        lkey = self._lease_key(ledger_id, stream_key)
        now = time.time()
        raw, etag = await self._http.state_get(self.store_name, lkey, metadata=meta)
        if isinstance(raw, dict):
            cur_owner = raw.get("owner")
            expires_at = raw.get("expires_at")
            if (
                cur_owner != owner
                and isinstance(expires_at, (int, float))
                and not isinstance(expires_at, bool)
                and expires_at > now
            ):
                return False
        payload = {"owner": owner, "expires_at": now + ttl_seconds}
        try:
            await self._http.state_save(
                self.store_name, [_first_write_item(lkey, payload, etag)], metadata=meta
            )
            return True
        except PreconditionFailedError:
            return False

    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
    ) -> list[StoredEntry]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        streams = (
            sorted(set(stream_keys))
            if stream_keys is not None
            else await self.list_stream_keys(ledger_id)
        )
        if not streams:
            return []
        meta = _ledger_meta(ledger_id)
        us_keys = [self._unpub_stream_key(ledger_id, sk) for sk in streams]
        fetched_unpub = await _chunked_bulk_get(self._http, self.store_name, us_keys, metadata=meta)

        pairs: set[tuple[str, int]] = set()
        for sk, uskey in zip(streams, us_keys, strict=True):
            raw_vers = fetched_unpub.get(uskey)
            if not isinstance(raw_vers, list):
                continue
            for ver in raw_vers:
                if isinstance(ver, int) and not isinstance(ver, bool):
                    pairs.add((sk, ver))
        if not pairs:
            return []

        keys = [self._entry_key(ledger_id, sk, ver) for sk, ver in sorted(pairs)]
        chunk_size = (
            min(_BULK_GET_CHUNK_SIZE, max(limit, 64)) if limit is not None else _BULK_GET_CHUNK_SIZE
        )
        entries: list[StoredEntry] = []
        for start in range(0, len(keys), chunk_size):
            batch_keys = keys[start : start + chunk_size]
            fetched = await _chunked_bulk_get(
                self._http, self.store_name, batch_keys, metadata=meta
            )
            for k in batch_keys:
                doc = fetched.get(k)
                if isinstance(doc, dict) and doc.get("published") is False:
                    entries.append(deserialize_stored_entry(doc))
                    if limit is not None and len(entries) >= limit:
                        return entries
        return entries


class BackgroundOnlyInlinePublisher:
    """Forwards HeadAttestationEvents inline while deferring LedgerEntryAppendedEvents."""

    def __init__(self, real_publisher: EventPublisher) -> None:
        self._real = real_publisher

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            await self._real.publish(topic, event)
            return
        return None


async def retry_unpublished_per_stream_batched(
    ledger: Ledger[Any],
    storage: CombinedDaprStateLedgerStorage,
    publisher: EventPublisher,
    *,
    stream_keys: Sequence[str] | None = None,
    drain_scope: str = "owned",
    worker_id: str = "",
    lease_ttl_seconds: float = 15.0,
    batch_size: int = 200,
    stream_batch_size: int = 50,
    publish_concurrency: int = 16,
) -> int:
    """Publish unpublished entries strictly FIFO per stream and clear each stream in a batch CAS."""
    if drain_scope not in VALID_DRAIN_SCOPES:
        raise ValueError(f"drain_scope must be one of {VALID_DRAIN_SCOPES}")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if stream_batch_size < 1:
        raise ValueError("stream_batch_size must be >= 1")

    target_streams = stream_keys if drain_scope == "owned" else None
    retried = 0
    failed: set[tuple[str, Any]] = set()
    sem = asyncio.Semaphore(max(1, publish_concurrency))

    while True:
        query_limit = batch_size + len(failed)
        docs = await storage.list_unpublished(
            ledger.ledger_id,
            limit=query_limit,
            stream_keys=target_streams,
        )
        if not docs:
            break

        by_stream: dict[str, list[tuple[int, Any]]] = defaultdict(list)
        attempted = 0
        for raw in docs:
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            sk = str(doc.get("stream_key", ""))
            raw_ver = doc.get("version")
            ver_key: Any = (
                raw_ver
                if isinstance(raw_ver, int) and not isinstance(raw_ver, bool)
                else f"corrupt:{raw_ver!r}"
            )
            key = (sk, ver_key)
            if key in failed:
                continue
            attempted += 1
            if not isinstance(ver_key, int) or ver_key < 1:
                failed.add(key)
                logger.warning("Skipping invalid unpublished entry %s v%r", sk, raw_ver)
                continue
            by_stream[sk].append((ver_key, raw))

        if attempted == 0 or not by_stream:
            break

        active_queues: dict[str, list[tuple[int, Any]]] = {}
        if drain_scope == "lease":

            async def _acquire(
                sk: str, items: list[tuple[int, Any]]
            ) -> tuple[str, list[tuple[int, Any]] | None]:
                ok = await storage.try_acquire_stream_lease(
                    ledger.ledger_id,
                    sk,
                    worker_id or "worker",
                    ttl_seconds=lease_ttl_seconds,
                )
                return sk, (sorted(items, key=lambda x: x[0]) if ok else None)

            lease_results = await asyncio.gather(
                *(_acquire(sk, items) for sk, items in by_stream.items())
            )
            for sk, q in lease_results:
                if q:
                    active_queues[sk] = q
        else:
            for sk, items in by_stream.items():
                active_queues[sk] = sorted(items, key=lambda x: x[0])

        if not active_queues:
            break

        pending_marks: dict[str, list[int]] = defaultdict(list)
        batch_published = 0

        async def _publish_one(sk: str, ver: int, raw_entry: Any) -> tuple[str, int, bool]:
            async with sem:
                try:
                    event = ledger._build_event(raw_entry)  # noqa: SLF001
                    await publisher.publish(ledger.topic_name, event)
                    return sk, ver, True
                except Exception as exc:
                    logger.warning("Combined retry publish failed for %s v%s: %s", sk, ver, exc)
                    return sk, ver, False

        while active_queues:
            wave = [(sk, q.pop(0)) for sk, q in active_queues.items()]
            wave_results = await asyncio.gather(
                *(_publish_one(sk, ver, raw_entry) for sk, (ver, raw_entry) in wave)
            )
            flush_tasks: list[Any] = []
            for sk, ver, ok in wave_results:
                if not ok:
                    failed.add((sk, ver))
                    active_queues.pop(sk, None)
                    if pending_marks[sk]:
                        vers = pending_marks.pop(sk)
                        batch_published += len(vers)
                        flush_tasks.append(
                            storage.mark_published_stream_batch(ledger.ledger_id, sk, vers)
                        )
                    continue
                pending_marks[sk].append(ver)
                if len(pending_marks[sk]) >= stream_batch_size:
                    vers = pending_marks.pop(sk)
                    batch_published += len(vers)
                    flush_tasks.append(
                        storage.mark_published_stream_batch(ledger.ledger_id, sk, vers)
                    )
                if not active_queues.get(sk):
                    active_queues.pop(sk, None)
            if flush_tasks:
                await asyncio.gather(*flush_tasks)

        remaining_flushes = [(sk, vers) for sk, vers in pending_marks.items() if vers]
        if remaining_flushes:
            batch_published += sum(len(vers) for _, vers in remaining_flushes)
            await asyncio.gather(
                *(
                    storage.mark_published_stream_batch(ledger.ledger_id, sk, vers)
                    for sk, vers in remaining_flushes
                )
            )

        retried += batch_published

        if len(docs) < query_limit or batch_published == 0:
            break

    return retried
