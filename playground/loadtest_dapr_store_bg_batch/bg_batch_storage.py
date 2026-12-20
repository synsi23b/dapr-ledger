"""Experimental DaprStateLedgerStorage with background-only publish and batched mark_published."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from dapr_ledger import DaprStateLedgerStorage, Ledger
from dapr_ledger.dapr_state import _first_write_item, _ledger_meta
from dapr_ledger.errors import ConcurrentWriteError, PreconditionFailedError
from dapr_ledger.models import HeadAttestationEvent, StoredLedgerEntry
from dapr_ledger.publisher import EventPublisher, PublishableEvent

logger = logging.getLogger("playground.loadtest_dapr_store_bg_batch.storage")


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


class BatchDaprStateLedgerStorage(DaprStateLedgerStorage):
    """DaprStateLedgerStorage with optional inline mark bypass and batched outbox clearing."""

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
        self.stats = OutboxStats()

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        max_retries = 5
        doc = {**record.model_dump(mode="json"), "published": False}
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, record.stream_key, record.version)
        hkey = self._head_key(ledger_id, record.stream_key)
        skey = self._streams_key(ledger_id)
        ukey = self._unpublished_key(ledger_id)

        for attempt in range(max_retries):
            head, head_etag = await self._http.state_get(self.store_name, hkey, metadata=meta)
            self._check_head_continuity(head, record)
            if head is None:
                existing_v1, _ = await self._http.state_get(self.store_name, ekey, metadata=meta)
                if existing_v1 is not None:
                    raise ConcurrentWriteError(
                        f"Concurrent update detected for stream {record.stream_key!r}; retry."
                    )

            streams_raw, streams_etag = await self._http.state_get(
                self.store_name, skey, metadata=meta
            )
            streams: list[str] = list(streams_raw) if isinstance(streams_raw, list) else []
            include_streams = record.stream_key not in streams
            if include_streams:
                streams.append(record.stream_key)
                streams.sort()

            unpub_raw, unpub_etag = await self._http.state_get(self.store_name, ukey, metadata=meta)
            unpub: list[Any] = list(unpub_raw) if isinstance(unpub_raw, list) else []
            if not any(
                isinstance(item, dict)
                and item.get("stream_key") == record.stream_key
                and item.get("version") == record.version
                for item in unpub
            ):
                unpub.append({"stream_key": record.stream_key, "version": record.version})

            head_val = {"version": record.version, "entry_hash": record.entry_hash}
            ops: list[dict[str, Any]] = [
                {"operation": "upsert", "request": _first_write_item(ekey, doc, None)},
                {"operation": "upsert", "request": _first_write_item(hkey, head_val, head_etag)},
                {"operation": "upsert", "request": _first_write_item(ukey, unpub, unpub_etag)},
            ]
            if include_streams:
                ops.append(
                    {
                        "operation": "upsert",
                        "request": _first_write_item(skey, streams, streams_etag),
                    }
                )

            try:
                self.stats.record_outbox_write(unpub)
                await self._http.state_transaction(self.store_name, ops, metadata=meta)
                if head_etag is None:
                    committed, _ = await self._http.state_get(self.store_name, hkey, metadata=meta)
                    if committed != head_val:
                        raise ConcurrentWriteError(
                            f"Concurrent genesis write for stream {record.stream_key!r}; retry."
                        )
                return record
            except PreconditionFailedError as exc:
                self.stats.outbox_cas_retries += 1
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
        await self._mark_entry_published(ledger_id, stream_key, version, meta)
        ukey = self._unpublished_key(ledger_id)
        for attempt in range(5):
            raw, etag = await self._http.state_get(self.store_name, ukey, metadata=meta)
            current: list[Any] = list(raw) if isinstance(raw, list) else []
            filtered = [
                x
                for x in current
                if not (
                    isinstance(x, dict)
                    and x.get("stream_key") == stream_key
                    and x.get("version") == version
                )
            ]
            if len(filtered) == len(current):
                return
            try:
                self.stats.record_outbox_write(filtered)
                await self._http.state_save(
                    self.store_name, [_first_write_item(ukey, filtered, etag)], metadata=meta
                )
                self.stats.items_marked += 1
                return
            except PreconditionFailedError:
                self.stats.outbox_cas_retries += 1
                if attempt == 4:
                    raise

    async def mark_published_batch(self, ledger_id: str, items: list[tuple[str, int]]) -> None:
        done_set = set(items)
        if not done_set:
            return
        meta = _ledger_meta(ledger_id)
        sem = asyncio.Semaphore(self.mark_concurrency)

        async def _mark_one(sk: str, ver: int) -> None:
            async with sem:
                await self._mark_entry_published(ledger_id, sk, ver, meta)

        await asyncio.gather(*(_mark_one(sk, ver) for sk, ver in sorted(done_set)))

        ukey = self._unpublished_key(ledger_id)
        max_retries = 10
        for attempt in range(max_retries):
            raw, etag = await self._http.state_get(self.store_name, ukey, metadata=meta)
            current: list[Any] = list(raw) if isinstance(raw, list) else []
            filtered = [
                x
                for x in current
                if not (isinstance(x, dict) and (x.get("stream_key"), x.get("version")) in done_set)
            ]
            if len(filtered) == len(current):
                break
            try:
                self.stats.record_outbox_write(filtered)
                await self._http.state_save(
                    self.store_name, [_first_write_item(ukey, filtered, etag)], metadata=meta
                )
                break
            except PreconditionFailedError:
                self.stats.outbox_cas_retries += 1
                if attempt == max_retries - 1:
                    raise

        self.stats.batch_marks += 1
        self.stats.items_marked += len(done_set)


class BackgroundOnlyInlinePublisher:
    """Forwards HeadAttestationEvents inline while deferring LedgerEntryAppendedEvents."""

    def __init__(self, real_publisher: EventPublisher) -> None:
        self._real = real_publisher

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            await self._real.publish(topic, event)
            return
        return None


async def retry_unpublished_batched(
    ledger: Ledger[Any],
    storage: BatchDaprStateLedgerStorage,
    publisher: EventPublisher,
    *,
    batch_size: int = 200,
    publish_concurrency: int = 16,
) -> int:
    """Publish unpublished entries in parallel across streams and clear the outbox in one CAS."""
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    retried = 0
    failed: set[tuple[str, Any]] = set()
    sem = asyncio.Semaphore(max(1, publish_concurrency))

    while True:
        query_limit = batch_size + len(failed)
        docs = await storage.list_unpublished(ledger.ledger_id, limit=query_limit)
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

        succeeded: list[tuple[str, int]] = []

        async def _publish_stream(sk: str, items: list[tuple[int, Any]]) -> list[tuple[str, int]]:
            stream_ok: list[tuple[str, int]] = []
            async with sem:
                for ver, raw_entry in sorted(items, key=lambda x: x[0]):
                    try:
                        event = ledger._build_event(raw_entry)  # noqa: SLF001
                        await publisher.publish(ledger.topic_name, event)
                        stream_ok.append((sk, ver))
                    except Exception as exc:
                        failed.add((sk, ver))
                        logger.warning("Batch retry publish failed for %s v%s: %s", sk, ver, exc)
                        break
            return stream_ok

        per_stream_results = await asyncio.gather(
            *(_publish_stream(sk, items) for sk, items in by_stream.items())
        )
        for chunk in per_stream_results:
            succeeded.extend(chunk)

        if not succeeded:
            break

        await storage.mark_published_batch(ledger.ledger_id, succeeded)
        retried += len(succeeded)

        if len(docs) < query_limit:
            break

    return retried
