"""Combined DaprStateLedgerStorage: immutable entries + per-stream pub-cursor + bg batch."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from dapr_ledger import DaprStateLedgerStorage, Ledger
from dapr_ledger.dapr_state import (
    _BULK_GET_CHUNK_SIZE,
    _chunked_bulk_get,
    _first_write_item,
    _ledger_meta,
    _parse_head_version,
)
from dapr_ledger.errors import ConcurrentWriteError, PreconditionFailedError
from dapr_ledger.models import HeadAttestationEvent, StoredLedgerEntry
from dapr_ledger.publisher import EventPublisher, PublishableEvent
from dapr_ledger.storage import StoredEntry, _encode_seg, deserialize_stored_entry

logger = logging.getLogger("playground.loadtest_dapr_store_combined.storage")

VALID_DRAIN_SCOPES = ("owned", "lease", "all")


def _is_valid_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_pub_cursor(raw: Any) -> tuple[int, set[int]]:
    if not isinstance(raw, dict):
        return 0, set()
    pt_raw = raw.get("published_through")
    pt = pt_raw if _is_valid_int(pt_raw) and pt_raw >= 0 else 0
    extra_raw = raw.get("extra")
    extra: set[int] = set()
    if isinstance(extra_raw, list):
        for v in extra_raw:
            if _is_valid_int(v) and v > pt:
                extra.add(v)
    return pt, extra


def _advance_pub_cursor(
    published_through: int, extra: set[int], versions: Iterable[int]
) -> tuple[int, set[int], bool]:
    new_pt = published_through
    new_extra = set(extra)
    for v in versions:
        if _is_valid_int(v) and v > new_pt:
            new_extra.add(v)
    while (new_pt + 1) in new_extra:
        new_extra.remove(new_pt + 1)
        new_pt += 1
    changed = (new_pt != published_through) or (new_extra != extra)
    return new_pt, new_extra, changed


def _serialize_pub_cursor(published_through: int, extra: set[int]) -> dict[str, Any]:
    if extra:
        return {"published_through": published_through, "extra": sorted(extra)}
    return {"published_through": published_through}


@dataclass
class OutboxStats:
    outbox_cas_writes: int = 0
    outbox_cas_retries: int = 0
    outbox_max_items: int = 0
    outbox_bytes_written: int = 0
    batch_marks: int = 0
    items_marked: int = 0

    def record_cursor_write(self, payload: dict[str, Any], extra_len: int) -> None:
        self.outbox_cas_writes += 1
        self.outbox_max_items = max(self.outbox_max_items, extra_len)
        self.outbox_bytes_written += len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))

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
    """Immutable entries + per-stream published watermark cursor (pub-cursor)."""

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        ignore_inline_mark_published: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(store_name, **kwargs)
        self.ignore_inline_mark_published = ignore_inline_mark_published
        self._known_streams: set[tuple[str, str]] = set()
        self.stats = OutboxStats()

    def _pub_cursor_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:pub-cursor:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _lease_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:unpub-lease:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        max_retries = 5
        doc = record.model_dump(mode="json")
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, record.stream_key, record.version)
        hkey = self._head_key(ledger_id, record.stream_key)
        skey = self._streams_key(ledger_id)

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

            head_val = {"version": record.version, "entry_hash": record.entry_hash}
            ops: list[dict[str, Any]] = [
                {"operation": "upsert", "request": _first_write_item(ekey, doc, None)},
                {"operation": "upsert", "request": _first_write_item(hkey, head_val, head_etag)},
            ]
            if include_streams:
                ops.append(
                    {
                        "operation": "upsert",
                        "request": _first_write_item(skey, streams, streams_etag),
                    }
                )

            try:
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
                self._known_streams.discard((ledger_id, record.stream_key))
                current_head, _ = await self._http.state_get(self.store_name, hkey, metadata=meta)
                if current_head != head or attempt == max_retries - 1:
                    raise ConcurrentWriteError(
                        f"Concurrent update detected for stream {record.stream_key!r}; retry."
                    ) from exc

        raise ConcurrentWriteError(  # pragma: no cover
            f"Concurrent update detected for stream {record.stream_key!r}; retry."
        )

    async def _advance_cursor_cas(
        self,
        ledger_id: str,
        stream_key: str,
        versions: Iterable[int],
        *,
        count_batch: bool,
    ) -> int:
        meta = _ledger_meta(ledger_id)
        ckey = self._pub_cursor_key(ledger_id, stream_key)
        vers_tuple = tuple(versions)
        max_retries = 10
        marked = 0
        for attempt in range(max_retries):
            raw, etag = await self._http.state_get(self.store_name, ckey, metadata=meta)
            pt, extra = _parse_pub_cursor(raw)
            new_pt, new_extra, changed = _advance_pub_cursor(pt, extra, vers_tuple)
            if not changed:
                break
            payload = _serialize_pub_cursor(new_pt, new_extra)
            try:
                self.stats.record_cursor_write(payload, len(new_extra))
                await self._http.state_save(
                    self.store_name, [_first_write_item(ckey, payload, etag)], metadata=meta
                )
                marked = len(vers_tuple)
                break
            except PreconditionFailedError:
                self.stats.outbox_cas_retries += 1
                if attempt == max_retries - 1:
                    raise
        if count_batch:
            self.stats.batch_marks += 1
            self.stats.items_marked += len(vers_tuple)
        elif marked:
            self.stats.items_marked += 1
        return marked

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        if self.ignore_inline_mark_published:
            return
        await self._advance_cursor_cas(ledger_id, stream_key, [version], count_batch=False)

    async def mark_published_stream_batch(
        self, ledger_id: str, stream_key: str, versions: list[int]
    ) -> None:
        done_vers = sorted({v for v in versions if _is_valid_int(v) and v >= 1})
        if not done_vers:
            return
        await self._advance_cursor_cas(ledger_id, stream_key, done_vers, count_batch=True)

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
        head_keys = [self._head_key(ledger_id, sk) for sk in streams]
        cursor_keys = [self._pub_cursor_key(ledger_id, sk) for sk in streams]
        fetched_meta = await _chunked_bulk_get(
            self._http, self.store_name, head_keys + cursor_keys, metadata=meta
        )

        behind: list[tuple[str, int, int, set[int]]] = []
        for sk, hkey, ckey in zip(streams, head_keys, cursor_keys, strict=True):
            head_ver = _parse_head_version(fetched_meta.get(hkey))
            if head_ver is None:
                continue
            pt, extra = _parse_pub_cursor(fetched_meta.get(ckey))
            if pt < head_ver:
                behind.append((sk, pt, head_ver, extra))
        if not behind:
            return []

        pairs: list[tuple[str, int]] = []
        if limit is None:
            for sk, pt, head_ver, extra in behind:
                for ver in range(pt + 1, head_ver + 1):
                    if ver not in extra:
                        pairs.append((sk, ver))
        else:
            active = [[sk, pt + 1, head_ver, extra] for sk, pt, head_ver, extra in behind]
            while active and len(pairs) < limit:
                next_active: list[list[Any]] = []
                for state in active:
                    sk, cur_v, head_ver, extra = state
                    while cur_v <= head_ver and cur_v in extra:
                        cur_v += 1
                    if cur_v <= head_ver:
                        pairs.append((sk, cur_v))
                        state[1] = cur_v + 1
                        if state[1] <= head_ver:
                            next_active.append(state)
                        if len(pairs) >= limit:
                            break
                active = next_active

        if not pairs:
            return []

        keys = [self._entry_key(ledger_id, sk, ver) for sk, ver in pairs]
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
                if isinstance(doc, dict):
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
    """Publish unpublished entries strictly FIFO per stream and clear each stream via pub-cursor."""
    if drain_scope not in VALID_DRAIN_SCOPES:
        raise ValueError(f"drain_scope must be one of {VALID_DRAIN_SCOPES}")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if stream_batch_size < 1:
        raise ValueError("stream_batch_size must be >= 1")

    target_streams = (
        list(stream_keys) if drain_scope == "owned" and stream_keys is not None else None
    )
    retried = 0
    failed: set[tuple[str, Any]] = set()
    failed_streams: set[str] = set()
    sem = asyncio.Semaphore(max(1, publish_concurrency))

    while True:
        query_streams = (
            [s for s in target_streams if s not in failed_streams]
            if target_streams is not None
            else None
        )
        if target_streams is not None and not query_streams:
            break
        query_limit = batch_size + len(failed)
        docs = await storage.list_unpublished(
            ledger.ledger_id,
            limit=query_limit,
            stream_keys=query_streams,
        )
        if not docs:
            break

        by_stream: dict[str, list[tuple[int, Any]]] = defaultdict(list)
        attempted = 0
        for raw in docs:
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            sk = str(doc.get("stream_key", ""))
            raw_ver = doc.get("version")
            ver_key: Any = raw_ver if _is_valid_int(raw_ver) else f"corrupt:{raw_ver!r}"
            key = (sk, ver_key)
            if sk in failed_streams or key in failed:
                continue
            attempted += 1
            if not isinstance(ver_key, int) or ver_key < 1:
                failed.add(key)
                failed_streams.add(sk)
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
                    failed_streams.add(sk)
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
