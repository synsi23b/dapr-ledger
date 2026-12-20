"""Experimental sharded/per-stream outbox implementations for DaprStateLedgerStorage."""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass
from typing import Any

from dapr_ledger import DaprStateLedgerStorage
from dapr_ledger.dapr_state import (
    _BULK_GET_CHUNK_SIZE,
    _chunked_bulk_get,
    _first_write_item,
    _ledger_meta,
    _update_index_list,
)
from dapr_ledger.errors import ConcurrentWriteError, PreconditionFailedError
from dapr_ledger.models import StoredLedgerEntry
from dapr_ledger.storage import StoredEntry, _encode_seg, deserialize_stored_entry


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


class PerStreamDaprStateLedgerStorage(DaprStateLedgerStorage):
    """DaprStateLedgerStorage using a per-stream outbox key instead of a ledger-wide list."""

    def __init__(self, store_name: str = "statestore", **kwargs: Any) -> None:
        super().__init__(store_name, **kwargs)
        self._known_streams: set[tuple[str, str]] = set()
        self.stats = OutboxStats()

    def _unpub_stream_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:unpub-stream:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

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

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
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

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        streams = await self.list_stream_keys(ledger_id)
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


class BucketedDaprStateLedgerStorage(DaprStateLedgerStorage):
    """DaprStateLedgerStorage sharding the outbox across K fixed hash buckets."""

    def __init__(self, store_name: str = "statestore", *, num_buckets: int = 16, **kwargs: Any):
        if num_buckets < 1:
            raise ValueError("num_buckets must be >= 1")
        super().__init__(store_name, **kwargs)
        self.num_buckets = num_buckets
        self._known_streams: set[tuple[str, str]] = set()
        self.stats = OutboxStats()

    def _bucket_index(self, stream_key: str) -> int:
        return zlib.crc32(stream_key.encode("utf-8")) % self.num_buckets

    def _bucket_key_by_idx(self, ledger_id: str, idx: int) -> str:
        return f"{self.key_prefix}:unpub-bucket:{_encode_seg(ledger_id)}:{idx:02d}"

    def _bucket_key(self, ledger_id: str, stream_key: str) -> str:
        return self._bucket_key_by_idx(ledger_id, self._bucket_index(stream_key))

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        max_retries = 5
        doc = {**record.model_dump(mode="json"), "published": False}
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, record.stream_key, record.version)
        hkey = self._head_key(ledger_id, record.stream_key)
        skey = self._streams_key(ledger_id)
        bkey = self._bucket_key(ledger_id, record.stream_key)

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

            unpub_raw, unpub_etag = await self._http.state_get(self.store_name, bkey, metadata=meta)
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
                {"operation": "upsert", "request": _first_write_item(bkey, unpub, unpub_etag)},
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

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, stream_key, version)
        for attempt in range(5):
            doc, etag = await self._http.state_get(self.store_name, ekey, metadata=meta)
            if not isinstance(doc, dict) or doc.get("published") is True:
                break
            doc["published"] = True
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(ekey, doc, etag)], metadata=meta
                )
                break
            except PreconditionFailedError:
                if attempt == 4:
                    raise

        bkey = self._bucket_key(ledger_id, stream_key)
        for attempt in range(5):
            raw, etag = await self._http.state_get(self.store_name, bkey, metadata=meta)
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
                    self.store_name, [_first_write_item(bkey, filtered, etag)], metadata=meta
                )
                self.stats.items_marked += 1
                return
            except PreconditionFailedError:
                self.stats.outbox_cas_retries += 1
                if attempt == 4:
                    raise

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        meta = _ledger_meta(ledger_id)
        bucket_keys = [self._bucket_key_by_idx(ledger_id, i) for i in range(self.num_buckets)]
        fetched_buckets = await _chunked_bulk_get(
            self._http, self.store_name, bucket_keys, metadata=meta
        )
        pairs: set[tuple[str, int]] = set()
        for bkey in bucket_keys:
            raw_list = fetched_buckets.get(bkey)
            if not isinstance(raw_list, list):
                continue
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                sk, ver = item.get("stream_key"), item.get("version")
                if isinstance(sk, str) and isinstance(ver, int) and not isinstance(ver, bool):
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


class InstrumentedBaselineDaprStateLedgerStorage(DaprStateLedgerStorage):
    """Stock single-key DaprStateLedgerStorage instrumented with OutboxStats."""

    def __init__(self, store_name: str = "statestore", **kwargs: Any) -> None:
        super().__init__(store_name, **kwargs)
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

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        meta = _ledger_meta(ledger_id)
        ekey = self._entry_key(ledger_id, stream_key, version)
        for attempt in range(5):
            doc, etag = await self._http.state_get(self.store_name, ekey, metadata=meta)
            if not isinstance(doc, dict) or doc.get("published") is True:
                break
            doc["published"] = True
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(ekey, doc, etag)], metadata=meta
                )
                break
            except PreconditionFailedError:
                if attempt == 4:
                    raise

        def _remove_published(unpub: list[Any]) -> list[Any] | None:
            filtered = [
                x
                for x in unpub
                if not (
                    isinstance(x, dict)
                    and x.get("stream_key") == stream_key
                    and x.get("version") == version
                )
            ]
            if len(filtered) == len(unpub):
                return None
            self.stats.record_outbox_write(filtered)
            return filtered

        try:
            await _update_index_list(
                self._http,
                self.store_name,
                self._unpublished_key(ledger_id),
                _remove_published,
                metadata=meta,
            )
            self.stats.items_marked += 1
        except PreconditionFailedError:
            self.stats.outbox_cas_retries += 1
            raise


VALID_STRATEGIES = ("per_stream", "buckets", "baseline")


def make_sharded_storage(
    strategy: str,
    *,
    store_name: str,
    dapr_http_url: str,
    timeout_seconds: float = 10.0,
    num_buckets: int = 16,
    **kwargs: Any,
) -> DaprStateLedgerStorage:
    cleaned = strategy.strip().lower()
    if cleaned == "per_stream":
        return PerStreamDaprStateLedgerStorage(
            store_name=store_name,
            dapr_http_url=dapr_http_url,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )
    if cleaned == "buckets":
        return BucketedDaprStateLedgerStorage(
            store_name=store_name,
            dapr_http_url=dapr_http_url,
            timeout_seconds=timeout_seconds,
            num_buckets=num_buckets,
            **kwargs,
        )
    if cleaned == "baseline":
        return InstrumentedBaselineDaprStateLedgerStorage(
            store_name=store_name,
            dapr_http_url=dapr_http_url,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )
    raise ValueError(
        f"Unsupported LOADTEST_OUTBOX_STRATEGY {strategy!r}; expected one of {VALID_STRATEGIES}"
    )
