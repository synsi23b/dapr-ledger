from __future__ import annotations

import logging
import math
import time
from collections.abc import Callable, Collection, Iterable, Sequence
from typing import Any, TypeVar

import httpx2
from pydantic import ValidationError

from dapr_ledger.dapr_http import DaprHttpClient, _DaprClientMixin
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    ConcurrentWriteError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    StreamSnapshot,
)
from dapr_ledger.storage import (
    StoredEntry,
    _encode_seg,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    parse_cursor_payload,
    validate_append_continuity,
)

logger = logging.getLogger(__name__)
_BULK_GET_CHUNK_SIZE = 500
_TModel = TypeVar("_TModel", StreamCursor, SecurityIncident)


def _parse_models(
    pairs: list[tuple[str, Any]], model_cls: type[_TModel], label: str
) -> list[_TModel]:
    out: list[_TModel] = []
    for k, data in pairs:
        if not isinstance(data, dict):
            continue
        try:
            out.append(model_cls.model_validate(data))
        except ValidationError as exc:
            logger.warning("Skipping corrupted %s %s: %s", label, k, exc)
    return out


def _ledger_meta(ledger_id: str) -> dict[str, str]:
    return {"partitionKey": ledger_id}


async def _chunked_bulk_get(
    http: DaprHttpClient,
    store_name: str,
    keys: list[str],
    *,
    metadata: dict[str, str] | None = None,
) -> dict[str, Any]:
    fetched: dict[str, Any] = {}
    for start in range(0, len(keys), _BULK_GET_CHUNK_SIZE):
        fetched.update(
            await http.state_bulk_get(
                store_name, keys[start : start + _BULK_GET_CHUNK_SIZE], metadata=metadata
            )
        )
    return fetched


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_head_version(head: Any) -> int | None:
    if not isinstance(head, dict):
        return None
    ver = head.get("version")
    if _is_int(ver) and ver >= 1:
        return ver
    return None


def _parse_pub_cursor(raw: Any) -> tuple[int, set[int]]:
    if not isinstance(raw, dict):
        return 0, set()
    pt_raw = raw.get("published_through")
    pt = pt_raw if _is_int(pt_raw) and pt_raw >= 0 else 0
    extra_raw = raw.get("extra")
    extra = (
        {v for v in extra_raw if _is_int(v) and v > pt} if isinstance(extra_raw, list) else set()
    )
    return pt, extra


def _advance_pub_cursor(
    pt: int, extra: set[int], versions: Iterable[int]
) -> tuple[int, set[int], bool]:
    new_pt, new_extra = pt, set(extra)
    for v in versions:
        if _is_int(v) and v > new_pt:
            new_extra.add(v)
    while (new_pt + 1) in new_extra:
        new_extra.remove(new_pt + 1)
        new_pt += 1
    return new_pt, new_extra, (new_pt != pt or new_extra != extra)


def _serialize_pub_cursor(pt: int, extra: set[int]) -> dict[str, Any]:
    if extra:
        return {"published_through": pt, "extra": sorted(extra)}
    return {"published_through": pt}


def _first_write_item(key: str, value: Any, etag: str | None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "key": key,
        "value": value,
        "options": {"concurrency": "first-write", "consistency": "strong"},
    }
    if etag is not None:
        item["etag"] = etag
    return item


async def _update_index_list(
    http: DaprHttpClient,
    store_name: str,
    index_key: str,
    mutate: Callable[[list[Any]], list[Any] | None],
    *,
    metadata: dict[str, str] | None = None,
    max_retries: int = 5,
) -> None:
    """Apply a conditional ETag compare-and-swap update to a JSON list index key."""
    for attempt in range(max_retries):
        raw, etag = await http.state_get(store_name, index_key, metadata=metadata)
        current: list[Any] = list(raw) if isinstance(raw, list) else []
        updated = mutate(current)
        if updated is None:
            return
        try:
            await http.state_save(
                store_name,
                [_first_write_item(index_key, updated, etag)],
                metadata=metadata,
            )
            return
        except PreconditionFailedError:
            if attempt == max_retries - 1:
                raise


class DaprStateLedgerStorage(_DaprClientMixin):
    """Transactional LedgerStorage backed by Dapr State Management (/transaction + ETag)."""

    prefers_outbox_publish: bool = True
    supports_stream_filter: bool = True

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        key_prefix: str = "dapr-ledger",
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self.store_name = store_name
        self.key_prefix = key_prefix
        self._known_streams: set[tuple[str, str]] = set()
        self._lease_cache: dict[tuple[str, str], tuple[str, float]] = {}
        self._http = DaprHttpClient(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
        )

    def _head_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:head:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _entry_key(self, ledger_id: str, stream_key: str, version: int) -> str:
        return (
            f"{self.key_prefix}:entry:{_encode_seg(ledger_id)}:"
            f"{_encode_seg(stream_key)}:{version:010d}"
        )

    def _streams_key(self, ledger_id: str) -> str:
        return f"{self.key_prefix}:streams:{_encode_seg(ledger_id)}"

    def _pub_cursor_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:pub-cursor:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _lease_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:pub-lease:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    def _snapshot_key(self, ledger_id: str, stream_key: str) -> str:
        return f"{self.key_prefix}:snapshot:{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"

    async def ensure_indexes(self, ledger_id: str) -> None:
        return None

    def _check_head_continuity(self, head: Any, record: StoredLedgerEntry) -> None:
        current_head = (
            None
            if head is None
            else (
                _parse_head_version(head),
                head.get("entry_hash") if isinstance(head, dict) else None,
            )
        )
        validate_append_continuity(record.stream_key, record, current_head)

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
        self, ledger_id: str, stream_key: str, versions: Iterable[int]
    ) -> None:
        meta = _ledger_meta(ledger_id)
        ckey = self._pub_cursor_key(ledger_id, stream_key)
        vers_tuple = tuple(versions)
        for attempt in range(10):
            raw, etag = await self._http.state_get(self.store_name, ckey, metadata=meta)
            pt, extra = _parse_pub_cursor(raw)
            new_pt, new_extra, changed = _advance_pub_cursor(pt, extra, vers_tuple)
            if not changed:
                return
            payload = _serialize_pub_cursor(new_pt, new_extra)
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(ckey, payload, etag)], metadata=meta
                )
                return
            except PreconditionFailedError:
                if attempt == 9:
                    raise

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        await self._advance_cursor_cas(ledger_id, stream_key, (version,))

    async def mark_published_batch(
        self, ledger_id: str, stream_key: str, versions: Sequence[int]
    ) -> None:
        done_vers = sorted({v for v in versions if _is_int(v) and v >= 1})
        if not done_vers:
            return
        await self._advance_cursor_cas(ledger_id, stream_key, done_vers)

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and > 0")
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner is required")
        cache_key = (ledger_id, stream_key)
        cached = self._lease_cache.get(cache_key)
        if cached is not None and cached[0] == owner and time.monotonic() < cached[1]:
            return True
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
                self._lease_cache.pop(cache_key, None)
                return False
        payload = {"owner": owner, "expires_at": now + ttl_seconds}
        try:
            await self._http.state_save(
                self.store_name, [_first_write_item(lkey, payload, etag)], metadata=meta
            )
            self._lease_cache[cache_key] = (owner, time.monotonic() + ttl_seconds * (2.0 / 3.0))
            return True
        except PreconditionFailedError:
            self._lease_cache.pop(cache_key, None)
            return False

    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        streams = (
            sorted(set(stream_keys))
            if stream_keys is not None
            else await self.list_stream_keys(ledger_id)
        )
        if exclude_streams:
            streams = [s for s in streams if s not in exclude_streams]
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
                pairs.extend((sk, v) for v in range(pt + 1, head_ver + 1) if v not in extra)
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

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        meta = _ledger_meta(ledger_id)
        head, _ = await self._http.state_get(
            self.store_name, self._head_key(ledger_id, stream_key), metadata=meta
        )
        if head is None:
            return None
        ver = _parse_head_version(head)
        if ver is None:
            raw_ver = head.get("version") if isinstance(head, dict) else None
            return {"version": raw_ver, "corrupted_head": head}
        doc, _ = await self._http.state_get(
            self.store_name, self._entry_key(ledger_id, stream_key, ver), metadata=meta
        )
        if not isinstance(doc, dict):
            return {"version": ver, "missing_head_entry": True}
        return deserialize_stored_entry(doc)

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[StoredEntry]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        meta = _ledger_meta(ledger_id)
        head, _ = await self._http.state_get(
            self.store_name, self._head_key(ledger_id, stream_key), metadata=meta
        )
        if head is None:
            return []
        max_ver = _parse_head_version(head)
        if max_ver is None:
            raw_ver = head.get("version") if isinstance(head, dict) else None
            return [{"version": raw_ver, "corrupted_head": head}]
        start_ver = max(1, min_version)
        end_ver = min(max_ver, max_version) if max_version is not None else max_ver
        if limit is not None:
            end_ver = min(end_ver, start_ver + limit - 1)
        if end_ver < start_ver:
            return []
        docs: list[dict[str, Any]] = []
        for start in range(start_ver, end_ver + 1, _BULK_GET_CHUNK_SIZE):
            end = min(start + _BULK_GET_CHUNK_SIZE - 1, end_ver)
            chunk_keys = [self._entry_key(ledger_id, stream_key, v) for v in range(start, end + 1)]
            fetched = await self._http.state_bulk_get(self.store_name, chunk_keys, metadata=meta)
            chunk_docs = [fetched[k] for k in chunk_keys if isinstance(fetched.get(k), dict)]
            docs.extend(chunk_docs)
            if not chunk_docs and end < end_ver:
                break
        docs.sort(
            key=lambda d: (
                (0, d["version"])
                if isinstance(d.get("version"), int) and not isinstance(d.get("version"), bool)
                else (1, 0)
            )
        )
        expected_count = end_ver - start_ver + 1
        if (
            end_ver == max_ver
            and len(docs) < expected_count
            and (not docs or docs[-1].get("version") != max_ver)
        ):
            docs.append({"version": None, "missing_head_version": max_ver})
        return [deserialize_stored_entry(d) for d in docs]

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        meta = _ledger_meta(ledger_id)
        key = self._snapshot_key(ledger_id, snapshot.snapshot.stream_key)
        payload = snapshot.model_dump(mode="json")
        for attempt in range(5):
            raw, etag = await self._http.state_get(self.store_name, key, metadata=meta)
            if isinstance(raw, dict):
                snap_obj = raw.get("snapshot")
                if isinstance(snap_obj, dict):
                    existing_ver = snap_obj.get("version")
                    if (
                        isinstance(existing_ver, int)
                        and not isinstance(existing_ver, bool)
                        and existing_ver >= snapshot.snapshot.version
                    ):
                        return
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(key, payload, etag)], metadata=meta
                )
                return
            except PreconditionFailedError:
                if attempt == 4:
                    raise

    async def get_latest_snapshot(self, ledger_id: str, stream_key: str) -> StreamSnapshot | None:
        raw, _ = await self._http.state_get(
            self.store_name,
            self._snapshot_key(ledger_id, stream_key),
            metadata=_ledger_meta(ledger_id),
        )
        if raw is None:
            return None
        return deserialize_stream_snapshot(raw, ledger_id=ledger_id, stream_key=stream_key)

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        streams_raw, _ = await self._http.state_get(
            self.store_name, self._streams_key(ledger_id), metadata=_ledger_meta(ledger_id)
        )
        if not isinstance(streams_raw, list):
            return []
        return sorted({str(s) for s in streams_raw})


class DaprStateCheckpointStorage(_DaprClientMixin):
    """CheckpointStorage backed by a Dapr State Store.

    Note: Unlike AzureBlobCheckpointStorage with a locked time-based WORM policy,
    a Dapr State Store does not enforce cloud/hardware immutability. Overwrites
    are prevented only at the application layer via conditional ETag checks.
    """

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        key_prefix: str = "dapr-ledger-cp",
        timeout_seconds: float = 5.0,
        max_indexed_incidents: int = 1000,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        if max_indexed_incidents < 1:
            raise ValueError("max_indexed_incidents must be >= 1")
        self.store_name = store_name
        self.key_prefix = key_prefix
        self.max_indexed_incidents = max_indexed_incidents
        self._http = DaprHttpClient(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
        )

    def _cp_key(self, app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
        return (
            f"{self.key_prefix}:cp:{_encode_seg(app_id)}:{_encode_seg(ledger_id)}:"
            f"{_encode_seg(stream_key)}:{version:010d}"
        )

    def _cp_anchor_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return (
            f"{self.key_prefix}:cp-anchor:{_encode_seg(app_id)}:"
            f"{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"
        )

    def _cursor_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return (
            f"{self.key_prefix}:cursor:{_encode_seg(app_id)}:"
            f"{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"
        )

    def _cursors_index_key(self) -> str:
        return f"{self.key_prefix}:cursors:index"

    def _incident_key(self, detected_at: str, incident_id: str) -> str:
        safe_ts = detected_at.replace(":", "-")
        return f"{self.key_prefix}:incident:{safe_ts}:{incident_id}"

    def _incidents_index_key(self) -> str:
        return f"{self.key_prefix}:incidents:index"

    def _halt_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return (
            f"{self.key_prefix}:halt:{_encode_seg(app_id)}:"
            f"{_encode_seg(ledger_id)}:{_encode_seg(stream_key)}"
        )

    def _policy_key(self, app_id: str, ledger_id: str, marker: str) -> str:
        return (
            f"{self.key_prefix}:policy:{_encode_seg(app_id)}:"
            f"{_encode_seg(ledger_id)}:{_encode_seg(marker)}"
        )

    def _halts_index_key(self) -> str:
        return f"{self.key_prefix}:halts:index"

    async def ensure_containers(self) -> None:
        return None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        data, _ = await self._http.state_get(
            self.store_name, self._cp_key(app_id, ledger_id, stream_key, version)
        )
        if data is None:
            return None
        try:
            return CheckpointRecord.model_validate(data)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted checkpoint record: {exc}") from exc

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        anchor_ver, _ = await self._http.state_get(
            self.store_name, self._cp_anchor_key(app_id, ledger_id, stream_key)
        )
        if isinstance(anchor_ver, int) and not isinstance(anchor_ver, bool) and anchor_ver >= 1:
            return await self.get_checkpoint(app_id, ledger_id, stream_key, anchor_ver)
        return None

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        e = record.entry
        key = self._cp_key(e.app_id, e.ledger_id, e.stream_key, e.version)
        # Pre-check existence before save: some Dapr state stores (e.g. state.redis) ignore
        # concurrency="first-write" when no ETag is supplied, treating it as a blind upsert.
        existing, _ = await self._http.state_get(self.store_name, key)
        if existing is not None:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {key}")

        try:
            await self._http.state_save(
                self.store_name,
                [_first_write_item(key, record.model_dump(mode="json"), None)],
            )
        except PreconditionFailedError as exc:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {key}") from exc

        akey = self._cp_anchor_key(e.app_id, e.ledger_id, e.stream_key)
        for _ in range(5):
            anchor_val, anchor_etag = await self._http.state_get(self.store_name, akey)
            if (
                isinstance(anchor_val, int)
                and not isinstance(anchor_val, bool)
                and anchor_val >= e.version
            ):
                break
            try:
                await self._http.state_save(
                    self.store_name,
                    [
                        _first_write_item(
                            akey, e.version, anchor_etag if anchor_val is not None else None
                        )
                    ],
                )
                break
            except PreconditionFailedError:
                continue

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        key = self._cursor_key(app_id, ledger_id, stream_key)
        data, etag = await self._http.state_get(self.store_name, key)
        if data is None:
            return None, None
        cursor = parse_cursor_payload(data, app_id, ledger_id, stream_key, log=logger, label=key)
        return cursor, etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        key = self._cursor_key(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        if etag is None:
            existing, _ = await self._http.state_get(self.store_name, key)
            if existing is not None:
                raise PreconditionFailedError(f"Cursor already exists: {key}")

        def _add_cursor(idx: list[Any]) -> list[Any] | None:
            return None if key in idx else sorted([*idx, key])

        await _update_index_list(
            self._http, self.store_name, self._cursors_index_key(), _add_cursor
        )
        await self._http.state_save(
            self.store_name,
            [_first_write_item(key, cursor.model_dump(mode="json"), etag)],
        )

    async def list_cursors(self) -> list[StreamCursor]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._cursors_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        fetched = await _chunked_bulk_get(self._http, self.store_name, [str(k) for k in idx_raw])
        cursors = _parse_models(list(fetched.items()), StreamCursor, "cursor")
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    async def put_incident(self, incident: SecurityIncident) -> None:
        key = self._incident_key(incident.detected_at, incident.incident_id)
        payload = incident.model_dump(mode="json")
        await self._http.state_save(self.store_name, [{"key": key, "value": payload}])
        if incident.halted and incident.app_id and incident.ledger_id and incident.stream_key:
            hkey = self._halt_key(incident.app_id, incident.ledger_id, incident.stream_key)
            existing, _ = await self._http.state_get(self.store_name, hkey)
            if existing is None:
                try:
                    await self._http.state_save(
                        self.store_name, [_first_write_item(hkey, payload, None)]
                    )
                except PreconditionFailedError:
                    pass

            def _add_halt(idx: list[Any]) -> list[Any] | None:
                return None if hkey in idx else sorted([*idx, hkey])

            await _update_index_list(
                self._http, self.store_name, self._halts_index_key(), _add_halt
            )

        def _add_incident(idx: list[Any]) -> list[Any] | None:
            if key in idx:
                return None
            updated = sorted([*idx, key], reverse=True)[: self.max_indexed_incidents]
            return updated if updated != idx else None

        await _update_index_list(
            self._http, self.store_name, self._incidents_index_key(), _add_incident
        )

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        data, _ = await self._http.state_get(
            self.store_name, self._halt_key(app_id, ledger_id, stream_key)
        )
        if data is None:
            return None
        try:
            return SecurityIncident.model_validate(data)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted halt record: {exc}") from exc

    async def list_halts(self) -> list[SecurityIncident]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._halts_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        keys = [str(k) for k in idx_raw]
        fetched = await _chunked_bulk_get(self._http, self.store_name, keys)
        return _parse_models(list(fetched.items()), SecurityIncident, "halt")

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        idx_raw, _ = await self._http.state_get(self.store_name, self._incidents_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        keys = sorted((str(k) for k in idx_raw), reverse=True)[:limit]
        fetched = await _chunked_bulk_get(self._http, self.store_name, keys)
        return _parse_models([(k, fetched.get(k)) for k in keys], SecurityIncident, "incident")

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        key = self._policy_key(record.app_id, record.ledger_id, record.marker)
        existing, _ = await self._http.state_get(self.store_name, key)
        if existing is not None:
            return
        try:
            await self._http.state_save(
                self.store_name,
                [_first_write_item(key, record.model_dump(mode="json"), None)],
            )
        except PreconditionFailedError:
            pass

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        keys = [self._policy_key(app_id, ledger_id, m) for m in ("opt_in", "sealed")]
        fetched = await _chunked_bulk_get(self._http, self.store_name, keys)
        markers: set[LedgerPolicyMarker] = set()
        for marker, key in zip(("opt_in", "sealed"), keys, strict=True):
            raw = fetched.get(key)
            if raw is None:
                continue
            try:
                rec = LedgerPolicyRecord.model_validate(raw)
            except ValidationError as exc:
                raise StorageUnavailableError(f"Corrupted ledger policy record: {exc}") from exc
            if (rec.app_id, rec.ledger_id, rec.marker) != (app_id, ledger_id, marker):
                raise StorageUnavailableError("Mismatched ledger policy record")
            markers.add(rec.marker)
        return frozenset(markers)
