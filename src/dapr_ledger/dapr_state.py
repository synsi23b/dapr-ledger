from __future__ import annotations

import logging
import time
from collections.abc import Callable, Collection, Sequence
from typing import Any

import httpx2
from pydantic import ValidationError

from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprHttpClient,
    _DaprClientMixin,
)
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
    LEDGER_POLICY_MARKERS,
    PublishCursor,
    StoredEntry,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    encode_storage_segment,
    halt_stream_id,
    inspect_stored_entry,
    normalize_published_versions,
    parse_cursor_payload,
    parse_cursor_records,
    parse_incident_records,
    parse_ledger_policy_markers,
    resolve_unpublished_filter,
    serialize_stored_entry,
    validate_append_continuity,
    validate_incident_limit,
    validate_lease_request,
)

logger = logging.getLogger(__name__)
_BULK_GET_CHUNK_SIZE = 500


DEFAULT_KEY_PREFIX = "dapr-ledger"


def _state_key(prefix: str, kind: str, *segments: str, version: int | None = None) -> str:
    parts = [prefix, kind, *(encode_storage_segment(s) for s in segments)]
    if version is not None:
        parts.append(f"{version:010d}")
    return ":".join(parts)


def state_ledger_metadata(ledger_id: str) -> dict[str, str]:
    """Return Dapr state store partition metadata for a ledger."""
    return {"partitionKey": ledger_id}


def state_head_key(ledger_id: str, stream_key: str, *, key_prefix: str = DEFAULT_KEY_PREFIX) -> str:
    """Return the Dapr state key for a stream's head record."""
    return _state_key(key_prefix, "head", ledger_id, stream_key)


def state_entry_key(
    ledger_id: str, stream_key: str, version: int, *, key_prefix: str = DEFAULT_KEY_PREFIX
) -> str:
    """Return the Dapr state key for a single versioned ledger entry."""
    return _state_key(key_prefix, "entry", ledger_id, stream_key, version=version)


def state_pub_cursor_key(
    ledger_id: str, stream_key: str, *, key_prefix: str = DEFAULT_KEY_PREFIX
) -> str:
    """Return the Dapr state key for a stream's publish cursor."""
    return _state_key(key_prefix, "pub-cursor", ledger_id, stream_key)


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

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = "dapr-ledger",
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store_name = store_name
        self.key_prefix = key_prefix
        self._known_streams: set[tuple[str, str]] = set()
        self._clock = clock
        self._owns_http = http is None
        self._http = (
            http
            if http is not None
            else DaprHttpClient(
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                timeout_seconds=timeout_seconds,
                client=client,
                transport=transport,
            )
        )

    def head_key(self, ledger_id: str, stream_key: str) -> str:
        return state_head_key(ledger_id, stream_key, key_prefix=self.key_prefix)

    def entry_key(self, ledger_id: str, stream_key: str, version: int) -> str:
        return state_entry_key(ledger_id, stream_key, version, key_prefix=self.key_prefix)

    def _streams_key(self, ledger_id: str) -> str:
        return _state_key(self.key_prefix, "streams", ledger_id)

    def pub_cursor_key(self, ledger_id: str, stream_key: str) -> str:
        return state_pub_cursor_key(ledger_id, stream_key, key_prefix=self.key_prefix)

    def _lease_key(self, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "pub-lease", ledger_id, stream_key)

    def _snapshot_key(self, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "snapshot", ledger_id, stream_key)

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
        doc = serialize_stored_entry(record)
        meta = state_ledger_metadata(ledger_id)
        ekey = self.entry_key(ledger_id, record.stream_key, record.version)
        hkey = self.head_key(ledger_id, record.stream_key)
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
                streams = (
                    [x for x in streams_raw if isinstance(x, str)]
                    if isinstance(streams_raw, list)
                    else []
                )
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

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        done_vers = normalize_published_versions(versions)
        if not done_vers:
            return
        meta = state_ledger_metadata(ledger_id)
        ckey = self.pub_cursor_key(ledger_id, stream_key)
        for attempt in range(10):
            raw, etag = await self._http.state_get(self.store_name, ckey, metadata=meta)
            updated = PublishCursor.from_raw(raw).advance(done_vers)
            if updated is None:
                return
            payload = updated.to_dict(omit_empty_extra=True)
            try:
                await self._http.state_save(
                    self.store_name, [_first_write_item(ckey, payload, etag)], metadata=meta
                )
                return
            except PreconditionFailedError:
                if attempt == 9:
                    raise

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        validate_lease_request(owner, ttl_seconds)
        meta = state_ledger_metadata(ledger_id)
        lkey = self._lease_key(ledger_id, stream_key)
        now = self._clock()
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
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]:
        included, excluded = resolve_unpublished_filter(
            limit=limit, stream_keys=stream_keys, exclude_streams=exclude_streams
        )
        if included is not None:
            streams = included
        else:
            streams = await self.list_stream_keys(ledger_id)
            if excluded:
                streams = [s for s in streams if s not in excluded]
        if not streams:
            return []
        meta = state_ledger_metadata(ledger_id)
        head_keys = [self.head_key(ledger_id, sk) for sk in streams]
        cursor_keys = [self.pub_cursor_key(ledger_id, sk) for sk in streams]
        fetched_meta = await _chunked_bulk_get(
            self._http, self.store_name, head_keys + cursor_keys, metadata=meta
        )
        behind: list[tuple[str, int, PublishCursor]] = []
        for sk, hkey, ckey in zip(streams, head_keys, cursor_keys, strict=True):
            head_ver = _parse_head_version(fetched_meta.get(hkey))
            if head_ver is None:
                continue
            cursor = PublishCursor.from_raw(fetched_meta.get(ckey))
            if cursor.published_through < head_ver:
                behind.append((sk, head_ver, cursor))
        if not behind:
            return []
        active: list[list[Any]] = [
            [sk, head_ver, cursor.published_through + 1, cursor.extra]
            for sk, head_ver, cursor in behind
        ]
        entries: list[StoredEntry] = []
        by_stream: dict[str, list[StoredEntry]] = {}
        while active and (limit is None or len(entries) < limit):
            wave_size = (
                min(_BULK_GET_CHUNK_SIZE, max(limit - len(entries), 64))
                if limit is not None
                else _BULK_GET_CHUNK_SIZE
            )
            wave_keys: list[str] = []
            wave_spans: list[tuple[list[Any], list[str]]] = []
            for st in active:
                sk, head_ver, cur_v, extra = st
                skeys: list[str] = []
                while cur_v <= head_ver and len(skeys) < wave_size:
                    if cur_v not in extra:
                        skeys.append(self.entry_key(ledger_id, sk, cur_v))
                    cur_v += 1
                st[2] = cur_v
                if skeys:
                    wave_keys.extend(skeys)
                    wave_spans.append((st, skeys))
            if not wave_keys:
                break
            fetched = await _chunked_bulk_get(self._http, self.store_name, wave_keys, metadata=meta)
            empty_streams: list[list[Any]] = []
            found_by_stream: list[list[StoredEntry]] = []
            next_active: list[list[Any]] = []
            for st, skeys in wave_spans:
                sk, head_ver, cur_v, _extra = st
                found_docs = [
                    deserialize_stored_entry(doc)
                    for k in skeys
                    if isinstance((doc := fetched.get(k)), dict)
                ]
                if found_docs:
                    if limit is None:
                        by_stream.setdefault(sk, []).extend(found_docs)
                    else:
                        found_by_stream.append(found_docs)
                    if cur_v <= head_ver:
                        next_active.append(st)
                elif cur_v <= head_ver:
                    empty_streams.append(st)
            if empty_streams:
                probe_keys = [self.entry_key(ledger_id, st[0], st[1]) for st in empty_streams]
                probed = await _chunked_bulk_get(
                    self._http, self.store_name, probe_keys, metadata=meta
                )
                for st, pkey in zip(empty_streams, probe_keys, strict=True):
                    if isinstance(probed.get(pkey), dict):
                        st[2] = max(st[2], st[1] - _BULK_GET_CHUNK_SIZE + 1)
                        next_active.append(st)
            if limit is not None and found_by_stream:
                round_idx = 0
                while len(entries) < limit:
                    added = False
                    for items in found_by_stream:
                        if round_idx < len(items):
                            entries.append(items[round_idx])
                            added = True
                            if len(entries) >= limit:
                                return entries
                    if not added:
                        break
                    round_idx += 1
            active = next_active
        if limit is None:
            for sk, _, _ in behind:
                entries.extend(by_stream.get(sk, ()))
        return entries

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        meta = state_ledger_metadata(ledger_id)
        head, _ = await self._http.state_get(
            self.store_name, self.head_key(ledger_id, stream_key), metadata=meta
        )
        if head is None:
            return None
        ver = _parse_head_version(head)
        if ver is None:
            raw_ver = head.get("version") if isinstance(head, dict) else None
            return {"version": raw_ver, "corrupted_head": head}
        doc, _ = await self._http.state_get(
            self.store_name, self.entry_key(ledger_id, stream_key, ver), metadata=meta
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
        meta = state_ledger_metadata(ledger_id)
        head, _ = await self._http.state_get(
            self.store_name, self.head_key(ledger_id, stream_key), metadata=meta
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
            chunk_keys = [self.entry_key(ledger_id, stream_key, v) for v in range(start, end + 1)]
            fetched = await self._http.state_bulk_get(self.store_name, chunk_keys, metadata=meta)
            chunk_docs = [fetched[k] for k in chunk_keys if isinstance(fetched.get(k), dict)]
            docs.extend(chunk_docs)
            if not chunk_docs and end < end_ver:
                tail_end = end_ver
                while tail_end > end:
                    tail_start = max(end + 1, tail_end - _BULK_GET_CHUNK_SIZE + 1)
                    b_keys = [
                        self.entry_key(ledger_id, stream_key, v)
                        for v in range(tail_start, tail_end + 1)
                    ]
                    b_fetched = await self._http.state_bulk_get(
                        self.store_name, b_keys, metadata=meta
                    )
                    b_docs = [b_fetched[k] for k in b_keys if isinstance(b_fetched.get(k), dict)]
                    if not b_docs:
                        break
                    docs.extend(b_docs)
                    tail_end = tail_start - 1
                break
        entries = [deserialize_stored_entry(d) for d in docs]
        entries.sort(
            key=lambda e: (0, v) if (v := inspect_stored_entry(e).version) is not None else (1, 0)
        )
        expected_count = end_ver - start_ver + 1
        if (
            end_ver == max_ver
            and len(entries) < expected_count
            and (not entries or inspect_stored_entry(entries[-1]).version != max_ver)
        ):
            entries.append({"version": None, "missing_head_version": max_ver})
        return entries

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        meta = state_ledger_metadata(ledger_id)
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
            metadata=state_ledger_metadata(ledger_id),
        )
        if raw is None:
            return None
        return deserialize_stream_snapshot(raw, ledger_id=ledger_id, stream_key=stream_key)

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        streams_raw, _ = await self._http.state_get(
            self.store_name, self._streams_key(ledger_id), metadata=state_ledger_metadata(ledger_id)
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
        api_token: ApiTokenArg = ENV_API_TOKEN,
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
        return _state_key(self.key_prefix, "cp", app_id, ledger_id, stream_key, version=version)

    def _cp_anchor_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "cp-anchor", app_id, ledger_id, stream_key)

    def _cursor_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "cursor", app_id, ledger_id, stream_key)

    def _cursors_index_key(self) -> str:
        return f"{self.key_prefix}:cursors:index"

    def _incident_key(self, detected_at: str, incident_id: str) -> str:
        safe_ts = detected_at.replace(":", "-")
        return f"{self.key_prefix}:incident:{safe_ts}:{incident_id}"

    def _incidents_index_key(self) -> str:
        return f"{self.key_prefix}:incidents:index"

    def _halt_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "halt", app_id, ledger_id, stream_key)

    def _policy_key(self, app_id: str, ledger_id: str, marker: str) -> str:
        return _state_key(self.key_prefix, "policy", app_id, ledger_id, marker)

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
            clean = [x for x in idx if isinstance(x, str)]
            return None if key in clean else sorted([*clean, key])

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
        return parse_cursor_records(fetched.items(), expected_key=self._cursor_key, log=logger)

    async def put_incident(self, incident: SecurityIncident) -> None:
        key = self._incident_key(incident.detected_at, incident.incident_id)
        payload = incident.model_dump(mode="json")
        await self._http.state_save(self.store_name, [{"key": key, "value": payload}])
        if sid := halt_stream_id(incident):
            hkey = self._halt_key(*sid)
            existing, _ = await self._http.state_get(self.store_name, hkey)
            if existing is None:
                try:
                    await self._http.state_save(
                        self.store_name, [_first_write_item(hkey, payload, None)]
                    )
                except PreconditionFailedError:
                    pass

            def _add_halt(idx: list[Any]) -> list[Any] | None:
                clean = [x for x in idx if isinstance(x, str)]
                return None if hkey in clean else sorted([*clean, hkey])

            await _update_index_list(
                self._http, self.store_name, self._halts_index_key(), _add_halt
            )

        def _add_incident(idx: list[Any]) -> list[Any] | None:
            clean = [x for x in idx if isinstance(x, str)]
            if key in clean:
                return None
            updated = sorted([*clean, key], reverse=True)[: self.max_indexed_incidents]
            return updated if updated != clean else None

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
        fetched = await _chunked_bulk_get(self._http, self.store_name, [str(k) for k in idx_raw])
        return parse_incident_records(fetched.items(), label="halt", log=logger)

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if validate_incident_limit(limit) == 0:
            return []
        idx_raw, _ = await self._http.state_get(self.store_name, self._incidents_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        keys = sorted((str(k) for k in idx_raw), reverse=True)[:limit]
        fetched = await _chunked_bulk_get(self._http, self.store_name, keys)
        return parse_incident_records(((k, fetched.get(k)) for k in keys), log=logger)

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
        keys = {m: self._policy_key(app_id, ledger_id, m) for m in LEDGER_POLICY_MARKERS}
        fetched = await _chunked_bulk_get(self._http, self.store_name, list(keys.values()))
        return parse_ledger_policy_markers(
            {m: fetched.get(k) for m, k in keys.items()}, app_id, ledger_id
        )
