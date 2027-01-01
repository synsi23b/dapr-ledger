from __future__ import annotations

import logging
import time
from collections.abc import Callable, Collection, Sequence
from typing import Any, TypeGuard

import httpx2

from dapr_ledger._internal import (
    BoundedLRUMap,
    IncidentCacheValue,
    IncidentIndexEntry,
    build_cached_incident_index,
    cache_incident_index_entry,
    encode_incident_key_part,
    find_first_present_versions,
    incident_index_entry,
    validate_pos_int,
)
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    first_write_item,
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
    AppendTail,
    BaseCheckpointStorage,
    LedgerStorage,
    PublishCursor,
    StoredEntry,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    encode_storage_segment,
    inspect_stored_entry,
    interleave_round_robin,
    normalize_published_versions,
    resolve_unpublished_filter,
    serialize_stored_entry,
    validate_append_continuity,
    validate_lease_request,
)

logger = logging.getLogger(__name__)
_SCAN_WAVE_SIZE = 500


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


def _is_int(val: Any) -> TypeGuard[int]:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_head_version(head: Any) -> int | None:
    if not isinstance(head, dict):
        return None
    ver = head.get("version")
    if _is_int(ver) and ver >= 1:
        return ver
    return None


class DaprStateLedgerStorage(DaprClientMixin, LedgerStorage):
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
        self._init_dapr_client(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
            http=http,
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
        return await self.commit_append_entry(ledger_id, record)

    async def commit_append_entry(
        self, ledger_id: str, record: StoredLedgerEntry, token: Any = None
    ) -> StoredLedgerEntry:
        max_retries = 5
        doc = serialize_stored_entry(record)
        meta = state_ledger_metadata(ledger_id)
        ekey = self.entry_key(ledger_id, record.stream_key, record.version)
        hkey = self.head_key(ledger_id, record.stream_key)
        skey = self._streams_key(ledger_id)
        conflict_msg = f"Concurrent update detected for stream {record.stream_key!r}; retry."

        for attempt in range(max_retries):
            if attempt == 0 and token is not None:
                head, head_etag = token
            else:
                head, head_etag = await self._http.state_get(self.store_name, hkey, metadata=meta)
            self._check_head_continuity(head, record)
            if head is None:
                existing_v1, _ = await self._http.state_get(self.store_name, ekey, metadata=meta)
                if existing_v1 is not None:
                    raise ConcurrentWriteError(conflict_msg)

            head_val = {"version": record.version, "entry_hash": record.entry_hash}
            tx_items: list[tuple[str, Any, str | None]] = [
                (ekey, doc, None),
                (hkey, head_val, head_etag),
            ]
            if head is None or (ledger_id, record.stream_key) not in self._known_streams:
                streams_raw, streams_etag = await self._http.state_get(
                    self.store_name, skey, metadata=meta
                )
                streams = [
                    x
                    for x in (streams_raw if isinstance(streams_raw, list) else ())
                    if isinstance(x, str)
                ]
                if record.stream_key not in streams:
                    tx_items.append((skey, sorted([*streams, record.stream_key]), streams_etag))
            ops = [{"operation": "upsert", "request": first_write_item(*it)} for it in tx_items]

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
                    raise ConcurrentWriteError(conflict_msg) from exc

        raise ConcurrentWriteError(conflict_msg)  # pragma: no cover

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        done_vers = normalize_published_versions(versions)
        if not done_vers:
            return

        def _advance(raw: Any) -> dict[str, Any] | None:
            updated = PublishCursor.from_raw(raw).advance(done_vers)
            return None if updated is None else updated.to_dict(omit_empty_extra=True)

        try:
            await self._http.state_update_cas(
                self.store_name,
                self.pub_cursor_key(ledger_id, stream_key),
                _advance,
                metadata=state_ledger_metadata(ledger_id),
                max_retries=10,
            )
        except PreconditionFailedError as exc:
            raise ConcurrentWriteError(
                f"Concurrent pub-cursor update for stream {stream_key!r}; retry."
            ) from exc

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
                self.store_name, [first_write_item(lkey, payload, etag)], metadata=meta
            )
            return True
        except PreconditionFailedError:
            return False

    async def _find_behind_streams(
        self, ledger_id: str, streams: Sequence[str], meta: dict[str, str]
    ) -> list[tuple[str, int, PublishCursor]]:
        head_keys = [self.head_key(ledger_id, sk) for sk in streams]
        cursor_keys = [self.pub_cursor_key(ledger_id, sk) for sk in streams]
        fetched_meta = await self._http.state_bulk_get(
            self.store_name, head_keys + cursor_keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
        )
        behind: list[tuple[str, int, PublishCursor]] = []
        for sk, hkey, ckey in zip(streams, head_keys, cursor_keys, strict=True):
            head_ver = _parse_head_version(fetched_meta.get(hkey))
            if head_ver is None:
                continue
            cursor = PublishCursor.from_raw(fetched_meta.get(ckey))
            if cursor.published_through < head_ver:
                behind.append((sk, head_ver, cursor))
        return behind

    def _collect_wave_keys(
        self, ledger_id: str, wave_active: list[list[Any]], wave_size: int
    ) -> tuple[list[str], list[tuple[list[Any], list[str]]]]:
        wave_keys: list[str] = []
        wave_spans: list[tuple[list[Any], list[str]]] = []
        for st in wave_active:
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
        return wave_keys, wave_spans

    async def _probe_empty_streams(
        self,
        ledger_id: str,
        empty_streams: list[list[Any]],
        meta: dict[str, str],
    ) -> list[list[Any]]:
        async def _probe(pairs: list[tuple[Any, int]]) -> list[bool]:
            keys = [self.entry_key(ledger_id, st[0], v) for st, v in pairs]
            got = await self._http.state_bulk_get(
                self.store_name, keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
            )
            return [isinstance(got.get(k), dict) for k in keys]

        hits = await find_first_present_versions([(s, s[2], s[1]) for s in empty_streams], _probe)
        for st, first_ver in hits:
            st[2] = first_ver
        return [st for st, _ in hits]

    def _process_wave_results(
        self,
        wave_spans: list[tuple[list[Any], list[str]]],
        fetched: dict[str, Any],
        *,
        limit: int | None,
        by_stream: dict[str, list[StoredEntry]],
    ) -> tuple[list[list[Any]], list[list[Any]], list[list[StoredEntry]]]:
        next_active: list[list[Any]] = []
        empty_streams: list[list[Any]] = []
        found_by_stream: list[list[StoredEntry]] = []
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
        return next_active, empty_streams, found_by_stream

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
        behind = await self._find_behind_streams(ledger_id, streams, meta)
        if not behind:
            return []
        active: list[list[Any]] = [
            [sk, head_ver, cursor.published_through + 1, cursor.extra]
            for sk, head_ver, cursor in behind
        ]
        entries: list[StoredEntry] = []
        by_stream: dict[str, list[StoredEntry]] = {}
        while active and (limit is None or len(entries) < limit):
            remaining = (limit - len(entries)) if limit is not None else None
            wave_active = active[:remaining] if remaining is not None else active
            next_active: list[list[Any]] = list(active[remaining:]) if remaining is not None else []
            wave_size = (
                min(_SCAN_WAVE_SIZE, max(remaining, 64))
                if remaining is not None
                else _SCAN_WAVE_SIZE
            )
            wave_keys, wave_spans = self._collect_wave_keys(ledger_id, wave_active, wave_size)
            if not wave_keys:
                active = next_active
                continue
            fetched = await self._http.state_bulk_get(
                self.store_name, wave_keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
            )
            more_active, empty_streams, found_by_stream = self._process_wave_results(
                wave_spans, fetched, limit=limit, by_stream=by_stream
            )
            next_active.extend(more_active)
            if empty_streams:
                next_active.extend(await self._probe_empty_streams(ledger_id, empty_streams, meta))
            if limit is not None and found_by_stream:
                entries.extend(interleave_round_robin(found_by_stream, limit=limit - len(entries)))
                if len(entries) >= limit:
                    return entries
            active = next_active
        if limit is None:
            for sk, _, _ in behind:
                entries.extend(by_stream.get(sk, ()))
        return entries

    async def read_latest_for_append(
        self, ledger_id: str, stream_key: str
    ) -> tuple[StoredEntry | None, Any]:
        meta = state_ledger_metadata(ledger_id)
        head, head_etag = await self._http.state_get(
            self.store_name, self.head_key(ledger_id, stream_key), metadata=meta
        )
        if head is None:
            return None, (None, None)
        ver = _parse_head_version(head)
        if ver is None:
            return {
                "version": head.get("version") if isinstance(head, dict) else None,
                "corrupted_head": head,
            }, None
        doc, _ = await self._http.state_get(
            self.store_name, self.entry_key(ledger_id, stream_key, ver), metadata=meta
        )
        if not isinstance(doc, dict):
            return {"version": ver, "missing_head_entry": True}, None
        return deserialize_stored_entry(doc), (head, head_etag)

    async def read_tail_for_append(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int,
        limit: int | None = None,
    ) -> AppendTail:
        validate_pos_int("min_version", min_version)
        validate_pos_int("limit", limit, allow_none=True)
        meta = state_ledger_metadata(ledger_id)
        head, head_etag = await self._http.state_get(
            self.store_name, self.head_key(ledger_id, stream_key), metadata=meta
        )
        if head is None:
            return AppendTail([])
        max_ver = _parse_head_version(head)
        if max_ver is None:
            raw_ver = head.get("version") if isinstance(head, dict) else None
            return AppendTail([{"version": raw_ver, "corrupted_head": head}])
        if max_ver < min_version:
            return AppendTail([])
        end_ver = max_ver if limit is None else min(max_ver, min_version + limit - 1)
        at_head = end_ver == max_ver
        if end_ver == min_version:
            doc, _ = await self._http.state_get(
                self.store_name,
                self.entry_key(ledger_id, stream_key, min_version),
                metadata=meta,
            )
            if not isinstance(doc, dict):
                return AppendTail(
                    [{"version": max_ver, "missing_head_entry": True}] if at_head else [],
                    has_more=not at_head,
                )
            return AppendTail(
                [deserialize_stored_entry(doc)],
                token=(head, head_etag) if at_head else None,
                has_more=not at_head,
            )
        keys = [self.entry_key(ledger_id, stream_key, v) for v in range(min_version, end_ver + 1)]
        fetched = await self._http.state_bulk_get(
            self.store_name, keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
        )
        entries = [
            deserialize_stored_entry(doc) for k in keys if isinstance((doc := fetched.get(k)), dict)
        ]
        if at_head and (not entries or inspect_stored_entry(entries[-1]).version != max_ver):
            entries.append({"version": None, "missing_head_version": max_ver})
            return AppendTail(entries)
        token = (head, head_etag) if at_head and len(entries) == len(keys) else None
        return AppendTail(entries, token=token, has_more=not at_head)

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        return (await self.read_latest_for_append(ledger_id, stream_key))[0]

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[StoredEntry]:
        validate_pos_int("limit", limit, allow_none=True)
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
        if end_ver < start_ver:
            return []
        docs: list[dict[str, Any]] = []
        for start in range(start_ver, end_ver + 1, _SCAN_WAVE_SIZE):
            end = min(start + _SCAN_WAVE_SIZE - 1, end_ver)
            chunk_keys = [self.entry_key(ledger_id, stream_key, v) for v in range(start, end + 1)]
            fetched = await self._http.state_bulk_get(
                self.store_name, chunk_keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
            )
            chunk_docs = [fetched[k] for k in chunk_keys if isinstance(fetched.get(k), dict)]
            docs.extend(chunk_docs)
            if limit is not None and len(docs) >= limit:
                break
            if not chunk_docs and end < end_ver:
                tail_end = end_ver
                while tail_end > end:
                    tail_start = max(end + 1, tail_end - _SCAN_WAVE_SIZE + 1)
                    b_keys = [
                        self.entry_key(ledger_id, stream_key, v)
                        for v in range(tail_start, tail_end + 1)
                    ]
                    b_fetched = await self._http.state_bulk_get(
                        self.store_name, b_keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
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
            and (limit is None or len(entries) < limit)
            and len(entries) < expected_count
            and (not entries or inspect_stored_entry(entries[-1]).version != max_ver)
        ):
            entries.append({"version": None, "missing_head_version": max_ver})
        return entries if limit is None else entries[:limit]

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        payload = snapshot.model_dump(mode="json")

        def _replace_if_newer(raw: Any) -> dict[str, Any] | None:
            if isinstance(raw, dict):
                snap_obj = raw.get("snapshot")
                if isinstance(snap_obj, dict):
                    existing_ver = snap_obj.get("version")
                    if _is_int(existing_ver) and existing_ver >= snapshot.snapshot.version:
                        return None
            return payload

        await self._http.state_update_cas(
            self.store_name,
            self._snapshot_key(ledger_id, snapshot.snapshot.stream_key),
            _replace_if_newer,
            metadata=state_ledger_metadata(ledger_id),
            max_retries=5,
        )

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

    async def list_stream_heads(self, ledger_id: str) -> dict[str, StoredEntry]:
        streams = await self.list_stream_keys(ledger_id)
        if not streams:
            return {}
        meta = state_ledger_metadata(ledger_id)
        head_keys = [self.head_key(ledger_id, sk) for sk in streams]
        fetched_heads = await self._http.state_bulk_get(
            self.store_name, head_keys, metadata=meta, chunk_size=_SCAN_WAVE_SIZE
        )
        heads: dict[str, StoredEntry] = {}
        entry_reqs: list[tuple[str, int, str]] = []
        for sk, hkey in zip(streams, head_keys, strict=True):
            head = fetched_heads.get(hkey)
            if head is None:
                continue
            ver = _parse_head_version(head)
            if ver is None:
                heads[sk] = {
                    "version": head.get("version") if isinstance(head, dict) else None,
                    "corrupted_head": head,
                }
            else:
                entry_reqs.append((sk, ver, self.entry_key(ledger_id, sk, ver)))
        if entry_reqs:
            fetched_entries = await self._http.state_bulk_get(
                self.store_name,
                [ekey for _, _, ekey in entry_reqs],
                metadata=meta,
                chunk_size=_SCAN_WAVE_SIZE,
            )
            for sk, ver, ekey in entry_reqs:
                doc = fetched_entries.get(ekey)
                heads[sk] = (
                    deserialize_stored_entry(doc)
                    if isinstance(doc, dict)
                    else {"version": ver, "missing_head_entry": True}
                )
        return {sk: heads[sk] for sk in streams if sk in heads}


class DaprStateCheckpointStorage(DaprClientMixin, BaseCheckpointStorage):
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
        http: DaprHttpClient | None = None,
    ) -> None:
        if max_indexed_incidents < 1:
            raise ValueError("max_indexed_incidents must be >= 1")
        self.store_name = store_name
        self.key_prefix = key_prefix
        self.max_indexed_incidents = max_indexed_incidents
        self._inc_meta_cache: BoundedLRUMap[str, IncidentCacheValue] = BoundedLRUMap(
            max_entries=max_indexed_incidents
        )
        self._init_dapr_client(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
            http=http,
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
        t = encode_incident_key_part(detected_at.replace(":", "-"), safe="-.+")
        return f"{self.key_prefix}:incident:{t}:{encode_incident_key_part(incident_id)}"

    def _incidents_index_key(self) -> str:
        return f"{self.key_prefix}:incidents:index"

    def _halt_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return _state_key(self.key_prefix, "halt", app_id, ledger_id, stream_key)

    def _policy_key(self, app_id: str, ledger_id: str, marker: str) -> str:
        return _state_key(self.key_prefix, "policy", app_id, ledger_id, marker)

    def _halts_index_key(self) -> str:
        return f"{self.key_prefix}:halts:index"

    def _cursor_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return self._cursor_key(app_id, ledger_id, stream_key)

    def _halt_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return self._halt_key(app_id, ledger_id, stream_key)

    async def _raw_get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> Any:
        data, _ = await self._http.state_get(
            self.store_name, self._cp_key(app_id, ledger_id, stream_key, version)
        )
        return data

    async def _raw_get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, Any] | None:
        anchor_ver, _ = await self._http.state_get(
            self.store_name, self._cp_anchor_key(app_id, ledger_id, stream_key)
        )
        if anchor_ver is None:
            return None
        if not _is_int(anchor_ver) or anchor_ver < 1:
            raise StorageUnavailableError("Corrupted checkpoint anchor")
        data = await self._raw_get_checkpoint(app_id, ledger_id, stream_key, anchor_ver)
        return (anchor_ver, data) if data is not None else None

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
                [first_write_item(key, record.model_dump(mode="json"), None)],
            )
        except PreconditionFailedError as exc:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {key}") from exc

        akey = self._cp_anchor_key(e.app_id, e.ledger_id, e.stream_key)

        def _advance_anchor(anchor_val: Any) -> int | None:
            if _is_int(anchor_val) and anchor_val >= e.version:
                return None
            return e.version

        try:
            await self._http.state_update_cas(self.store_name, akey, _advance_anchor, max_retries=5)
        except PreconditionFailedError:
            pass

    async def _raw_get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[Any, str | None]:
        return await self._http.state_get(
            self.store_name, self._cursor_key(app_id, ledger_id, stream_key)
        )

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        key = self._cursor_key(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        if etag is None:
            existing, _ = await self._http.state_get(self.store_name, key)
            if existing is not None:
                raise PreconditionFailedError(f"Cursor already exists: {key}")

        def _add_cursor(idx: Any) -> list[str] | None:
            current = list(idx) if isinstance(idx, list) else []
            clean = [x for x in current if isinstance(x, str)]
            return None if key in clean else sorted([*clean, key])

        await self._http.state_update_cas(self.store_name, self._cursors_index_key(), _add_cursor)
        await self._http.state_save(
            self.store_name,
            [first_write_item(key, cursor.model_dump(mode="json"), etag)],
        )

    async def _raw_list_cursors(self) -> list[tuple[str, Any]]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._cursors_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        fetched = await self._http.state_bulk_get(
            self.store_name, [str(k) for k in idx_raw], chunk_size=_SCAN_WAVE_SIZE
        )
        return list(fetched.items())

    async def _save_if_absent(self, key: str, value: Any) -> bool:
        existing, _ = await self._http.state_get(self.store_name, key)
        if existing is not None:
            return False
        try:
            await self._http.state_save(self.store_name, [first_write_item(key, value, None)])
            return True
        except PreconditionFailedError:
            return False

    async def _raw_put_incident(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None:
        key = self._incident_key(incident.detected_at, incident.incident_id)
        payload = incident.model_dump(mode="json")
        written = await self._save_if_absent(key, payload)
        if halt_stream is not None:
            hkey = self._halt_key(*halt_stream)
            await self._save_if_absent(hkey, payload)

            def _add_halt(idx: Any) -> list[str] | None:
                current = list(idx) if isinstance(idx, list) else []
                clean = [x for x in current if isinstance(x, str)]
                return None if hkey in clean else sorted([*clean, hkey])

            await self._http.state_update_cas(self.store_name, self._halts_index_key(), _add_halt)

        def _add_incident(idx: Any) -> list[str] | None:
            current = list(idx) if isinstance(idx, list) else []
            clean = [x for x in current if isinstance(x, str)]
            if key in clean:
                return None
            updated = sorted([*clean, key], reverse=True)[: self.max_indexed_incidents]
            return updated if updated != clean else None

        await self._http.state_update_cas(
            self.store_name, self._incidents_index_key(), _add_incident
        )
        if written:
            self._inc_meta_cache.put(key, incident_index_entry(key, incident))

    async def _raw_get_halt(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        data, _ = await self._http.state_get(
            self.store_name, self._halt_key(app_id, ledger_id, stream_key)
        )
        return data

    async def _raw_list_halts(self) -> list[tuple[str, Any]]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._halts_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        fetched = await self._http.state_bulk_get(
            self.store_name, [str(k) for k in idx_raw], chunk_size=_SCAN_WAVE_SIZE
        )
        return list(fetched.items())

    async def _raw_list_incidents(self, limit: int | None) -> list[tuple[str, Any]]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._incidents_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        keys = sorted((str(k) for k in idx_raw), reverse=True)
        return await self._raw_fetch_incidents(keys[:limit] if limit is not None else keys)

    async def _cache_hydrated_incident(self, key: Any, entry: IncidentIndexEntry | None) -> None:
        cache_incident_index_entry(self._inc_meta_cache, str(key), entry)

    async def _raw_list_incident_index(self) -> list[IncidentIndexEntry]:
        idx_raw, _ = await self._http.state_get(self.store_name, self._incidents_index_key())
        if not isinstance(idx_raw, list) or not idx_raw:
            return []
        return build_cached_incident_index(
            [(str(k), None) for k in idx_raw],
            self._inc_meta_cache,
            prefix=f"{self.key_prefix}:incident:",
            sep=":",
        )

    async def _raw_fetch_incidents(self, keys: Sequence[Any]) -> list[tuple[str, Any]]:
        ks = [str(k) for k in keys]
        got = await self._http.state_bulk_get(self.store_name, ks, chunk_size=_SCAN_WAVE_SIZE)
        return [(k, got.get(k)) for k in ks]

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        await self._save_if_absent(
            self._policy_key(record.app_id, record.ledger_id, record.marker),
            record.model_dump(mode="json"),
        )

    async def _raw_get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> dict[LedgerPolicyMarker, Any]:
        keys = {m: self._policy_key(app_id, ledger_id, m) for m in LEDGER_POLICY_MARKERS}
        fetched = await self._http.state_bulk_get(
            self.store_name, list(keys.values()), chunk_size=_SCAN_WAVE_SIZE
        )
        return {m: fetched.get(k) for m, k in keys.items()}
