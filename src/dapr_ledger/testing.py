from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Collection, Sequence
from typing import Any

from dapr_ledger._internal import (
    BoundedLRUMap,
    IncidentCacheValue,
    IncidentIndexEntry,
    KeyedAsyncLock,
    build_cached_incident_index,
    cache_incident_index_entry,
    incident_index_entry,
    validate_pos_int,
)
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    PreconditionFailedError,
)
from dapr_ledger.models import (
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    StreamSnapshot,
)
from dapr_ledger.storage import (
    LEDGER_POLICY_MARKERS,
    BaseCheckpointStorage,
    LedgerStorage,
    PublishCursor,
    StoredEntry,
    checkpoint_blob_name,
    cursor_blob_name,
    deserialize_stored_entry,
    halt_blob_name,
    incident_blob_name,
    interleave_round_robin,
    normalize_published_versions,
    policy_blob_name,
    resolve_unpublished_filter,
    select_latest_checkpoint_blob,
    stream_blob_prefix,
    validate_append_continuity,
    validate_lease_request,
)

logger = logging.getLogger(__name__)

__all__ = [
    "InMemoryCheckpointStorage",
    "InMemoryEventPublisher",
    "InMemoryLedgerStorage",
]


class InMemoryEventPublisher:
    """In-memory EventPublisher fake recording published (topic, event) pairs."""

    def __init__(self) -> None:
        self.records: list[tuple[str, LedgerEntryAppendedEvent | HeadAttestationEvent]] = []

    @property
    def events(self) -> list[LedgerEntryAppendedEvent]:
        """Published LedgerEntryAppendedEvents (Head Attestations are in `attestations`)."""
        return [e for _, e in self.records if isinstance(e, LedgerEntryAppendedEvent)]

    @property
    def attestations(self) -> list[HeadAttestationEvent]:
        return [e for _, e in self.records if isinstance(e, HeadAttestationEvent)]

    async def publish(
        self, topic: str, event: LedgerEntryAppendedEvent | HeadAttestationEvent
    ) -> None:
        self.records.append((topic, event))

    def clear(self) -> None:
        self.records.clear()


class InMemoryLedgerStorage(LedgerStorage):
    """Transactional in-memory LedgerStorage adapter with Publish Cursors and Stream Leases."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self.docs: dict[str, list[dict[str, Any]]] = {}
        self.pub_cursors: dict[tuple[str, str], dict[str, Any]] = {}
        self.leases: dict[tuple[str, str], tuple[str, float]] = {}
        self._locks: KeyedAsyncLock[tuple[str, str]] = KeyedAsyncLock()
        self.snapshots: dict[tuple[str, str], StreamSnapshot] = {}
        self._clock = clock

    async def ensure_indexes(self, ledger_id: str) -> None:
        self.docs.setdefault(ledger_id, [])

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        async with self._locks.acquire((ledger_id, record.stream_key)):
            docs = self.docs.setdefault(ledger_id, [])
            stream_docs = [d for d in docs if d.get("stream_key") == record.stream_key]
            if not stream_docs:
                current_head: tuple[Any, Any] | None = None
            elif any(
                not isinstance(d.get("version"), int)
                or isinstance(d.get("version"), bool)
                or d["version"] < 1
                or not isinstance(d.get("entry_hash"), str)
                or not d["entry_hash"]
                for d in stream_docs
            ):
                current_head = (None, None)
            else:
                latest = max(stream_docs, key=lambda d: d["version"])
                current_head = (latest["version"], latest["entry_hash"])
            validate_append_continuity(record.stream_key, record, current_head)
            docs.append(record.model_dump(mode="json"))
            return record

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        done_vers = normalize_published_versions(versions)
        if not done_vers:
            return
        key = (ledger_id, stream_key)
        updated = PublishCursor.from_raw(self.pub_cursors.get(key)).advance(done_vers)
        if updated is not None:
            self.pub_cursors[key] = updated.to_dict(omit_empty_extra=True)

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        validate_lease_request(owner, ttl_seconds)
        key = (ledger_id, stream_key)
        now = self._clock()
        cur = self.leases.get(key)
        if cur is not None and cur[0] != owner and cur[1] > now:
            return False
        self.leases[key] = (owner, now + ttl_seconds)
        return True

    @staticmethod
    def _version_sort_key(doc: dict[str, Any]) -> tuple[int, int]:
        ver = doc.get("version")
        if isinstance(ver, int) and not isinstance(ver, bool):
            return (0, ver)
        return (1, 0)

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
        if included is not None and not included:
            return []
        allowed = set(included) if included is not None else None
        per_stream: list[list[StoredEntry]] = []
        by_stream_docs: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        for doc in self.docs.get(ledger_id, []):
            sk = doc.get("stream_key")
            ver = doc.get("version")
            if (
                not isinstance(sk, str)
                or (allowed is not None and sk not in allowed)
                or sk in excluded
            ):
                continue
            if isinstance(ver, int) and not isinstance(ver, bool) and ver >= 1:
                by_stream_docs.setdefault(sk, []).append((ver, doc))
        for sk in sorted(by_stream_docs):
            cursor = PublishCursor.from_raw(self.pub_cursors.get((ledger_id, sk)))
            items = [
                deserialize_stored_entry(doc)
                for ver, doc in sorted(by_stream_docs[sk], key=lambda p: p[0])
                if ver > cursor.published_through and ver not in cursor.extra
            ]
            if items:
                per_stream.append(items)
        return interleave_round_robin(per_stream, limit=limit)

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        stream_docs = [d for d in self.docs.get(ledger_id, []) if d.get("stream_key") == stream_key]
        if not stream_docs:
            return None
        latest = max(stream_docs, key=self._version_sort_key)
        return deserialize_stored_entry(latest)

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
        stream_docs = [d for d in self.docs.get(ledger_id, []) if d.get("stream_key") == stream_key]
        if min_version > 1 or max_version is not None:
            stream_docs = [
                d
                for d in stream_docs
                if not isinstance(ver := d.get("version"), int)
                or isinstance(ver, bool)
                or ver < 1
                or (ver >= min_version and (max_version is None or ver <= max_version))
            ]
        stream_docs.sort(key=self._version_sort_key)
        if limit is not None:
            stream_docs = stream_docs[:limit]
        return [deserialize_stored_entry(d) for d in stream_docs]

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        key = (ledger_id, snapshot.snapshot.stream_key)
        existing = self.snapshots.get(key)
        if existing is None or snapshot.snapshot.version > existing.snapshot.version:
            self.snapshots[key] = snapshot

    async def get_latest_snapshot(self, ledger_id: str, stream_key: str) -> StreamSnapshot | None:
        return self.snapshots.get((ledger_id, stream_key))

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        return sorted({str(d["stream_key"]) for d in self.docs.get(ledger_id, [])})

    async def list_stream_heads(self, ledger_id: str) -> dict[str, StoredEntry]:
        best: dict[str, dict[str, Any]] = {}
        for doc in self.docs.get(ledger_id, []):
            sk = str(doc["stream_key"])
            prev = best.get(sk)
            if prev is None or self._version_sort_key(doc) > self._version_sort_key(prev):
                best[sk] = doc
        return {sk: deserialize_stored_entry(best[sk]) for sk in sorted(best)}


class InMemoryCheckpointStorage(BaseCheckpointStorage):
    """In-memory two-container CheckpointStorage fake for unit tests."""

    def __init__(self) -> None:
        self.checkpoints: dict[str, str] = {}
        self.cursors: dict[str, tuple[str, str]] = {}
        self.incidents: dict[str, str] = {}
        self._incident_index: BoundedLRUMap[str, IncidentCacheValue] = BoundedLRUMap()
        self.halts: dict[str, str] = {}
        self.policies: dict[str, str] = {}

    async def _raw_get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> str | None:
        return self.checkpoints.get(checkpoint_blob_name(app_id, ledger_id, stream_key, version))

    async def _raw_get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, str] | None:
        selected = select_latest_checkpoint_blob(self.checkpoints, app_id, ledger_id, stream_key)
        if selected is None:
            return None
        best_ver, best_name = selected
        return best_ver, self.checkpoints[best_name]

    async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool:
        prefix = stream_blob_prefix(app_id, ledger_id)
        return any(name.startswith(prefix) for name in self.checkpoints)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        name = checkpoint_blob_name(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        if name in self.checkpoints:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}")
        self.checkpoints[name] = record.model_dump_json()

    async def _raw_get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[str | None, str | None]:
        item = self.cursors.get(cursor_blob_name(app_id, ledger_id, stream_key))
        return item if item is not None else (None, None)

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        existing = self.cursors.get(name)
        if etag is None:
            if existing is not None:
                raise PreconditionFailedError(f"Cursor already exists: {name}")
        else:
            if existing is None or existing[1] != etag:
                raise PreconditionFailedError(f"Cursor ETag mismatch for {name}")
        new_etag = f'"{uuid.uuid4().hex}"'
        self.cursors[name] = (cursor.model_dump_json(), new_etag)

    async def _raw_list_cursors(self) -> list[tuple[str, str]]:
        return [(k, raw) for k, (raw, _) in self.cursors.items()]

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        self.policies.setdefault(
            policy_blob_name(record.app_id, record.ledger_id, record.marker),
            record.model_dump_json(),
        )

    async def _raw_get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> dict[LedgerPolicyMarker, str | None]:
        return {
            m: self.policies.get(policy_blob_name(app_id, ledger_id, m))
            for m in LEDGER_POLICY_MARKERS
        }

    async def _raw_put_incident(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None:
        raw = incident.model_dump_json()
        key = incident_blob_name(incident.detected_at, incident.incident_id)
        if key not in self.incidents:
            self.incidents[key] = raw
            self._incident_index.put(key, incident_index_entry(key, incident))
        if halt_stream is not None:
            self.halts.setdefault(halt_blob_name(*halt_stream), raw)

    async def _raw_get_halt(self, app_id: str, ledger_id: str, stream_key: str) -> str | None:
        return self.halts.get(halt_blob_name(app_id, ledger_id, stream_key))

    async def _raw_list_halts(self) -> list[tuple[str, str]]:
        return list(self.halts.items())

    async def _raw_list_incidents(self, limit: int | None) -> list[tuple[str, str]]:
        keys = sorted(self.incidents, reverse=True)
        if limit is not None:
            keys = keys[:limit]
        return [(k, self.incidents[k]) for k in keys]

    async def _cache_hydrated_incident(self, key: Any, entry: IncidentIndexEntry | None) -> None:
        cache_incident_index_entry(self._incident_index, str(key), entry)

    async def _raw_list_incident_index(self) -> list[IncidentIndexEntry]:
        return build_cached_incident_index(
            ((k, None) for k in self.incidents),
            self._incident_index,
            prefix="incidents/",
            sep="_",
            suffix=".json",
        )

    async def _raw_fetch_incidents(self, keys: Sequence[Any]) -> list[tuple[str, str]]:
        return [(str(k), self.incidents[str(k)]) for k in keys if str(k) in self.incidents]
