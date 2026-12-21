from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Collection, Sequence
from typing import Any

from pydantic import ValidationError

from dapr_ledger._internal import KeyedAsyncLock
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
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
    PublishCursor,
    StoredEntry,
    _encode_seg,
    checkpoint_blob_name,
    cursor_blob_name,
    deserialize_stored_entry,
    halt_blob_name,
    incident_blob_name,
    normalize_published_versions,
    parse_cursor_payload,
    policy_blob_name,
    resolve_unpublished_filter,
    select_unpublished_versions,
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


class InMemoryLedgerStorage:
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
        heads: dict[str, int] = {}
        by_key: dict[tuple[str, int], dict[str, Any]] = {}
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
                by_key[(sk, ver)] = doc
                if ver > heads.get(sk, 0):
                    heads[sk] = ver
        behind: list[tuple[str, int, PublishCursor]] = []
        for sk in sorted(heads):
            cursor = PublishCursor.from_raw(self.pub_cursors.get((ledger_id, sk)))
            if cursor.published_through < heads[sk]:
                behind.append((sk, heads[sk], cursor))
        pairs = select_unpublished_versions(behind, limit=limit)
        return [deserialize_stored_entry(by_key[p]) for p in pairs if p in by_key]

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
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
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


class InMemoryCheckpointStorage:
    """In-memory two-container CheckpointStorage fake for unit tests."""

    def __init__(self) -> None:
        self.checkpoints: dict[str, str] = {}
        self.cursors: dict[str, tuple[str, str]] = {}
        self.incidents: dict[str, str] = {}
        self.halts: dict[str, str] = {}
        self.policies: dict[str, str] = {}

    async def ensure_containers(self) -> None:
        return None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        raw = self.checkpoints.get(checkpoint_blob_name(app_id, ledger_id, stream_key, version))
        return CheckpointRecord.model_validate_json(raw) if raw is not None else None

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        prefix = f"{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/{_encode_seg(stream_key)}/"
        best_ver, best_raw = 0, ""
        for name, raw in self.checkpoints.items():
            if name.startswith(prefix):
                tail = name[len(prefix) :]
                if (
                    tail.endswith(".json")
                    and tail[:-5].isdigit()
                    and (v := int(tail[:-5])) > best_ver
                ):
                    best_ver, best_raw = v, raw
        return CheckpointRecord.model_validate_json(best_raw) if best_raw else None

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

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        name = cursor_blob_name(app_id, ledger_id, stream_key)
        item = self.cursors.get(name)
        if item is None:
            return None, None
        raw, etag = item
        cursor = parse_cursor_payload(raw, app_id, ledger_id, stream_key, log=logger, label=name)
        return cursor, etag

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

    async def list_cursors(self) -> list[StreamCursor]:
        out: list[StreamCursor] = []
        for name, (raw, _) in self.cursors.items():
            try:
                cur = StreamCursor.model_validate_json(raw)
            except ValidationError:
                continue
            if cursor_blob_name(cur.app_id, cur.ledger_id, cur.stream_key) != name:
                continue
            out.append(cur)
        out.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return out

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        self.policies.setdefault(
            policy_blob_name(record.app_id, record.ledger_id, record.marker),
            record.model_dump_json(),
        )

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        markers: set[LedgerPolicyMarker] = set()
        for marker in ("opt_in", "sealed"):
            raw = self.policies.get(policy_blob_name(app_id, ledger_id, marker))
            if raw is None:
                continue
            try:
                rec = LedgerPolicyRecord.model_validate_json(raw)
            except ValidationError as exc:
                raise StorageUnavailableError(f"Corrupted ledger policy record: {exc}") from exc
            if (rec.app_id, rec.ledger_id, rec.marker) != (app_id, ledger_id, marker):
                raise StorageUnavailableError("Mismatched ledger policy record")
            markers.add(rec.marker)
        return frozenset(markers)

    async def put_incident(self, incident: SecurityIncident) -> None:
        raw = incident.model_dump_json()
        self.incidents[incident_blob_name(incident.detected_at, incident.incident_id)] = raw
        if incident.halted and incident.app_id and incident.ledger_id and incident.stream_key:
            self.halts.setdefault(
                halt_blob_name(incident.app_id, incident.ledger_id, incident.stream_key), raw
            )

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        raw = self.halts.get(halt_blob_name(app_id, ledger_id, stream_key))
        return SecurityIncident.model_validate_json(raw) if raw is not None else None

    async def list_halts(self) -> list[SecurityIncident]:
        out: list[SecurityIncident] = []
        for k in sorted(self.halts):
            try:
                out.append(SecurityIncident.model_validate_json(self.halts[k]))
            except ValidationError:
                continue
        return out

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        out: list[SecurityIncident] = []
        for n in sorted(self.incidents.keys(), reverse=True)[:limit]:
            try:
                out.append(SecurityIncident.model_validate_json(self.incidents[n]))
            except ValidationError:
                continue
        return out
