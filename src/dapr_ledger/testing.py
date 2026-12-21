from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Collection, Sequence
from typing import Any

from dapr_ledger._internal import KeyedAsyncLock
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
    PublishCursor,
    StoredEntry,
    checkpoint_blob_name,
    cursor_blob_name,
    deserialize_stored_entry,
    halt_blob_name,
    halt_stream_id,
    incident_blob_name,
    latest_checkpoint_blob,
    normalize_published_versions,
    parse_cursor_payload,
    parse_cursor_records,
    parse_incident_records,
    parse_ledger_policy_markers,
    policy_blob_name,
    resolve_unpublished_filter,
    validate_append_continuity,
    validate_incident_limit,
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
        if not per_stream:
            return []
        if limit is None:
            return [entry for items in per_stream for entry in items]
        results: list[StoredEntry] = []
        round_idx = 0
        while len(results) < limit:
            added = False
            for items in per_stream:
                if round_idx < len(items):
                    results.append(items[round_idx])
                    added = True
                    if len(results) >= limit:
                        return results
            if not added:
                break
            round_idx += 1
        return results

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
        best = latest_checkpoint_blob(self.checkpoints, app_id, ledger_id, stream_key)
        return CheckpointRecord.model_validate_json(self.checkpoints[best]) if best else None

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
        return parse_cursor_records(((k, raw) for k, (raw, _) in self.cursors.items()), log=logger)

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        self.policies.setdefault(
            policy_blob_name(record.app_id, record.ledger_id, record.marker),
            record.model_dump_json(),
        )

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        return parse_ledger_policy_markers(
            {
                m: self.policies.get(policy_blob_name(app_id, ledger_id, m))
                for m in LEDGER_POLICY_MARKERS
            },
            app_id,
            ledger_id,
        )

    async def put_incident(self, incident: SecurityIncident) -> None:
        raw = incident.model_dump_json()
        self.incidents[incident_blob_name(incident.detected_at, incident.incident_id)] = raw
        if sid := halt_stream_id(incident):
            self.halts.setdefault(halt_blob_name(*sid), raw)

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        raw = self.halts.get(halt_blob_name(app_id, ledger_id, stream_key))
        return SecurityIncident.model_validate_json(raw) if raw is not None else None

    async def list_halts(self) -> list[SecurityIncident]:
        return parse_incident_records(
            ((k, self.halts[k]) for k in sorted(self.halts)), label="halt", log=logger
        )

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if validate_incident_limit(limit) == 0:
            return []
        keys = sorted(self.incidents, reverse=True)[:limit]
        return parse_incident_records(((k, self.incidents[k]) for k in keys), log=logger)
