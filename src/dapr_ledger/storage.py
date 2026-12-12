from __future__ import annotations

import asyncio
import copy
import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from dapr_ledger.errors import BlobAlreadyExistsError, PreconditionFailedError
from dapr_ledger.models import CheckpointRecord, SecurityIncident, StreamCursor


class LedgerStorage(Protocol):
    """Persistence seam for producer ledger streams."""

    is_transactional: bool

    async def ensure_indexes(self, ledger_id: str) -> None: ...

    async def append_entry(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]: ...

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None: ...

    async def list_unpublished(self, ledger_id: str) -> list[dict[str, Any]]: ...

    async def get_latest(self, ledger_id: str, stream_key: str) -> dict[str, Any] | None: ...

    async def get_history(self, ledger_id: str, stream_key: str) -> list[dict[str, Any]]: ...

    async def list_stream_keys(self, ledger_id: str) -> list[str]: ...


class InMemoryLedgerStorage:
    """Transactional in-memory LedgerStorage adapter for testing and ephemeral ledgers."""

    is_transactional: bool = True

    def __init__(self) -> None:
        self._docs: dict[str, list[dict[str, Any]]] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    def _get_lock(self, ledger_id: str, stream_key: str) -> asyncio.Lock:
        key = (ledger_id, stream_key)
        if key not in self._locks:
            self._locks[key] = asyncio.Lock()
        return self._locks[key]

    def raw_docs(self, ledger_id: str) -> list[dict[str, Any]]:
        """Direct mutable reference for simulating out-of-band tampering in tests."""
        return self._docs.setdefault(ledger_id, [])

    async def ensure_indexes(self, ledger_id: str) -> None:
        self._docs.setdefault(ledger_id, [])

    async def append_entry(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        async with self._get_lock(ledger_id, stream_key):
            docs = self._docs.setdefault(ledger_id, [])
            stream_docs = [d for d in docs if d.get("stream_key") == stream_key]
            if not stream_docs:
                version = 1
                prev_hash: str | None = None
            else:
                latest = max(stream_docs, key=lambda d: int(d["version"]))
                version = int(latest["version"]) + 1
                prev_hash = str(latest["entry_hash"])
            doc = await build_doc(version, prev_hash)
            docs.append(copy.deepcopy(doc))
            return copy.deepcopy(doc)

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        for doc in self._docs.get(ledger_id, []):
            if doc.get("stream_key") == stream_key and doc.get("version") == version:
                doc["published"] = True
                return

    async def list_unpublished(self, ledger_id: str) -> list[dict[str, Any]]:
        matches = [
            copy.deepcopy(d)
            for d in self._docs.get(ledger_id, [])
            if d.get("published") is False
        ]
        matches.sort(key=lambda d: (str(d.get("stream_key", "")), int(d.get("version", 0))))
        return matches

    async def get_latest(self, ledger_id: str, stream_key: str) -> dict[str, Any] | None:
        stream_docs = [
            d for d in self._docs.get(ledger_id, []) if d.get("stream_key") == stream_key
        ]
        if not stream_docs:
            return None
        latest = max(stream_docs, key=lambda d: int(d["version"]))
        return copy.deepcopy(latest)

    async def get_history(self, ledger_id: str, stream_key: str) -> list[dict[str, Any]]:
        stream_docs = [
            copy.deepcopy(d)
            for d in self._docs.get(ledger_id, [])
            if d.get("stream_key") == stream_key
        ]
        stream_docs.sort(key=lambda d: int(d.get("version", 0)))
        return stream_docs

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        return sorted({str(d["stream_key"]) for d in self._docs.get(ledger_id, [])})


class UnsafeInMemoryLedgerStorage(InMemoryLedgerStorage):
    """Non-transactional LedgerStorage variant requiring configure_unsafe() and append_unsafe()."""

    is_transactional: bool = False


class CheckpointStorage(Protocol):
    async def ensure_containers(self) -> None: ...

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None: ...

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str: ...

    async def list_cursors(self) -> list[StreamCursor]: ...

    async def put_incident(self, incident: SecurityIncident) -> None: ...

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]: ...


def checkpoint_blob_name(app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
    return f"{app_id}/{ledger_id}/{stream_key}/{version:010d}.json"


def cursor_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return f"cursors/{app_id}/{ledger_id}/{stream_key}.json"


def incident_blob_name(detected_at: str, incident_id: str) -> str:
    safe_ts = detected_at.replace(":", "-")
    return f"incidents/{safe_ts}_{incident_id}.json"


class InMemoryCheckpointStorage:
    """In-memory two-container CheckpointStorage fake for unit tests."""

    def __init__(self) -> None:
        self.checkpoints: dict[str, str] = {}
        self.cursors: dict[str, tuple[str, str]] = {}
        self.incidents: dict[str, str] = {}
        self.fail_next_put_cursor: Exception | None = None

    async def ensure_containers(self) -> None:
        return None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        raw = self.checkpoints.get(checkpoint_blob_name(app_id, ledger_id, stream_key, version))
        return CheckpointRecord.model_validate_json(raw) if raw is not None else None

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
        item = self.cursors.get(cursor_blob_name(app_id, ledger_id, stream_key))
        if item is None:
            return None, None
        raw, etag = item
        return StreamCursor.model_validate_json(raw), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str:
        if self.fail_next_put_cursor is not None:
            err = self.fail_next_put_cursor
            self.fail_next_put_cursor = None
            raise err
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
        return new_etag

    async def list_cursors(self) -> list[StreamCursor]:
        out = [StreamCursor.model_validate_json(raw) for raw, _ in self.cursors.values()]
        out.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return out

    async def put_incident(self, incident: SecurityIncident) -> None:
        name = incident_blob_name(incident.detected_at, incident.incident_id)
        self.incidents[name] = incident.model_dump_json()

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        names = sorted(self.incidents.keys(), reverse=True)[:limit]
        return [SecurityIncident.model_validate_json(self.incidents[n]) for n in names]
