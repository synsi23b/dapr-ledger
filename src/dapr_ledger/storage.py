from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import quote

from pydantic import ValidationError

from dapr_ledger._internal import normalize_timestamp
from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    StreamSnapshot,
)

StoredEntry = StoredLedgerEntry | dict[str, Any]


def deserialize_stored_entry(raw: Mapping[str, Any]) -> StoredEntry:
    """Convert raw storage mapping to StoredLedgerEntry, falling back to dict on corruption."""
    data = dict(raw)
    data.pop("_id", None)
    if isinstance(data.get("timestamp"), datetime):
        try:
            data["timestamp"] = normalize_timestamp(data["timestamp"])
        except (TypeError, ValueError):
            return data
    try:
        return StoredLedgerEntry.model_validate(data)
    except ValidationError:
        return data


def validate_append_continuity(
    stream_key: str,
    record: StoredLedgerEntry,
    current_head: tuple[Any, Any] | None,
) -> None:
    """Verify storage head integrity and optimistic append continuity for one stream."""
    if record.allow_chain_reset and record.prev_hash is None and record.version > 1:
        if current_head is not None:
            ver, _ = current_head
            if isinstance(ver, int) and not isinstance(ver, bool) and record.version <= ver:
                raise ConcurrentWriteError(
                    f"Concurrent update detected for stream {stream_key!r}; retry."
                )
        return
    if current_head is None:
        expected_version = 1
        expected_prev_hash: str | None = None
    else:
        ver, eh = current_head
        if (
            not isinstance(ver, int)
            or isinstance(ver, bool)
            or ver < 1
            or not isinstance(eh, str)
            or not eh
        ):
            raise LedgerTamperedError(stream_key, ["corrupted_head"])
        expected_version = ver + 1
        expected_prev_hash = eh
    if record.version != expected_version or record.prev_hash != expected_prev_hash:
        raise ConcurrentWriteError(f"Concurrent update detected for stream {stream_key!r}; retry.")


def deserialize_stream_snapshot(
    raw: Any,
    *,
    ledger_id: str,
    stream_key: str,
    expected_version: int | None = None,
) -> StreamSnapshot:
    """Validate raw storage snapshot payload and enforce stream/version identity."""
    data: Any = raw
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise LedgerTamperedError(stream_key, ["corrupted_snapshot"]) from exc
    if isinstance(data, Mapping):
        data = dict(data)
        data.pop("_id", None)
    try:
        snap = StreamSnapshot.model_validate(data)
    except ValidationError as exc:
        raise LedgerTamperedError(stream_key, ["corrupted_snapshot"]) from exc
    if (
        snap.snapshot.ledger_id != ledger_id
        or snap.snapshot.stream_key != stream_key
        or (expected_version is not None and snap.snapshot.version != expected_version)
    ):
        raise LedgerTamperedError(stream_key, ["corrupted_snapshot"])
    return snap


class LedgerStorage(Protocol):
    """Persistence seam for Ledger Streams."""

    async def ensure_indexes(self, ledger_id: str) -> None: ...

    async def append_entry(
        self, ledger_id: str, record: StoredLedgerEntry
    ) -> StoredLedgerEntry: ...

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None: ...

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]: ...

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None: ...

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[StoredEntry]: ...

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None: ...

    async def get_latest_snapshot(
        self, ledger_id: str, stream_key: str
    ) -> StreamSnapshot | None: ...

    async def list_stream_keys(self, ledger_id: str) -> list[str]: ...


class CheckpointStorage(Protocol):
    async def ensure_containers(self) -> None: ...

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None: ...

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None: ...

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None: ...
    async def list_cursors(self) -> list[StreamCursor]: ...
    async def put_incident(self, incident: SecurityIncident) -> None: ...
    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]: ...
    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None: ...
    async def list_halts(self) -> list[SecurityIncident]: ...
    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None: ...
    async def get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> frozenset[LedgerPolicyMarker]: ...


def _encode_seg(segment: str) -> str:
    if segment in (".", ".."):
        return "%2E" * len(segment)
    return quote(segment, safe="-_.~")


def checkpoint_blob_name(app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
    return (
        f"{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/"
        f"{_encode_seg(stream_key)}/{version:010d}.json"
    )


def cursor_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return f"cursors/{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/{_encode_seg(stream_key)}.json"


def incident_blob_name(detected_at: str, incident_id: str) -> str:
    safe_ts = detected_at.replace(":", "-")
    return f"incidents/{safe_ts}_{incident_id}.json"


def halt_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return f"halts/{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/{_encode_seg(stream_key)}.json"


def policy_blob_name(app_id: str, ledger_id: str, marker: str) -> str:
    return f"policies/{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/{_encode_seg(marker)}.json"


def parse_cursor_payload(
    raw: Any,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    log: logging.Logger,
    label: str,
) -> StreamCursor | None:
    """Validate cursor payload and identity; log and return None on corruption or mismatch."""
    try:
        cursor = (
            StreamCursor.model_validate_json(raw)
            if isinstance(raw, (bytes, bytearray, str))
            else StreamCursor.model_validate(raw)
        )
    except ValidationError as exc:
        log.warning("Ignoring corrupted cursor %s: %s", label, exc)
        return None
    if (cursor.app_id, cursor.ledger_id, cursor.stream_key) != (app_id, ledger_id, stream_key):
        log.warning("Ignoring mismatched cursor %s", label)
        return None
    return cursor
