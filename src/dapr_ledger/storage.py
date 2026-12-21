from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping, Sequence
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


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def parse_pub_cursor(raw: Any) -> tuple[int, set[int]]:
    """Extract (published_through, extra_versions) from a persisted pub-cursor mapping."""
    if not isinstance(raw, Mapping):
        return 0, set()
    pt_raw = raw.get("published_through")
    pt = pt_raw if _is_strict_int(pt_raw) and pt_raw >= 0 else 0
    extra_raw = raw.get("extra")
    extra = (
        {v for v in extra_raw if _is_strict_int(v) and v > pt}
        if isinstance(extra_raw, list)
        else set()
    )
    return pt, extra


def advance_pub_cursor(
    pt: int, extra: set[int], versions: Iterable[int]
) -> tuple[int, set[int], bool]:
    """Fold newly published versions into (published_through, extra) and report if changed."""
    new_pt, new_extra = pt, set(extra)
    for v in versions:
        if _is_strict_int(v) and v > new_pt:
            new_extra.add(v)
    while (new_pt + 1) in new_extra:
        new_extra.remove(new_pt + 1)
        new_pt += 1
    return new_pt, new_extra, (new_pt != pt or new_extra != extra)


def serialize_pub_cursor(pt: int, extra: set[int]) -> dict[str, Any]:
    """Serialize a pub-cursor watermark, omitting 'extra' when empty."""
    if extra:
        return {"published_through": pt, "extra": sorted(extra)}
    return {"published_through": pt}


def select_unpublished_versions(
    behind: Sequence[tuple[str, int, int, set[int]]],
    *,
    limit: int | None,
) -> list[tuple[str, int]]:
    """Select unpublished (stream_key, version) pairs, round-robin when limit is set."""
    pairs: list[tuple[str, int]] = []
    if limit is None:
        for sk, pt, head_ver, extra in behind:
            pairs.extend((sk, v) for v in range(pt + 1, head_ver + 1) if v not in extra)
        return pairs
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
    return pairs
