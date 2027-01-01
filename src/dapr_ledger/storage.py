from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from collections.abc import (
    AsyncIterator,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass
from datetime import datetime
from itertools import zip_longest
from typing import Any, Protocol, TypeGuard, TypeVar, cast, overload
from urllib.parse import quote

from pydantic import BaseModel, ValidationError

from dapr_ledger._internal import (
    IncidentIndexEntry as IncidentIndexEntry,
)
from dapr_ledger._internal import (
    IncidentQuery as IncidentQuery,
)
from dapr_ledger._internal import (
    decode_incident_cursor as decode_incident_cursor,
)
from dapr_ledger._internal import (
    encode_incident_cursor as encode_incident_cursor,
)
from dapr_ledger._internal import (
    incident_index_entry,
    incident_sort_key,
    matches_incident_query,
    next_incident_cursor,
    normalize_timestamp,
    paginate_incidents,
    validate_pos_float,
    validate_pos_int,
)
from dapr_ledger._internal import (
    validate_incident_query as validate_incident_query,
)
from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError, StorageUnavailableError
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryData,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    SecurityIncidentPage,
    StoredLedgerEntry,
    StreamCursor,
    StreamSnapshot,
    validate_identifier,
)

StoredEntry = StoredLedgerEntry | dict[str, Any]
_TModel = TypeVar("_TModel", bound=BaseModel)
LEDGER_POLICY_MARKERS: tuple[LedgerPolicyMarker, ...] = ("opt_in", "sealed")


@dataclass(frozen=True, slots=True)
class StoredEntryMeta:
    """Zero-copy metadata view over a valid StoredLedgerEntry or corrupted raw mapping."""

    app_id: str | None
    stream_key: str | None
    version: int | None
    entry_hash: str | None
    has_null_prev_hash: bool
    allow_chain_reset: bool

    def is_chain_reset(self, *, min_version: int = 2) -> bool:
        """True iff version >= min_version, prev_hash is None, and reset opted in."""
        return (
            self.version is not None
            and self.version >= min_version
            and self.has_null_prev_hash
            and self.allow_chain_reset
        )


def inspect_stored_entry(raw: StoredEntry | Mapping[str, Any]) -> StoredEntryMeta:
    """Extract safe metadata from a StoredEntry or mapping without calling model_dump()."""
    if isinstance(raw, StoredLedgerEntry):
        return StoredEntryMeta(
            app_id=raw.app_id,
            stream_key=raw.stream_key,
            version=raw.version if _is_strict_int(raw.version) and raw.version >= 1 else None,
            entry_hash=raw.entry_hash or None,
            has_null_prev_hash=raw.prev_hash is None,
            allow_chain_reset=raw.allow_chain_reset is True,
        )
    rv, rp, reh = raw.get("version"), raw.get("prev_hash"), raw.get("entry_hash")
    ra, rsk = raw.get("app_id"), raw.get("stream_key")
    return StoredEntryMeta(
        app_id=ra if isinstance(ra, str) else None,
        stream_key=rsk if isinstance(rsk, str) else None,
        version=rv if _is_strict_int(rv) and rv >= 1 else None,
        entry_hash=reh if isinstance(reh, str) and reh else None,
        has_null_prev_hash=rp is None,
        allow_chain_reset=raw.get("allow_chain_reset") is True,
    )


def stored_entry_to_dict(raw: StoredEntry | LedgerEntryData | Mapping[str, Any]) -> dict[str, Any]:
    """Convert a StoredEntry, LedgerEntryData, or mapping to a dict, preserving bad fields."""
    if isinstance(raw, (StoredLedgerEntry, LedgerEntryData)):
        return raw.model_dump(mode="json")
    return dict(raw)


@overload
def extract_stored_head(raw: StoredEntry | Mapping[str, Any]) -> tuple[int, str]: ...


@overload
def extract_stored_head(raw: None) -> None: ...


def extract_stored_head(raw: StoredEntry | Mapping[str, Any] | None) -> tuple[int, str] | None:
    """Return validated (version, entry_hash) or None; raise ValueError on corrupted head."""
    if raw is None:
        return None
    meta = inspect_stored_entry(raw)
    if meta.version is None:
        raise ValueError("corrupted head version")
    if meta.entry_hash is None:
        raise ValueError("corrupted head entry_hash")
    return meta.version, meta.entry_hash


def iter_chain_reset_candidates(
    docs: Sequence[StoredEntry | Mapping[str, Any]],
    *,
    min_version: int = 2,
) -> Iterator[tuple[int, int, StoredEntryMeta]]:
    """Yield (index, version, meta) from tail to head for every Chain Reset candidate."""
    for idx in range(len(docs) - 1, -1, -1):
        meta = inspect_stored_entry(docs[idx])
        if meta.version is not None and meta.is_chain_reset(min_version=min_version):
            yield idx, meta.version, meta


def checkpoint_to_stored_entry(record: CheckpointRecord) -> StoredLedgerEntry:
    """Convert a verified CheckpointRecord into an immutable StoredLedgerEntry."""
    return StoredLedgerEntry(
        **record.entry.model_dump(mode="python"),
        entry_hash=record.entry_hash,
        key_id=record.key_id,
        algorithm=record.algorithm,
        signature=record.signature,
    )


_COMPACT_TO_CANON: dict[str, str] = {
    "aid": "app_id",
    "lid": "ledger_id",
    "lmv": "ledger_module_version",
    "sk": "stream_key",
    "v": "version",
    "sv": "schema_version",
    "acr": "allow_chain_reset",
    "act": "actor",
    "n": "notes",
    "ts": "timestamp",
    "ph": "prev_hash",
    "p": "payload",
    "eh": "entry_hash",
    "kid": "key_id",
    "alg": "algorithm",
    "sig": "signature",
}
_CANON_TO_COMPACT: dict[str, str] = {c: s for s, c in _COMPACT_TO_CANON.items()}
_ENTRY_OMIT_DEFAULTS: dict[str, Any] = {
    "schema_version": 0,
    "allow_chain_reset": False,
    "prev_hash": None,
}


def serialize_stored_entry(record: StoredLedgerEntry) -> dict[str, Any]:
    """Encode a StoredLedgerEntry into compact JSON/BSON keys, omitting default fields."""
    return {
        _CANON_TO_COMPACT.get(k, k): v
        for k, v in record.model_dump(mode="json").items()
        if k not in _ENTRY_OMIT_DEFAULTS
        or type(v) is not type(_ENTRY_OMIT_DEFAULTS[k])
        or v != _ENTRY_OMIT_DEFAULTS[k]
    }


def normalize_stored_entry_mapping(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize compact or verbose storage keys without validating the full entry model."""
    data: dict[str, Any] = {}
    for key, val in raw.items():
        if key == "_id":
            continue
        canon = _COMPACT_TO_CANON.get(key, key)
        if canon in data:
            sk = data.get("stream_key", raw.get("stream_key", raw.get("sk")))
            ver = data.get("version", raw.get("version", raw.get("v")))
            return {"stream_key": sk, "version": ver, "corrupted_duplicate_alias": True}
        data[canon] = val
    if "prev_hash" not in data and "entry_hash" in data:
        data["prev_hash"] = None
    if isinstance(data.get("timestamp"), datetime):
        try:
            data["timestamp"] = normalize_timestamp(data["timestamp"])
        except (TypeError, ValueError):
            return data
    return data


def deserialize_stored_entry(raw: Mapping[str, Any]) -> StoredEntry:
    """Decode compact or verbose storage mapping to StoredLedgerEntry or canonical fallback dict."""
    data = normalize_stored_entry_mapping(raw)
    if data.get("corrupted_duplicate_alias") or isinstance(data.get("timestamp"), datetime):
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
        except (ValueError, TypeError, RecursionError) as exc:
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


@dataclass(frozen=True, slots=True)
class AppendTail:
    """Result of a bounded tail read used to verify append continuity."""

    entries: list[StoredEntry]
    token: Any = None
    has_more: bool = False


class LedgerStorage(ABC):
    """Persistence seam for Ledger Streams."""

    @abstractmethod
    async def ensure_indexes(self, ledger_id: str) -> None: ...

    @abstractmethod
    async def append_entry(
        self, ledger_id: str, record: StoredLedgerEntry
    ) -> StoredLedgerEntry: ...

    async def read_latest_for_append(
        self, ledger_id: str, stream_key: str
    ) -> tuple[StoredEntry | None, Any]:
        return await self.get_latest(ledger_id, stream_key), None

    async def read_tail_for_append(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int,
        limit: int | None = None,
    ) -> AppendTail:
        docs = await self.get_history(ledger_id, stream_key, min_version=min_version, limit=limit)
        return AppendTail(docs, has_more=limit is not None and len(docs) >= limit)

    async def commit_append_entry(
        self, ledger_id: str, record: StoredLedgerEntry, token: Any = None
    ) -> StoredLedgerEntry:
        return await self.append_entry(ledger_id, record)

    @abstractmethod
    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None: ...

    @abstractmethod
    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]: ...

    async def iter_unpublished_batches(
        self,
        ledger_id: str,
        *,
        limit: int | None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] = (),
    ) -> AsyncIterator[list[StoredEntry]]:
        """Yield unpublished Entry batches until exhausted; observes live exclude_streams."""
        while True:
            docs = await self.list_unpublished(
                ledger_id, limit=limit, stream_keys=stream_keys, exclude_streams=exclude_streams
            )
            if not docs:
                return
            yield docs
            if limit is None or len(docs) < limit:
                return

    @abstractmethod
    async def try_acquire_stream_lease(
        self, ledger_id: str, stream_key: str, owner: str, *, ttl_seconds: float = 15.0
    ) -> bool: ...

    @abstractmethod
    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None: ...

    @abstractmethod
    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[StoredEntry]: ...

    @abstractmethod
    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None: ...

    @abstractmethod
    async def get_latest_snapshot(
        self, ledger_id: str, stream_key: str
    ) -> StreamSnapshot | None: ...

    @abstractmethod
    async def list_stream_keys(self, ledger_id: str) -> list[str]: ...

    async def list_stream_heads(self, ledger_id: str) -> dict[str, StoredEntry]:
        """Return the latest StoredEntry per stream in sorted stream_key order.

        Backends with dedicated stream-head tables/collections override this to
        eliminate N+1 ``get_latest()`` loops.
        """
        heads: dict[str, StoredEntry] = {}
        for stream_key in await self.list_stream_keys(ledger_id):
            raw = await self.get_latest(ledger_id, stream_key)
            if raw is not None:
                heads[stream_key] = raw
        return heads


class WormStreamReader(Protocol):
    """Read-only seam for loading Checkpoints, Stream Cursor, and Halt Marker of one WORM Stream."""

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None: ...

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None: ...


class CheckpointStorage(WormStreamReader, Protocol):
    async def ensure_containers(self) -> None: ...
    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None: ...
    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None: ...
    async def list_cursors(self) -> list[StreamCursor]: ...
    async def put_incident(self, incident: SecurityIncident) -> None: ...
    async def list_incidents(self, limit: int | None = 100) -> list[SecurityIncident]: ...
    async def list_halts(self) -> list[SecurityIncident]: ...
    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None: ...
    async def get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> frozenset[LedgerPolicyMarker]: ...
    async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool: ...


def encode_storage_segment(segment: str) -> str:
    """Percent-encode one storage key or path segment, escaping dot-traversal segments."""
    if segment in (".", ".."):
        return "%2E" * len(segment)
    return quote(segment, safe="-_.~")


def stream_blob_prefix(
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    *,
    namespace: str = "",
    leaf: bool = False,
    validate: bool = False,
) -> str:
    """Build a slash-delimited WORM blob prefix (or exact `.json` leaf when stream_key is set)."""
    parts: list[str] = [ns] if (ns := namespace.strip("/")) else []
    for field, val, is_ledger in (
        ("app_id", app_id, False),
        ("ledger_id", ledger_id, True),
        ("stream_key", stream_key, False),
    ):
        if val is None:
            break
        clean = (
            validate_identifier(val, field_name=field, is_ledger_id=is_ledger) if validate else val
        )
        parts.append(encode_storage_segment(clean))
    else:
        if leaf:
            return "/".join(parts) + ".json"
    return "/".join(parts) + "/" if parts else ""


def checkpoint_blob_name(app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
    return f"{stream_blob_prefix(app_id, ledger_id, stream_key)}{version:010d}.json"


def cursor_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return stream_blob_prefix(app_id, ledger_id, stream_key, namespace="cursors", leaf=True)


def incident_blob_name(detected_at: str, incident_id: str) -> str:
    safe_ts = quote(detected_at.replace(":", "-"), safe="-.+")
    return f"incidents/{safe_ts}_{quote(incident_id, safe='-._~')}.json"


def halt_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return stream_blob_prefix(app_id, ledger_id, stream_key, namespace="halts", leaf=True)


def policy_blob_name(app_id: str, ledger_id: str, marker: str) -> str:
    return stream_blob_prefix(app_id, ledger_id, marker, namespace="policies", leaf=True)


def select_latest_checkpoint_blob(
    names: Iterable[str],
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> tuple[int, str] | None:
    """Return (version, blob_name) for the highest Checkpoint version (>= 1) of one Stream."""
    prefix = stream_blob_prefix(app_id, ledger_id, stream_key)
    best_ver, best_name = 0, ""
    for name in names:
        if name.startswith(prefix) and name.endswith(".json"):
            stem = name[len(prefix) : -5]
            if (
                "/" not in stem
                and stem.isascii()
                and stem.isdigit()
                and (ver := int(stem)) > best_ver
            ):
                best_ver, best_name = ver, name
    return (best_ver, best_name) if best_name else None


def validate_incident_limit(limit: int) -> int:
    """Validate a non-negative strict-int Security Incident limit."""
    if not _is_strict_int(limit) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    return limit


def halt_stream_id(incident: SecurityIncident) -> tuple[str, str, str] | None:
    """Return (app_id, ledger_id, stream_key) iff incident is a Halt Marker for one Stream."""
    if incident.halted and incident.app_id and incident.ledger_id and incident.stream_key:
        return (incident.app_id, incident.ledger_id, incident.stream_key)
    return None


def _validate_storage_model(model_cls: type[_TModel], raw: Any) -> _TModel:
    return (
        model_cls.model_validate_json(raw)
        if isinstance(raw, (bytes, bytearray, str))
        else model_cls.model_validate(raw)
    )


class BaseCheckpointStorage(ABC):
    """Template base class enforcing CheckpointStorage invariants across all adapters."""

    def _storage_logger(self) -> logging.Logger:
        return logging.getLogger(type(self).__module__)

    def _cursor_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        return cursor_blob_name(app_id, ledger_id, stream_key)

    def _halt_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        return halt_blob_name(app_id, ledger_id, stream_key)

    def _decode_strict(self, model_cls: type[_TModel], raw: Any, label: str) -> _TModel:
        try:
            return _validate_storage_model(model_cls, raw)
        except (ValidationError, ValueError, TypeError, RecursionError) as exc:
            raise StorageUnavailableError(f"Corrupted {label}: {exc}") from exc

    def _iter_models(
        self,
        items: Iterable[tuple[Any, Any]],
        model_cls: type[_TModel],
        label: str,
    ) -> Iterator[tuple[Any, _TModel]]:
        active_log = self._storage_logger()
        for key, raw in items:
            if raw is None:
                continue
            try:
                yield key, _validate_storage_model(model_cls, raw)
            except (ValidationError, ValueError, TypeError, RecursionError) as exc:
                active_log.warning("Skipping corrupted %s %s: %s", label, key, exc)

    async def ensure_containers(self) -> None:
        return None

    async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool:
        """Return True when authoritative WORM Checkpoints exist for this Ledger."""
        return False

    @abstractmethod
    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None: ...

    @abstractmethod
    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None: ...

    @abstractmethod
    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None: ...

    @abstractmethod
    async def _raw_get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> Any: ...

    @abstractmethod
    async def _raw_get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, Any] | None: ...

    @abstractmethod
    async def _raw_get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[Any, str | None]: ...

    @abstractmethod
    async def _raw_list_cursors(self) -> Iterable[tuple[Any, Any]]: ...

    @abstractmethod
    async def _raw_put_incident(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None: ...

    @abstractmethod
    async def _raw_list_incidents(self, limit: int | None) -> Iterable[tuple[Any, Any]]: ...

    @abstractmethod
    async def _raw_get_halt(self, app_id: str, ledger_id: str, stream_key: str) -> Any: ...

    @abstractmethod
    async def _raw_list_halts(self) -> Iterable[tuple[Any, Any]]: ...

    @abstractmethod
    async def _raw_get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> Mapping[LedgerPolicyMarker, Any]: ...

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        validate_pos_int("version", version)
        raw = await self._raw_get_checkpoint(app_id, ledger_id, stream_key, version)
        if raw is None:
            return None
        record = self._decode_strict(CheckpointRecord, raw, "checkpoint")
        e = record.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (
            app_id,
            ledger_id,
            stream_key,
            version,
        ):
            raise StorageUnavailableError("Checkpoint record identity does not match request")
        return record

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        found = await self._raw_get_latest_checkpoint(app_id, ledger_id, stream_key)
        if found is None:
            return None
        expected_version, raw = found
        record = self._decode_strict(CheckpointRecord, raw, "checkpoint")
        e = record.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (
            app_id,
            ledger_id,
            stream_key,
            expected_version,
        ):
            raise StorageUnavailableError("Checkpoint record identity does not match request")
        return record

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        raw, etag = await self._raw_get_cursor(app_id, ledger_id, stream_key)
        if raw is None:
            return None, None
        active_log = self._storage_logger()
        lbl = f"{app_id}/{ledger_id}/{stream_key}"
        try:
            cursor = _validate_storage_model(StreamCursor, raw)
        except (ValidationError, ValueError, TypeError, RecursionError) as exc:
            active_log.warning("Ignoring corrupted cursor %s: %s", lbl, exc)
            return None, etag
        if (cursor.app_id, cursor.ledger_id, cursor.stream_key) != (
            app_id,
            ledger_id,
            stream_key,
        ):
            active_log.warning("Ignoring mismatched cursor %s", lbl)
            return None, etag
        return cursor, etag

    async def list_cursors(self) -> list[StreamCursor]:
        active_log = self._storage_logger()
        out: list[StreamCursor] = []
        for key, cur in self._iter_models(await self._raw_list_cursors(), StreamCursor, "cursor"):
            if self._cursor_storage_key(cur.app_id, cur.ledger_id, cur.stream_key) != key:
                active_log.warning("Ignoring mismatched cursor %s", key)
                continue
            out.append(cur)
        out.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return out

    async def put_incident(self, incident: SecurityIncident) -> None:
        encode_incident_cursor(incident.detected_at, incident.incident_id)
        await self._raw_put_incident(incident, halt_stream_id(incident))

    async def list_incidents(self, limit: int | None = 100) -> list[SecurityIncident]:
        if limit is not None and validate_incident_limit(limit) == 0:
            return []
        out = [
            inc
            for _, inc in self._iter_models(
                await self._raw_list_incidents(limit), SecurityIncident, "incident"
            )
        ]
        out.sort(key=lambda i: incident_sort_key(i.detected_at, i.incident_id), reverse=True)
        return out[:limit] if limit is not None else out

    async def _raw_list_incident_index(self) -> list[IncidentIndexEntry] | None:
        return None

    async def _raw_fetch_incidents(self, keys: Sequence[Any]) -> Iterable[tuple[Any, Any]]:
        return ()

    async def _cache_hydrated_incident(self, key: Any, entry: IncidentIndexEntry | None) -> None:
        return None

    async def _hydrate_incident_index(
        self, entries: list[IncidentIndexEntry], *, only_inexact: bool = False
    ) -> list[IncidentIndexEntry]:
        missing_keys = [
            e.storage_key
            for e in entries
            if (not e.exact_key if only_inexact else not e.has_metadata)
        ]
        if not missing_keys:
            return entries
        missing_set = set(missing_keys)
        fetched = await self._raw_fetch_incidents(missing_keys)
        hydrated: dict[Any, IncidentIndexEntry] = {}
        for k, inc in self._iter_models(fetched, SecurityIncident, "incident"):
            idx = incident_index_entry(k, inc)
            hydrated[k] = idx
            await self._cache_hydrated_incident(k, idx)
        for k in missing_keys:
            if k not in hydrated:
                await self._cache_hydrated_incident(k, None)
        return [
            hydrated[e.storage_key] if e.storage_key in missing_set else e
            for e in entries
            if e.storage_key not in missing_set or e.storage_key in hydrated
        ]

    async def query_incidents(self, query: IncidentQuery) -> SecurityIncidentPage:
        """Filter and paginate incidents using lightweight index metadata when supported.

        `total` and `has_more` are index-backed and may count undiscovered corrupt records
        on cold replicas until those records are fetched (preserving O(limit) reads).
        """
        entries = await self._raw_list_incident_index()
        if entries is None:
            return paginate_incidents(await self.list_incidents(limit=None), query)
        if query.has_filters:
            entries = [
                e
                for e in await self._hydrate_incident_index(entries)
                if matches_incident_query(e, query)
            ]
        else:
            entries = await self._hydrate_incident_index(entries, only_inexact=True)
        entries.sort(key=lambda e: incident_sort_key(e.detected_at, e.incident_id), reverse=True)
        total = len(entries)
        window = (
            [
                e
                for e in entries
                if incident_sort_key(e.detected_at, e.incident_id) < query.cursor_key
            ]
            if query.cursor_key is not None
            else entries[query.offset :]
        )
        items: list[SecurityIncident] = []
        pos = 0
        while len(items) < query.limit and pos < len(window):
            need = query.limit - len(items)
            batch = window[pos : pos + need]
            pos += len(batch)
            raw_batch = await self._raw_fetch_incidents([e.storage_key for e in batch])
            decoded = list(self._iter_models(raw_batch, SecurityIncident, "incident"))
            valid_keys = {k for k, _ in decoded}
            for e in batch:
                if e.storage_key not in valid_keys:
                    await self._cache_hydrated_incident(e.storage_key, None)
                    total = max(len(items), total - 1)
            decoded.sort(
                key=lambda pair: incident_sort_key(pair[1].detected_at, pair[1].incident_id),
                reverse=True,
            )
            items.extend(inc for _, inc in decoded)
        has_more = pos < len(window)
        next_cursor = next_incident_cursor(items, has_more=has_more)
        return SecurityIncidentPage(
            items=items,
            total=total,
            limit=query.limit,
            offset=query.offset,
            cursor=query.cursor,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        raw = await self._raw_get_halt(app_id, ledger_id, stream_key)
        if raw is None:
            return None
        inc = self._decode_strict(SecurityIncident, raw, "halt record")
        if halt_stream_id(inc) != (app_id, ledger_id, stream_key):
            raise StorageUnavailableError("Halt record identity does not match request")
        return inc

    async def list_halts(self) -> list[SecurityIncident]:
        active_log = self._storage_logger()
        out: list[SecurityIncident] = []
        for key, inc in self._iter_models(await self._raw_list_halts(), SecurityIncident, "halt"):
            sid = halt_stream_id(inc)
            if sid is None or self._halt_storage_key(*sid) != key:
                active_log.warning("Ignoring mismatched halt %s", key)
                continue
            out.append(inc)
        out.sort(key=lambda i: (i.app_id or "", i.ledger_id or "", i.stream_key or ""))
        return out

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        raw_by_marker = await self._raw_get_ledger_policy(app_id, ledger_id)
        unknown = set(raw_by_marker) - set(LEDGER_POLICY_MARKERS)
        if unknown:
            raise ValueError(f"Unknown ledger policy marker(s): {sorted(unknown)}")
        markers: set[LedgerPolicyMarker] = set()
        for marker in LEDGER_POLICY_MARKERS:
            raw = raw_by_marker.get(marker)
            if raw is None:
                continue
            rec = self._decode_strict(LedgerPolicyRecord, raw, "ledger policy record")
            if (rec.app_id, rec.ledger_id, rec.marker) != (app_id, ledger_id, marker):
                raise StorageUnavailableError("Mismatched ledger policy record")
            markers.add(rec.marker)
        return frozenset(markers)


def _is_strict_int(val: Any) -> TypeGuard[int]:
    return isinstance(val, int) and not isinstance(val, bool)


def normalize_published_versions(versions: int | Sequence[int]) -> tuple[int, ...]:
    """Normalize an int or sequence of versions into sorted unique strict ints >= 1."""
    if isinstance(versions, (str, bytes, bytearray)):
        raise TypeError("versions must be an int or sequence of ints")
    if isinstance(versions, bool):
        return ()
    if isinstance(versions, int):
        return (versions,) if versions >= 1 else ()
    return tuple(sorted({v for v in versions if _is_strict_int(v) and v >= 1}))


@dataclass(frozen=True, slots=True)
class PublishCursor:
    """Two-head watermark tracking published Entry versions for one Stream."""

    published_through: int = 0
    extra: frozenset[int] = frozenset()

    @classmethod
    def from_fields(cls, published_through: Any, extra: Any = None) -> PublishCursor:
        pt = (
            published_through if _is_strict_int(published_through) and published_through >= 0 else 0
        )
        if isinstance(extra, str):
            try:
                raw_extra = json.loads(extra)
            except (ValueError, RecursionError):
                raw_extra = None
        else:
            raw_extra = extra
        parsed_extra = (
            frozenset(v for v in raw_extra if _is_strict_int(v) and v > pt)
            if isinstance(raw_extra, (list, set, frozenset, tuple))
            else frozenset()
        )
        return cls(published_through=pt, extra=parsed_extra)

    @classmethod
    def from_raw(cls, raw: Any) -> PublishCursor:
        if not isinstance(raw, Mapping):
            return cls()
        return cls.from_fields(raw.get("published_through"), raw.get("extra"))

    def advance(self, versions: int | Sequence[int]) -> PublishCursor | None:
        """Fold newly published versions into this cursor; return None if unchanged."""
        new_pt = self.published_through
        new_extra = set(self.extra)
        for v in normalize_published_versions(versions):
            if v > new_pt:
                new_extra.add(v)
        while (new_pt + 1) in new_extra:
            new_extra.remove(new_pt + 1)
            new_pt += 1
        frozen = frozenset(new_extra)
        if new_pt == self.published_through and frozen == self.extra:
            return None
        return PublishCursor(published_through=new_pt, extra=frozen)

    def to_dict(self, *, omit_empty_extra: bool = False) -> dict[str, Any]:
        """Serialize this Publish Cursor watermark."""
        if omit_empty_extra and not self.extra:
            return {"published_through": self.published_through}
        return {"published_through": self.published_through, "extra": sorted(self.extra)}


def resolve_unpublished_filter(
    *,
    limit: int | None,
    stream_keys: Sequence[str] | None,
    exclude_streams: Collection[str] | None,
) -> tuple[list[str] | None, frozenset[str]]:
    """Validate limit >= 1 and normalize (stream_keys, exclude_streams)."""
    validate_pos_int("limit", limit, allow_none=True)
    excluded = frozenset(exclude_streams) if exclude_streams else frozenset()
    if stream_keys is not None:
        return sorted({s for s in stream_keys if s not in excluded}), excluded
    return None, excluded


def validate_lease_request(owner: str, ttl_seconds: float) -> None:
    """Validate Stream Lease owner and finite positive TTL."""
    validate_pos_float("ttl_seconds", ttl_seconds)
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError("owner is required")


_TItem = TypeVar("_TItem")
_ROUND_ROBIN_SENTINEL = object()


def interleave_round_robin(
    groups: Sequence[Sequence[_TItem]],
    *,
    limit: int | None = None,
) -> list[_TItem]:
    """Flatten groups stream-by-stream when limit is None, or round-robin up to limit."""
    if limit is None:
        return [item for group in groups for item in group]
    if limit < 1:
        return []
    out: list[_TItem] = []
    for wave in zip_longest(*groups, fillvalue=_ROUND_ROBIN_SENTINEL):
        for item in wave:
            if item is not _ROUND_ROBIN_SENTINEL:
                out.append(cast(_TItem, item))
                if len(out) >= limit:
                    return out
    return out
