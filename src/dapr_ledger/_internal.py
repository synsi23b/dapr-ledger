from __future__ import annotations

import asyncio
import base64
import binascii
import inspect
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import (
    AsyncIterator,
    Callable,
    Hashable,
    Iterable,
    Mapping,
    Sequence,
)
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Generic, Literal, TypeVar, cast
from urllib.parse import quote, unquote

from dapr_ledger.models import (
    LedgerEntry,
    SecurityIncident,
    SecurityIncidentPage,
    validate_identifier,
)

K = TypeVar("K", bound=Hashable)
T = TypeVar("T")
V = TypeVar("V")
_MISSING = object()


@dataclass
class _LockEntry:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class KeyedAsyncLock(Generic[K]):
    """Per-key async mutual exclusion that evicts idle lock entries."""

    def __init__(self) -> None:
        self._entries: dict[K, _LockEntry] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def active_users(self, key: K) -> int:
        entry = self._entries.get(key)
        return entry.users if entry is not None else 0

    @asynccontextmanager
    async def acquire(self, key: K) -> AsyncIterator[None]:
        entry = self._entries.get(key)
        if entry is None:
            entry = _LockEntry()
            self._entries[key] = entry
        entry.users += 1
        try:
            async with entry.lock:
                yield
        finally:
            entry.users -= 1
            if entry.users == 0 and self._entries.get(key) is entry:
                self._entries.pop(key, None)


def validate_pos_int(name: str, value: Any, *, allow_none: bool = False) -> int | None:
    """Validate an integer >= 1 (rejecting bool), optionally allowing None."""
    if allow_none and value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        suffix = " or None" if allow_none else ""
        raise ValueError(f"{name} must be >= 1{suffix}")
    return value


class BoundedLRUMap(OrderedDict[K, V]):
    """OrderedDict with optional LRU eviction when inserting past max_entries."""

    def __init__(
        self,
        initial: Mapping[K, V] | None = None,
        *,
        max_entries: int | None = None,
    ) -> None:
        super().__init__()
        self._max_entries = validate_pos_int("max_entries", max_entries, allow_none=True)
        if initial:
            for key, value in initial.items():
                self.put(key, value)

    @property
    def max_entries(self) -> int | None:
        """Maximum entries retained in LRU order, or None when unbounded."""
        return self._max_entries

    def touch(self, key: K) -> V | None:
        """Return value for key (or None if absent) and mark it most-recently used when bounded."""
        if key not in self:
            return None
        if self._max_entries is not None:
            self.move_to_end(key)
        return self[key]

    def put(self, key: K, value: V) -> list[tuple[K, V]]:
        """Insert or update key, returning evicted (key, value) pairs if bounded."""
        self[key] = value
        if self._max_entries is None:
            return []
        self.move_to_end(key)
        evicted: list[tuple[K, V]] = []
        while len(self) > self._max_entries:
            evicted.append(self.popitem(last=False))
        return evicted


def validate_pos_float(name: str, value: Any, *, allow_none: bool = False) -> float | None:
    """Validate a finite positive float/int (rejecting bool), optionally allowing None."""
    if allow_none and value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        suffix = " (or None)" if allow_none else ""
        raise ValueError(f"{name} must be finite and > 0{suffix}")
    return float(value)


def normalize_allowed_key_ids(allowed_key_ids: Iterable[str] | None) -> frozenset[str] | None:
    """Normalize optional allowed_key_ids to a non-empty frozenset or None."""
    if allowed_key_ids is None:
        return None
    allowed_set = frozenset(allowed_key_ids)
    if not allowed_set:
        raise ValueError("allowed_key_ids cannot be empty when specified")
    return allowed_set


def validate_on_tamper(on_tamper: str) -> Literal["halt", "continue"]:
    """Validate on_tamper policy mode ('halt' or 'continue')."""
    if on_tamper not in ("halt", "continue"):
        raise ValueError("on_tamper must be 'halt' or 'continue'")
    return cast(Literal["halt", "continue"], on_tamper)


def stat_fingerprint(path: Path) -> tuple[int, int, int] | None:
    """Return a cheap metadata fingerprint for path, or None if unavailable."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def parse_reload_interval(
    raw: str | None,
    *,
    default: float | None = None,
    name: str = "Reload interval",
) -> float | None:
    """Parse an env reload interval string, treating 'none'/'off'/'disabled' as disabled."""
    if raw is None or not (clean := raw.strip().lower()):
        return default
    if clean in ("none", "off", "disabled"):
        return None
    val = float(clean)
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"{name} must be >= 0 or 'none', got {raw!r}")
    return val


def parse_env_bool(raw: str | None, *, default: bool = False) -> bool:
    """Parse an environment boolean string ('1', 'true', 'yes', 'on')."""
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def split_env_csv(raw: str | None) -> tuple[str, ...]:
    """Split a comma-separated environment string into trimmed non-empty items."""
    if not raw or not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def resolve_app_id(
    app_id: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    default: str | None = None,
    missing_message: str = "app_id is required (pass app_id=... or set DAPR_APP_ID / APP_ID)",
) -> str:
    """Resolve and validate app_id from an explicit value, DAPR_APP_ID, APP_ID, or default."""
    if app_id and app_id.strip():
        return validate_identifier(app_id.strip(), field_name="app_id")
    env = os.environ if environ is None else environ
    env_val = env.get("DAPR_APP_ID", "").strip() or env.get("APP_ID", "").strip()
    if env_val:
        return validate_identifier(env_val, field_name="app_id")
    if default is not None and default.strip():
        return validate_identifier(default.strip(), field_name="app_id")
    raise ValueError(missing_message)


class FailClosedReloader(Generic[T]):
    """Thread-safe TTL-throttled, fingerprint-checked, fail-closed snapshot reloader."""

    def __init__(
        self,
        *,
        fingerprint: Callable[[], Any] | None = None,
        loader: Callable[[bool], T] | None = None,
        initial: Any = _MISSING,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        error_types: tuple[type[Exception], ...] = (OSError, ValueError),
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        if initial is _MISSING and (fingerprint is None or loader is None):
            raise ValueError("initial is required when fingerprint or loader is None")
        self.lock: Any = threading.RLock()
        self._fingerprint = fingerprint
        self._loader = loader
        iv = reload_interval_seconds
        if iv is not None and (
            isinstance(iv, bool)
            or not isinstance(iv, (int, float))
            or not math.isfinite(iv)
            or iv < 0
        ):
            raise ValueError("reload_interval_seconds must be finite and >= 0 or None")
        self._reload_interval_seconds = iv
        self._clock = clock
        self._error_types = error_types
        self._on_error = on_error
        init = initial is not _MISSING
        self._initialized = init
        self._value: Any = initial
        self._last_checked: float | None = clock() if init and fingerprint is not None else None
        self._last_fingerprint: Any = fingerprint() if init and fingerprint is not None else None

    @property
    def current(self) -> T:
        with self.lock:
            return cast(T, self._value)

    def set(self, value: T) -> None:
        with self.lock:
            self._value = value
            self._initialized = True

    def get(self) -> T:
        with self.lock:
            if not self._initialized:
                fp = cast(Callable[[], Any], self._fingerprint)()
                self._value = cast(Callable[[bool], T], self._loader)(False)
                self._last_fingerprint = fp
                self._last_checked = self._clock()
                self._initialized = True
            elif self._fingerprint is not None and self._reload_interval_seconds is not None:
                self.reload(force=False)
            return cast(T, self._value)

    def reload(self, *, force: bool = False) -> bool:
        """Reload snapshot if changed, keeping the last known-good value on failure."""
        if self._fingerprint is None or self._loader is None:
            return False
        with self.lock:
            now = self._clock()
            if (
                not force
                and self._reload_interval_seconds is not None
                and self._last_checked is not None
                and (now - self._last_checked) < self._reload_interval_seconds
            ):
                return False
            self._last_checked = now
            fp = self._fingerprint()
            if not force and self._initialized and fp == self._last_fingerprint:
                return False
            try:
                new_value = self._loader(self._initialized)
            except self._error_types as exc:
                if self._on_error is not None:
                    self._on_error(exc)
                return False
            self._value = new_value
            self._last_fingerprint = fp
            self._initialized = True
            return True


_MAX_INCIDENT_STR = 256


def _cap_str(val: Any, limit: int = _MAX_INCIDENT_STR) -> str | None:
    if not isinstance(val, str) or not val:
        return None
    clean = "".join("?" if (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F) else c for c in val)
    return clean if len(clean) <= limit else f"{clean[:limit]}...[truncated]"


def normalize_timestamp(ts: datetime | str) -> str:
    """Normalize a datetime or ISO-8601 string to canonical UTC '...Z' format."""
    if isinstance(ts, str):
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    elif isinstance(ts, datetime):
        dt = ts
    else:
        raise TypeError(f"Expected datetime or ISO-8601 str, got {type(ts).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    try:
        return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
    except OverflowError as exc:
        raise ValueError(f"Timestamp out of UTC range: {ts!r}") from exc


def utc_now_iso() -> str:
    """Return the current UTC timestamp truncated to seconds in canonical '...Z' format."""
    return normalize_timestamp(datetime.now(UTC).replace(microsecond=0))


def parse_utc_timestamp(ts: datetime | str) -> tuple[str, datetime]:
    """Normalize a timestamp to canonical UTC '...Z' and return both ISO string and datetime."""
    iso_z = normalize_timestamp(ts)
    return iso_z, datetime.fromisoformat(iso_z.replace("Z", "+00:00"))


def parse_optional_timestamp(raw: Any) -> datetime | str | None:
    """Parse an optional datetime or ISO-8601 string, falling back to raw str on ValueError."""
    if isinstance(raw, datetime):
        return raw
    if isinstance(raw, str):
        try:
            return datetime.fromisoformat(normalize_timestamp(raw).replace("Z", "+00:00"))
        except ValueError:
            return raw
    return None


async def close_resource(obj: Any) -> None:
    """Close an optional sync or async resource supporting close() or aclose()."""
    if obj is None:
        return
    for attr in ("close", "aclose"):
        fn = getattr(obj, attr, None)
        if callable(fn):
            res = fn()
            if inspect.isawaitable(res):
                await res
            return


async def close_resources(*objs: Any) -> None:
    """Close all resources in order, re-raising the first exception after closing the rest."""
    first_exc: BaseException | None = None
    for obj in objs:
        try:
            await close_resource(obj)
        except BaseException as exc:
            if first_exc is None:
                first_exc = exc
    if first_exc is not None:
        raise first_exc


_MAX_INCIDENT_CURSOR_LEN = 512
_INCIDENT_CURSOR_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_KEY_CANONICAL_TS_RE = re.compile(
    r"\A(\d{4}-\d{2}-\d{2}T)(\d{2})[-:](\d{2})[-:](\d{2})(\.\d+)?(Z|([+-]\d{2})[-:](\d{2}))?\Z"
)
_MAX_BLOB_METADATA_BYTES = 8192


def canonical_incident_timestamp(ts: str) -> str:
    """Normalize hyphenated time/offset separators to colons for canonical ordering."""
    if (m := _KEY_CANONICAL_TS_RE.fullmatch(ts)) is not None:
        tz = f"{m.group(7)}:{m.group(8)}" if m.group(7) is not None else (m.group(6) or "")
        return f"{m.group(1)}{m.group(2)}:{m.group(3)}:{m.group(4)}{m.group(5) or ''}{tz}"
    return ts


def incident_sort_key(detected_at: str, incident_id: str) -> tuple[str, str]:
    """Return canonical (detected_at, incident_id) ordering key without mutating stored values."""
    return canonical_incident_timestamp(detected_at), incident_id


def encode_incident_cursor(detected_at: str, incident_id: str) -> str:
    """Encode an incident pagination cursor from (detected_at, incident_id)."""
    if (
        not isinstance(detected_at, str)
        or not detected_at
        or not isinstance(incident_id, str)
        or not incident_id
    ):
        raise ValueError("Incident detected_at and incident_id must be non-empty strings")
    raw = json.dumps([detected_at, incident_id], separators=(",", ":")).encode("utf-8")
    token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if len(token) > _MAX_INCIDENT_CURSOR_LEN:
        raise ValueError("Encoded incident pagination cursor exceeds maximum length")
    return token


def next_incident_cursor(items: Sequence[SecurityIncident], *, has_more: bool) -> str | None:
    """Encode next_cursor for the last item on a page when more items remain."""
    if not has_more or not items:
        return None
    return encode_incident_cursor(items[-1].detected_at, items[-1].incident_id)


def decode_incident_cursor(cursor: str) -> tuple[str, str]:
    """Decode and validate an incident pagination cursor into (detected_at, incident_id)."""
    if (
        not isinstance(cursor, str)
        or not cursor
        or len(cursor) > _MAX_INCIDENT_CURSOR_LEN
        or not _INCIDENT_CURSOR_RE.fullmatch(cursor)
    ):
        raise ValueError("Invalid incident pagination cursor")
    padded = cursor + "=" * (-len(cursor) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(decoded.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid incident pagination cursor") from exc
    if (
        not isinstance(parsed, list)
        or len(parsed) != 2
        or not all(isinstance(part, str) and part for part in parsed)
    ):
        raise ValueError("Invalid incident pagination cursor")
    return parsed[0], parsed[1]


@dataclass(frozen=True, slots=True)
class IncidentQuery:
    """Validated filter and pagination parameters for listing Security Incidents."""

    app_id: str | None
    ledger_id: str | None
    stream_key: str | None
    halted: bool | None
    limit: int
    offset: int
    cursor: str | None
    cursor_key: tuple[str, str] | None

    @property
    def has_filters(self) -> bool:
        return any(
            v is not None for v in (self.app_id, self.ledger_id, self.stream_key, self.halted)
        )


def validate_incident_query(
    *,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    halted: bool | None = None,
    limit: int = 100,
    offset: int = 0,
    cursor: str | None = None,
) -> IncidentQuery:
    """Validate incident filters and offset/cursor pagination arguments."""
    clean_app = validate_identifier(app_id, field_name="app_id") if app_id is not None else None
    clean_ledger = (
        validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if ledger_id is not None
        else None
    )
    clean_stream = (
        validate_identifier(stream_key, field_name="stream_key") if stream_key is not None else None
    )
    if halted is not None and not isinstance(halted, bool):
        raise ValueError("halted must be a boolean")
    validate_pos_int("limit", limit)
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise ValueError("offset must be >= 0")
    cursor_key: tuple[str, str] | None = None
    if cursor is not None:
        if offset > 0:
            raise ValueError("Cannot specify both cursor and offset")
        cursor_key = incident_sort_key(*decode_incident_cursor(cursor))
    return IncidentQuery(
        app_id=clean_app,
        ledger_id=clean_ledger,
        stream_key=clean_stream,
        halted=halted,
        limit=limit,
        offset=offset,
        cursor=cursor,
        cursor_key=cursor_key,
    )


@dataclass(frozen=True, slots=True)
class IncidentIndexEntry:
    """Lightweight filter/sort metadata for one persisted SecurityIncident."""

    storage_key: Any
    detected_at: str
    incident_id: str
    app_id: str | None = None
    ledger_id: str | None = None
    stream_key: str | None = None
    halted: bool = False
    has_metadata: bool = True
    exact_key: bool = True


def incident_index_entry(storage_key: Any, incident: SecurityIncident) -> IncidentIndexEntry:
    """Build an IncidentIndexEntry from a decoded SecurityIncident."""
    return IncidentIndexEntry(
        storage_key=storage_key,
        detected_at=incident.detected_at,
        incident_id=incident.incident_id,
        app_id=incident.app_id,
        ledger_id=incident.ledger_id,
        stream_key=incident.stream_key,
        halted=incident.halted,
        has_metadata=True,
    )


def encode_incident_metadata(incident: SecurityIncident) -> dict[str, str] | None:
    """Encode ASCII-safe Azure Blob metadata values for index-only incident filtering."""
    meta = {
        "inc_v": "1",
        "inc_dt": quote(incident.detected_at, safe="-_.~:+"),
        "inc_id": quote(incident.incident_id, safe="-_.~"),
        "inc_h": "1" if incident.halted else "0",
    }
    for key, val in (
        ("inc_app", incident.app_id),
        ("inc_ldg", incident.ledger_id),
        ("inc_sk", incident.stream_key),
    ):
        if val is not None:
            meta[key] = quote(val, safe="-_.~")
    if sum(14 + len(k) + len(v) for k, v in meta.items()) > _MAX_BLOB_METADATA_BYTES:
        return None
    return meta


def decode_incident_metadata(
    storage_key: Any, metadata: Mapping[str, str] | None
) -> IncidentIndexEntry | None:
    """Decode Azure Blob incident metadata into an IncidentIndexEntry, or None if absent/invalid."""
    if not metadata or metadata.get("inc_v") != "1":
        return None
    raw_dt = metadata.get("inc_dt")
    raw_id = metadata.get("inc_id")
    raw_h = metadata.get("inc_h")
    if (
        not isinstance(raw_dt, str)
        or not raw_dt
        or not isinstance(raw_id, str)
        or not raw_id
        or raw_h not in ("0", "1")
    ):
        return None
    return IncidentIndexEntry(
        storage_key=storage_key,
        detected_at=unquote(raw_dt),
        incident_id=unquote(raw_id),
        app_id=unquote(v) if isinstance(v := metadata.get("inc_app"), str) else None,
        ledger_id=unquote(v) if isinstance(v := metadata.get("inc_ldg"), str) else None,
        stream_key=unquote(v) if isinstance(v := metadata.get("inc_sk"), str) else None,
        halted=(raw_h == "1"),
        has_metadata=True,
    )


def encode_incident_key_part(value: str, *, safe: str = "-._~") -> str:
    """Percent-encode an incident timestamp or ID component for safe storage keys."""
    return quote(value, safe=safe)


def parse_incident_key_parts(
    storage_key: str, *, prefix: str, sep: str, suffix: str = ""
) -> tuple[str, str, bool] | None:
    """Extract (detected_at, incident_id, exact_key) from a sorted incident storage key."""
    if not storage_key.startswith(prefix) or (suffix and not storage_key.endswith(suffix)):
        return None
    end = -len(suffix) if suffix else None
    body = storage_key[len(prefix) : end]
    raw_ts, found, inc_id = body.partition(sep)
    if not found or not raw_ts or not inc_id:
        return None
    if _KEY_CANONICAL_TS_RE.fullmatch(raw_ts) is not None:
        return canonical_incident_timestamp(raw_ts), inc_id, sep not in inc_id and "%" not in inc_id
    return raw_ts, inc_id, False


INCIDENT_TOMBSTONE_TTL_SECONDS = 60.0
IncidentCacheValue = IncidentIndexEntry | float


def cache_incident_index_entry(
    cache: BoundedLRUMap[str, IncidentCacheValue],
    key: str,
    entry: IncidentIndexEntry | None,
    *,
    tombstone_ttl: float = INCIDENT_TOMBSTONE_TTL_SECONDS,
) -> None:
    """Store a hydrated incident entry or a TTL-bounded tombstone in cache."""
    cache.put(key, entry if entry is not None else time.monotonic() + tombstone_ttl)


def build_cached_incident_index(
    items: Iterable[tuple[str, Mapping[str, str] | None]],
    cache: BoundedLRUMap[str, IncidentCacheValue],
    *,
    prefix: str,
    sep: str,
    suffix: str = "",
) -> list[IncidentIndexEntry]:
    """Build incident index entries from metadata, a hydration cache, or key parsing."""
    now = time.monotonic()
    entries: list[IncidentIndexEntry] = []
    for key, meta in items:
        if key in cache:
            cached = cache[key]
            if isinstance(cached, IncidentIndexEntry):
                cache.touch(key)
                entries.append(cached)
                continue
            if now < cached:
                cache.touch(key)
                continue
            cache.pop(key, None)
        if (decoded := decode_incident_metadata(key, meta)) is not None:
            entries.append(decoded)
        elif (
            parts := parse_incident_key_parts(key, prefix=prefix, sep=sep, suffix=suffix)
        ) is not None:
            entries.append(
                IncidentIndexEntry(key, parts[0], parts[1], has_metadata=False, exact_key=parts[2])
            )
    return entries


def matches_incident_query(
    item: SecurityIncident | IncidentIndexEntry, query: IncidentQuery
) -> bool:
    """Return True if an incident or index entry matches all filters in query."""
    return (
        (query.app_id is None or item.app_id == query.app_id)
        and (query.ledger_id is None or item.ledger_id == query.ledger_id)
        and (query.stream_key is None or item.stream_key == query.stream_key)
        and (query.halted is None or item.halted is query.halted)
    )


def paginate_incidents(
    incidents: Sequence[SecurityIncident], query: IncidentQuery
) -> SecurityIncidentPage:
    """Filter and paginate an in-memory sequence of SecurityIncidents."""
    filtered = [inc for inc in incidents if matches_incident_query(inc, query)]
    total = len(filtered)
    if query.cursor_key is not None:
        remaining = [
            inc
            for inc in filtered
            if incident_sort_key(inc.detected_at, inc.incident_id) < query.cursor_key
        ]
        page = remaining[: query.limit]
        has_more = len(remaining) > len(page)
    else:
        page = filtered[query.offset : query.offset + query.limit]
        has_more = (query.offset + len(page)) < total
    next_cursor = next_incident_cursor(page, has_more=has_more)
    return SecurityIncidentPage(
        items=page,
        total=total,
        limit=query.limit,
        offset=query.offset,
        cursor=query.cursor,
        next_cursor=next_cursor,
        has_more=has_more,
    )


def collect_anchors(
    base: Sequence[tuple[int, str]] = (),
    *extras: tuple[int, str] | None,
) -> tuple[tuple[int, str], ...]:
    """Deduplicate non-None (version, entry_hash) anchors while keeping all distinct hashes."""
    return tuple(dict.fromkeys([*base, *(a for a in extras if a is not None)]))


def anchor_violations(
    anchors: Sequence[tuple[int, str]],
    *,
    head: tuple[int, str] | None,
    entries: Sequence[tuple[int, str]] = (),
) -> list[str]:
    """Check observed head and entries against all retained (version, entry_hash) anchors."""
    seen: dict[int, str] = {}
    forks: list[str] = []
    rollbacks: list[str] = []
    for anchor_ver, anchor_hash in anchors:
        if seen.setdefault(anchor_ver, anchor_hash) != anchor_hash:
            forks.append(f"fork:known_v{anchor_ver}_hash_changed")
            continue
        if any(ver == anchor_ver and eh != anchor_hash for ver, eh in entries):
            forks.append(f"fork:known_v{anchor_ver}_hash_changed")
        elif head is None:
            rollbacks.append(f"rollback:known_v{anchor_ver}_got_empty")
        elif head[0] == anchor_ver and head[1] != anchor_hash:
            forks.append(f"fork:known_v{anchor_ver}_hash_changed")
        elif head[0] < anchor_ver:
            rollbacks.append(f"rollback:known_v{anchor_ver}_got_v{head[0]}")
    return list(dict.fromkeys([*forks, *rollbacks]))


def merge_batch_stream_issues(report: Any, batch: Any, stream_report_cls: type[Any]) -> Any:
    """Fold parse, misplaced, and orphan stream_issues into a WormVerificationReport."""
    extra_global = [*batch.parse_issues, *batch.misplaced_issues]
    if not extra_global and not batch.stream_issues:
        return report
    seen = {(s.app_id, s.ledger_id, s.stream_key) for s in report.streams}
    upd = [
        s.model_copy(update={"valid": False, "issues": [*s.issues, *e]})
        if (e := batch.stream_issues.get((s.app_id, s.ledger_id, s.stream_key)))
        else s
        for s in report.streams
    ] + [
        stream_report_cls(
            app_id=a, ledger_id=ldg, stream_key=sk, valid=False, record_count=0, issues=list(e)
        )
        for (a, ldg, sk), e in sorted(batch.stream_issues.items())
        if (a, ldg, sk) not in seen
    ]
    ok = not extra_global and not report.global_issues and all(s.valid for s in upd)
    return report.model_copy(
        update={
            "valid": ok,
            "total_records": report.total_records + len(extra_global),
            "corrupted_records": report.corrupted_records + batch.corrupted_count,
            "total_streams": len(upd),
            "streams": upd,
            "global_issues": [*extra_global, *report.global_issues],
        }
    )


def epoch_cutover_genesis_matches(history: Sequence[Any], expected_cutover: Any) -> bool:
    """Return True when history is a single v1 genesis carrying expected_cutover."""
    if len(history) != 1 or history[0].version != 1:
        return False
    payload = history[0].payload
    if isinstance(payload, Mapping):
        return payload.get("epoch_cutover") == expected_cutover
    return getattr(payload, "epoch_cutover", None) == expected_cutover


CALLER_ERRORS = (
    ValueError,
    TypeError,
    LookupError,
    AttributeError,
    ArithmeticError,
    AssertionError,
)
_IO_DRIVER_PREFIXES = (
    "aiohttp",
    "asyncpg",
    "azure.",
    "botocore",
    "bson",
    "grpc",
    "httpcore",
    "httpx",
    "motor",
    "psycopg",
    "pymongo",
    "redis",
    "sqlalchemy",
    "sqlite3",
    "urllib3",
)


def is_driver_io_error(exc: Exception) -> bool:
    """Return True if exc comes from a known database or HTTP driver module."""
    mod = type(exc).__module__
    return any(mod == p.rstrip(".") or mod.startswith(p) for p in _IO_DRIVER_PREFIXES)


async def resolve_epoch_activation(
    privacy: Any,
    ledger_id: str,
    base_subject_id: str,
    target_stream_key: str,
    epoch_cutover: Any,
) -> tuple[bool, str | None]:
    """Return (should_activate, active_key); raise on stale or non-monotonic epoch."""
    rec = await privacy.store.get_by_subject_id(base_subject_id)
    active = None if rec is None else rec.active_stream_key(ledger_id)
    if active == target_stream_key:
        return False, active
    prev = epoch_cutover.get("previous_stream_key") if isinstance(epoch_cutover, Mapping) else None
    if prev is not None and active != prev:
        raise ValueError(
            f"Cannot activate epoch {target_stream_key!r}: "
            f"active stream is {active!r}, expected {prev!r}"
        )
    pat = rf"{re.escape(base_subject_id)}\.e([2-9]|[1-9][0-9]+)"
    if active and (tm := re.fullmatch(pat, target_stream_key)):
        if (am := re.fullmatch(pat, active)) and int(tm.group(1)) <= int(am.group(1)):
            raise ValueError(f"Cannot activate epoch {target_stream_key!r}: active is {active!r}")
    return True, active


def _normalize_error_loc(
    loc: tuple[Any, ...], schema: Mapping[str, Any], *, err_type: str | None = None
) -> tuple[Any, ...]:
    """Strip Pydantic tagged-union branch labels from an error loc using core schema."""
    defs = {d["ref"]: d for d in schema.get("definitions", ())}
    out: list[Any] = []
    cur: Mapping[str, Any] = schema
    i = 0
    while i < len(loc) or err_type == "union_tag_invalid":
        kind = cur.get("type")
        if kind == "definition-ref":
            cur = defs[cur["schema_ref"]]
        elif "schema" in cur:
            cur = cur["schema"]
        elif i >= len(loc):
            if kind == "tagged-union" and isinstance(disc := cur.get("discriminator"), str):
                out.append(disc)
            break
        elif kind == "model-fields" and loc[i] in cur["fields"]:
            out.append(loc[i])
            cur = cur["fields"][loc[i]]
            i += 1
        elif kind == "tagged-union" and loc[i] in cur["choices"]:
            cur = cur["choices"][loc[i]]
            i += 1
        elif kind in ("list", "sequence"):
            out.append(loc[i])
            cur = cur["items_schema"]
            i += 1
        elif kind == "dict":
            out.append(loc[i])
            cur = cur["values_schema"]
            i += 1
        else:
            out.extend(loc[i:])
            break
    return tuple(out)


def validation_errors_in_redacted_paths(
    exc: Any,
    redacted_paths: Sequence[str],
    *,
    model_cls: type[Any] | None = None,
) -> bool:
    """Return True when every Pydantic ValidationError loc falls under a redacted path."""
    if not redacted_paths:
        return False
    if "" in redacted_paths:
        return True
    schema = getattr(model_cls, "__pydantic_core_schema__", None)
    prefixes = tuple(tuple(p.split(".")) for p in redacted_paths)
    errs = exc.errors()
    return bool(errs) and all(
        any(norm[: len(pfx)] == pfx for pfx in prefixes)
        for e in errs
        for norm in (
            _normalize_error_loc(e["loc"], schema, err_type=e.get("type"))
            if schema is not None
            else e["loc"],
        )
    )


def validate_stream_key_field(stream_key: str, schema: Any) -> str:
    """Validate stream_key field name and confirm it exists on schema when provided."""
    if not isinstance(stream_key, str) or not (clean := stream_key.strip()):
        raise ValueError("stream_key field name is required")
    if schema is not None and clean not in schema.model_fields:
        raise ValueError(f"stream_key {clean!r} is not a field on schema {schema.__name__}")
    return clean


def clean_text(value: str, name: str, max_len: int | None = None) -> str:
    """Strip and validate a required non-empty string field with optional max length."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if not (clean := value.strip()):
        raise ValueError(f"{name} is required")
    if max_len is not None and len(clean) > max_len:
        raise ValueError(f"{name} must be <= {max_len} characters")
    return clean


def clean_stream_key(stream_key: str) -> str:
    """Strip and validate a non-system stream_key identifier."""
    return validate_identifier(
        clean_text(stream_key, "stream_key"), field_name="stream_key", disallow_system=True
    )


async def execute_epoch_cutover(
    ledger: Any,
    prep: Any,
    ec: Any,
    *,
    raw_stream_key: str,
    base_subject_id: str | None,
    error_cls: type[Exception],
) -> Any:
    """Append or resume a v1 cutover genesis, flush it, and advance subject epoch via CAS."""
    cfg = ledger._privacy_cfg
    should_activate, expected_sk = (
        await resolve_epoch_activation(
            cfg[0], ledger.ledger_id, base_subject_id, raw_stream_key, ec
        )
        if base_subject_id is not None and cfg is not None
        else (False, None)
    )
    raw_st = raw_stream_key if base_subject_id is not None else None
    existing = await ledger.get_latest_unverified(raw_stream_key, decrypt=False, by_subject_id=True)
    if existing is not None:
        hist = (
            await ledger.get_history(raw_stream_key, decrypt=False, by_subject_id=True)
            if isinstance(existing, LedgerEntry) and existing.version == 1
            else []
        )
        if not epoch_cutover_genesis_matches(hist, ec):
            raise ValueError(f"Target epoch stream {raw_stream_key!r} already exists")
        genesis = (
            (await ledger._unprotect_typed(cfg, hist, raw_stream_key))[0]
            if cfg is not None
            else hist[0]
        )
    else:
        genesis = await ledger._append_prepared(prep, True, True, raw_st)
    if not await ledger.flush(stream_keys=[raw_stream_key], by_subject_id=True):
        raise error_cls(
            f"Epoch cutover genesis for {raw_stream_key!r} failed to flush to outbox topic"
        )
    if should_activate and base_subject_id is not None and cfg is not None:
        await cfg[0].set_stream_epoch(
            base_subject_id,
            ledger.ledger_id,
            raw_stream_key,
            expected_stream_key=expected_sk,
        )
    return genesis
