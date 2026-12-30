from __future__ import annotations

import asyncio
import inspect
import math
import os
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Hashable, Iterable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Generic, Literal, TypeVar, cast

from dapr_ledger.models import validate_identifier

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
        if iv is not None and (not math.isfinite(iv) or iv < 0):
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
