from __future__ import annotations

import asyncio
import math
import os
from collections.abc import AsyncIterator, Hashable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, TypeVar

K = TypeVar("K", bound=Hashable)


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


def stat_fingerprint(path: Path) -> tuple[int, int, int] | None:
    """Return a cheap metadata fingerprint for path, or None if unavailable."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def validate_reload_interval(value: float | None) -> float | None:
    """Validate an optional non-negative finite reload interval in seconds."""
    if value is not None and (not math.isfinite(value) or value < 0):
        raise ValueError("reload_interval_seconds must be finite and >= 0 or None")
    return value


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


_MAX_INCIDENT_STR = 256


def _cap_str(val: Any, limit: int = _MAX_INCIDENT_STR) -> str | None:
    if not isinstance(val, str) or not val:
        return None
    clean = "".join("?" if (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F) else c for c in val)
    return clean if len(clean) <= limit else f"{clean[:limit]}...[truncated]"
