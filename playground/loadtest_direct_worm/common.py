"""Shared configuration, helpers, and latency telemetry for the Direct-to-WORM load test."""

from __future__ import annotations

import math
import os
import re
import socket
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

RECENT_WINDOW_SIZE = 2000
MAX_RPS = 10_000.0
_WINNER_RE = re.compile(r"\bwinner=([^\s]+)")
_ATTEMPTS_RE = re.compile(r"\battempts=(\d+)")
_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]+")


def utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw else default


def env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    return float(raw) if raw else default


def split_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def sanitize_stream_key(name: str) -> str:
    """Return a valid dapr-ledger stream_key matching ``[A-Za-z0-9._-]{1,128}``."""
    cleaned = _SAFE_CHAR_RE.sub("-", (name or "").strip()).strip("-")
    if not cleaned or cleaned in (".", ".."):
        cleaned = "replica"
    if cleaned.startswith("system."):
        cleaned = f"r-{cleaned}"
    return cleaned[:128]


def default_replica_name() -> str:
    for var in ("REPLICA_NAME", "CONTAINER_APP_REPLICA_NAME", "HOSTNAME"):
        val = os.getenv(var, "").strip()
        if val:
            return sanitize_stream_key(val)
    return sanitize_stream_key(socket.gethostname())


def parse_winner_from_notes(notes: str | None) -> str | None:
    """Extract the winning replica name from a ``winner=<name>`` token in entry notes."""
    if not notes:
        return None
    match = _WINNER_RE.search(notes)
    return match.group(1) if match else None


def parse_attempts_from_notes(notes: str | None) -> int | None:
    """Extract the attempt count from an ``attempts=<n>`` token in entry notes."""
    if not notes:
        return None
    match = _ATTEMPTS_RE.search(notes)
    return int(match.group(1)) if match else None


def percentile(sorted_values: list[float], pct: float) -> float | None:
    if not sorted_values:
        return None
    idx = min(len(sorted_values) - 1, max(0, math.ceil(pct / 100 * len(sorted_values)) - 1))
    return round(sorted_values[idx], 2)


def _finite_round(value: float, digits: int = 2) -> float | None:
    if not math.isfinite(value):
        return None
    return round(value, digits)


@dataclass(frozen=True)
class LoadtestConfig:
    """Configuration shared by competing writer replicas and the DB-backed dashboard reader."""

    replica_name: str
    app_id: str
    ledger_ids: tuple[str, ...]
    streams_per_ledger: int
    stream_prefix: str
    stress_ledger_id: str
    stress_stream_key: str
    stress_rps: float
    stress_max_retries: int
    stats_ledger_id: str
    stats_interval_seconds: float
    baseline_writes: int
    mongo_uri: str
    mongo_db: str
    mongo_max_pool_size: int
    mongo_auto_create_indexes: bool
    azure_connection_string: str | None
    azure_account_url: str | None
    checkpoints_container: str
    azure_ensure_container: bool
    replica_rps: float
    writer_concurrency: int
    max_conflict_retries: int
    outbox_interval: float
    outbox_lease_ttl: float
    auto_start: bool
    duration_seconds: float
    host: str
    port: int

    @property
    def stream_keys(self) -> tuple[str, ...]:
        width = max(2, len(str(self.streams_per_ledger)))
        return tuple(
            f"{self.stream_prefix}{i:0{width}d}" for i in range(1, self.streams_per_ledger + 1)
        )

    @property
    def all_ledger_ids(self) -> tuple[str, ...]:
        seen: list[str] = []
        for lid in (*self.ledger_ids, self.stress_ledger_id, self.stats_ledger_id):
            if lid and lid not in seen:
                seen.append(lid)
        return tuple(seen)

    @property
    def worm_target_label(self) -> str:
        if self.azure_connection_string:
            return f"azurite:{self.checkpoints_container}"
        if self.azure_account_url:
            host = (
                self.azure_account_url.removeprefix("https://").removeprefix("http://").rstrip("/")
            )
            return f"{host}/{self.checkpoints_container}"
        return f"injected:{self.checkpoints_container}"

    @classmethod
    def from_env(cls) -> LoadtestConfig:
        ledger_ids = split_csv(os.getenv("LOADTEST_LEDGER_IDS", "ledger_alpha,ledger_beta"))
        streams_per_ledger = env_int("LOADTEST_STREAMS_PER_LEDGER", 20)
        if streams_per_ledger < 1:
            raise ValueError("LOADTEST_STREAMS_PER_LEDGER must be >= 1")
        writer_concurrency = env_int("LOADTEST_CONCURRENCY", 4)
        if writer_concurrency < 1:
            raise ValueError("LOADTEST_CONCURRENCY must be >= 1")
        replica_rps = env_float("LOADTEST_REPLICA_RPS", 5.0)
        if not math.isfinite(replica_rps) or replica_rps < 0 or replica_rps > MAX_RPS:
            raise ValueError(f"LOADTEST_REPLICA_RPS must be >= 0 and <= {MAX_RPS:g}")
        stress_rps = env_float("LOADTEST_STRESS_RPS", 2.0)
        if not math.isfinite(stress_rps) or stress_rps < 0 or stress_rps > MAX_RPS:
            raise ValueError(f"LOADTEST_STRESS_RPS must be >= 0 and <= {MAX_RPS:g}")
        duration_seconds = env_float("LOADTEST_DURATION_SECONDS", 600.0)
        if not math.isfinite(duration_seconds) or duration_seconds < 0:
            raise ValueError("LOADTEST_DURATION_SECONDS must be >= 0")
        conn_str = os.getenv("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
        account_url = os.getenv("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
        ensure_default = conn_str is not None
        return cls(
            replica_name=default_replica_name(),
            app_id=os.getenv("APP_ID") or os.getenv("DAPR_APP_ID") or "direct-worm-loadtest",
            ledger_ids=ledger_ids,
            streams_per_ledger=streams_per_ledger,
            stream_prefix=os.getenv("LOADTEST_STREAM_PREFIX", "stream-"),
            stress_ledger_id=os.getenv("LOADTEST_STRESS_LEDGER_ID", "stress_ledger").strip(),
            stress_stream_key=sanitize_stream_key(
                os.getenv("LOADTEST_STRESS_STREAM_KEY", "hot-stream")
            ),
            stress_rps=stress_rps,
            stress_max_retries=max(0, env_int("LOADTEST_STRESS_MAX_RETRIES", 8)),
            stats_ledger_id=os.getenv("LOADTEST_STATS_LEDGER_ID", "latencystats").strip(),
            stats_interval_seconds=max(1.0, env_float("LOADTEST_STATS_INTERVAL_SECONDS", 10.0)),
            baseline_writes=max(0, env_int("LOADTEST_BASELINE_WRITES", 5)),
            mongo_uri=os.getenv("MONGO_URI", "mongodb://mongo:27017"),
            mongo_db=os.getenv("MONGO_DB", "dapr_ledger_direct_worm"),
            mongo_max_pool_size=max(1, env_int("MONGO_MAX_POOL_SIZE", 5)),
            mongo_auto_create_indexes=env_bool("MONGO_AUTO_CREATE_INDEXES", True),
            azure_connection_string=conn_str,
            azure_account_url=account_url,
            checkpoints_container=os.getenv("CHECKPOINTS_CONTAINER", "checkpoints").strip(),
            azure_ensure_container=env_bool("AZURE_ENSURE_CONTAINER", ensure_default),
            replica_rps=replica_rps,
            writer_concurrency=writer_concurrency,
            max_conflict_retries=max(0, env_int("LOADTEST_MAX_CONFLICT_RETRIES", 0)),
            outbox_interval=max(0.1, env_float("LOADTEST_OUTBOX_INTERVAL_SECONDS", 1.0)),
            outbox_lease_ttl=max(1.0, env_float("LOADTEST_OUTBOX_LEASE_TTL_SECONDS", 15.0)),
            auto_start=env_bool("LOADTEST_AUTO_START", True),
            duration_seconds=duration_seconds,
            host=os.getenv("HOST", "0.0.0.0"),  # noqa: S104
            port=env_int("PORT", 8000),
        )


@dataclass
class LedgerLatencyBucket:
    """In-memory write latency and outcome counters for one ledger (or overall)."""

    window_size: int = RECENT_WINDOW_SIZE
    wins: int = 0
    conflicts: int = 0
    errors: int = 0
    total_latency_ms: float = 0.0
    total_attempts_on_wins: int = 0
    max_attempts_to_win: int = 0
    last_error: str | None = None
    last_win_at: str | None = None
    recent_ms: deque[float] = field(init=False)

    def __post_init__(self) -> None:
        self.recent_ms = deque(maxlen=self.window_size)

    def record_win(self, latency_ms: float, *, attempts_to_win: int = 1) -> None:
        if not math.isfinite(latency_ms) or latency_ms < 0:
            return
        attempts = max(1, int(attempts_to_win))
        self.wins += 1
        self.total_latency_ms += latency_ms
        self.total_attempts_on_wins += attempts
        if attempts > self.max_attempts_to_win:
            self.max_attempts_to_win = attempts
        self.recent_ms.append(latency_ms)
        self.last_win_at = utc_iso()

    def record_conflict(self) -> None:
        self.conflicts += 1

    def record_error(self, error_text: str) -> None:
        self.errors += 1
        self.last_error = error_text[:240]

    def reset(self) -> None:
        self.wins = 0
        self.conflicts = 0
        self.errors = 0
        self.total_latency_ms = 0.0
        self.total_attempts_on_wins = 0
        self.max_attempts_to_win = 0
        self.last_error = None
        self.last_win_at = None
        self.recent_ms.clear()

    def to_dict(self) -> dict[str, Any]:
        recent_sorted = sorted(self.recent_ms)
        avg_all = _finite_round(self.total_latency_ms / self.wins) if self.wins else None
        avg_recent = (
            _finite_round(sum(recent_sorted) / len(recent_sorted)) if recent_sorted else None
        )
        avg_attempts = _finite_round(self.total_attempts_on_wins / self.wins) if self.wins else None
        return {
            "wins": self.wins,
            "conflicts": self.conflicts,
            "errors": self.errors,
            "avg_latency_ms": avg_all,
            "recent_avg_latency_ms": avg_recent,
            "p50_ms": percentile(recent_sorted, 50),
            "p95_ms": percentile(recent_sorted, 95),
            "max_ms": _finite_round(recent_sorted[-1]) if recent_sorted else None,
            "avg_attempts_to_win": avg_attempts,
            "max_attempts_to_win": self.max_attempts_to_win,
            "recent_samples": len(recent_sorted),
            "last_win_at": self.last_win_at,
            "last_error": self.last_error,
        }


class InMemoryLatencyStats:
    """Process-local telemetry flushed periodically to the uncontended ``latencystats`` ledger."""

    def __init__(
        self,
        contended_ledger_ids: tuple[str, ...],
        *,
        stress_ledger_id: str,
        window_size: int = RECENT_WINDOW_SIZE,
    ) -> None:
        self._window_size = window_size
        self._stress_ledger_id = stress_ledger_id
        self._multi_stream_ids = tuple(
            lid for lid in contended_ledger_ids if lid != stress_ledger_id
        )
        self._baseline_samples: list[float] = []
        self._uncontended = LedgerLatencyBucket(window_size=window_size)
        self._worm_writes = LedgerLatencyBucket(window_size=window_size)
        self._last_worm_write_ms: float = -1.0
        self._overall = LedgerLatencyBucket(window_size=window_size)
        self._by_ledger: dict[str, LedgerLatencyBucket] = {
            lid: LedgerLatencyBucket(window_size=window_size) for lid in contended_ledger_ids
        }
        self._started_at = time.monotonic()

    def _bucket(self, ledger_id: str) -> LedgerLatencyBucket:
        bucket = self._by_ledger.get(ledger_id)
        if bucket is None:
            bucket = LedgerLatencyBucket(window_size=self._window_size)
            self._by_ledger[ledger_id] = bucket
        return bucket

    def record_baseline_sample(self, latency_ms: float) -> None:
        if math.isfinite(latency_ms) and latency_ms >= 0:
            self._baseline_samples.append(round(latency_ms, 2))

    @property
    def last_worm_write_ms(self) -> float:
        return self._last_worm_write_ms

    def record_uncontended_write(self, latency_ms: float) -> None:
        self._uncontended.record_win(latency_ms, attempts_to_win=1)

    def record_worm_write(self, latency_ms: float) -> None:
        if not math.isfinite(latency_ms) or latency_ms < 0:
            return
        self._last_worm_write_ms = round(latency_ms, 2)
        self._worm_writes.record_win(latency_ms, attempts_to_win=1)

    def record_worm_write_error(self, error_text: str) -> None:
        self._worm_writes.record_error(error_text)

    def record_win(self, ledger_id: str, latency_ms: float, *, attempts_to_win: int = 1) -> None:
        self._overall.record_win(latency_ms, attempts_to_win=attempts_to_win)
        self._bucket(ledger_id).record_win(latency_ms, attempts_to_win=attempts_to_win)

    def record_conflict(self, ledger_id: str) -> None:
        self._overall.record_conflict()
        self._bucket(ledger_id).record_conflict()

    def record_error(self, ledger_id: str, error_text: str) -> None:
        self._overall.record_error(error_text)
        self._bucket(ledger_id).record_error(error_text)

    def baseline_summary(self) -> dict[str, Any]:
        if not self._baseline_samples:
            return {"samples": 0, "avg_ms": None, "min_ms": None, "max_ms": None}
        return {
            "samples": len(self._baseline_samples),
            "avg_ms": _finite_round(sum(self._baseline_samples) / len(self._baseline_samples)),
            "min_ms": _finite_round(min(self._baseline_samples)),
            "max_ms": _finite_round(max(self._baseline_samples)),
        }

    def _multi_stream_summary(self) -> dict[str, Any]:
        wins = 0
        conflicts = 0
        errors = 0
        total_ms = 0.0
        total_attempts = 0
        max_attempts = 0
        for lid in self._multi_stream_ids:
            b = self._by_ledger.get(lid)
            if b is None:
                continue
            wins += b.wins
            conflicts += b.conflicts
            errors += b.errors
            total_ms += b.total_latency_ms
            total_attempts += b.total_attempts_on_wins
            max_attempts = max(max_attempts, b.max_attempts_to_win)
        return {
            "wins": wins,
            "conflicts": conflicts,
            "errors": errors,
            "avg_latency_ms": _finite_round(total_ms / wins) if wins else None,
            "avg_attempts_to_win": _finite_round(total_attempts / wins) if wins else None,
            "max_attempts_to_win": max_attempts,
        }

    def reset(self) -> None:
        self._uncontended.reset()
        self._worm_writes.reset()
        self._last_worm_write_ms = -1.0
        self._overall.reset()
        for bucket in self._by_ledger.values():
            bucket.reset()
        self._started_at = time.monotonic()

    def snapshot(
        self,
        *,
        replica_name: str,
        outbox_ticks: int,
        outbox_errors: int,
    ) -> dict[str, Any]:
        uptime = max(time.monotonic() - self._started_at, 1e-6)
        overall = self._overall.to_dict()
        stress = self._bucket(self._stress_ledger_id).to_dict()
        worm_writes = self._worm_writes.to_dict()
        worm_writes["last_latency_ms"] = self._last_worm_write_ms
        return {
            "replica": replica_name,
            "writes_per_second": _finite_round(self._overall.wins / uptime) or 0.0,
            "uptime_seconds": _finite_round(uptime, 1) or 0.0,
            "outbox_ticks": outbox_ticks,
            "outbox_errors": outbox_errors,
            "worm_write_latency_ms": self._last_worm_write_ms,
            "worm_writes": worm_writes,
            "startup_baseline": self.baseline_summary(),
            "uncontended_stats_writes": self._uncontended.to_dict(),
            "multi_stream": self._multi_stream_summary(),
            "stress": stress,
            **overall,
            "by_ledger": {lid: b.to_dict() for lid, b in sorted(self._by_ledger.items())},
        }
