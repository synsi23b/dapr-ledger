from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

from dapr_ledger.fastapi import BytesHandler, BytesResult

_SECONDS_5M = 300
_MINUTES_1H = 60
_MINUTES_24H = 1440

HistoryGranularity = Literal["1m", "5m", "1h"]
_GRANULARITY_MINUTES: dict[HistoryGranularity, int] = {"1m": 1, "5m": 5, "1h": 60}


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _format_epoch_minute_iso(epoch_minute: int) -> str:
    return (
        datetime.fromtimestamp(epoch_minute * 60, tz=UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


class CheckpointWindowCounts(BaseModel):
    total_since_start: int
    last_5m: int
    last_1h: int
    last_24h: int


class LatencyAveragePoint(BaseModel):
    timestamp: str
    avg_ms: float
    max_ms: float
    count: int


class LatencyStats(BaseModel):
    rolling_avg_ms: float | None
    rolling_window_samples: int
    rolling_window_size: int
    last_ms: float | None
    worst_ms: float | None
    worst_at: str | None
    history_granularity: HistoryGranularity
    history_max_points: int
    avg_history: list[LatencyAveragePoint]


class LiveStatsSnapshot(BaseModel):
    started_at: str
    uptime_seconds: float
    checkpoints: CheckpointWindowCounts
    latency: LatencyStats


@dataclass(slots=True)
class _SecondBucket:
    idx: int | None = None
    count: int = 0


@dataclass(slots=True)
class _MinuteBucket:
    idx: int | None = None
    wall_minute: int = 0
    count: int = 0
    latency_sum_ms: float = 0.0
    max_latency_ms: float = 0.0


class LiveStatsCollector:
    """Bounded in-memory rolling stats collector for reference receiver pub/sub traffic."""

    def __init__(
        self,
        *,
        rolling_window_size: int = 100,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if rolling_window_size < 1:
            raise ValueError("rolling_window_size must be >= 1")
        self._rolling_window_size = rolling_window_size
        self._monotonic = monotonic_clock
        self._wall = wall_clock
        self._lock = threading.Lock()
        self._started_mono = self._monotonic()
        self._started_at = _format_utc_iso(self._wall())
        self._total_since_start = 0
        self._second_buckets = [_SecondBucket() for _ in range(_SECONDS_5M)]
        self._minute_buckets = [_MinuteBucket() for _ in range(_MINUTES_24H)]
        self._rolling_latencies: deque[float] = deque(maxlen=rolling_window_size)
        self._last_ms: float | None = None
        self._worst_ms: float | None = None
        self._worst_at: str | None = None

    def monotonic_now(self) -> float:
        """Return the current monotonic clock reading in seconds."""
        return self._monotonic()

    def record(self, duration_ms: float) -> None:
        """Record a successfully handled checkpoint message and its processing latency."""
        ms = max(0.0, float(duration_ms))
        mono_now = self._monotonic()
        wall_now = self._wall()
        sec_idx = math.floor(mono_now)
        min_idx = math.floor(mono_now / 60.0)
        wall_iso = _format_utc_iso(wall_now)
        wall_minute = math.floor(wall_now.timestamp() / 60.0)

        with self._lock:
            self._total_since_start += 1

            sec_slot = self._second_buckets[sec_idx % _SECONDS_5M]
            if sec_slot.idx != sec_idx:
                sec_slot.idx = sec_idx
                sec_slot.count = 0
            sec_slot.count += 1

            min_slot = self._minute_buckets[min_idx % _MINUTES_24H]
            if min_slot.idx != min_idx:
                min_slot.idx = min_idx
                min_slot.wall_minute = wall_minute
                min_slot.count = 0
                min_slot.latency_sum_ms = 0.0
                min_slot.max_latency_ms = 0.0
            min_slot.count += 1
            min_slot.latency_sum_ms += ms
            if ms > min_slot.max_latency_ms:
                min_slot.max_latency_ms = ms

            self._rolling_latencies.append(ms)
            self._last_ms = ms
            if self._worst_ms is None or ms > self._worst_ms:
                self._worst_ms = ms
                self._worst_at = wall_iso

    def observe_result(self, result: Any, duration_ms: float) -> bool:
        """Record latency when a Dapr pub/sub handler result represents a checkpoint message."""
        if getattr(result, "action", None) != "SUCCESS":
            return False
        detail = str(getattr(result, "detail", "") or "")
        if detail.startswith("attestation_checked:"):
            return False
        self.record(duration_ms)
        return True

    def snapshot(
        self,
        *,
        granularity: HistoryGranularity = "5m",
        max_points: int = 12,
    ) -> LiveStatsSnapshot:
        """Return a point-in-time snapshot of window counts and write latency statistics."""
        if granularity not in _GRANULARITY_MINUTES:
            raise ValueError(
                f"Unsupported granularity: {granularity!r} (expected '1m', '5m', '1h')"
            )
        if max_points < 1:
            raise ValueError("max_points must be >= 1")
        step = _GRANULARITY_MINUTES[granularity]

        mono_now = self._monotonic()
        now_sec = math.floor(mono_now)
        now_min = math.floor(mono_now / 60.0)
        uptime_seconds = max(0.0, mono_now - self._started_mono)

        with self._lock:
            last_5m = sum(
                slot.count
                for slot in self._second_buckets
                if slot.idx is not None and now_sec - _SECONDS_5M < slot.idx <= now_sec
            )
            last_1h = 0
            last_24h = 0
            grouped: dict[int, tuple[int, float, float]] = {}
            for slot in self._minute_buckets:
                if slot.idx is None or not (now_min - _MINUTES_24H < slot.idx <= now_min):
                    continue
                last_24h += slot.count
                if slot.idx > now_min - _MINUTES_1H:
                    last_1h += slot.count
                bucket_start = (slot.wall_minute // step) * step
                prev = grouped.get(bucket_start)
                if prev is None:
                    grouped[bucket_start] = (
                        slot.count,
                        slot.latency_sum_ms,
                        slot.max_latency_ms,
                    )
                else:
                    grouped[bucket_start] = (
                        prev[0] + slot.count,
                        prev[1] + slot.latency_sum_ms,
                        max(prev[2], slot.max_latency_ms),
                    )

            avg_history = [
                LatencyAveragePoint(
                    timestamp=_format_epoch_minute_iso(bucket_min),
                    avg_ms=round(lat_sum / count, 3),
                    max_ms=round(lat_max, 3),
                    count=count,
                )
                for bucket_min, (count, lat_sum, lat_max) in sorted(grouped.items())[-max_points:]
            ]
            rolling_samples = len(self._rolling_latencies)
            rolling_avg_ms = (
                round(sum(self._rolling_latencies) / rolling_samples, 3)
                if rolling_samples > 0
                else None
            )
            last_ms = round(self._last_ms, 3) if self._last_ms is not None else None
            worst_ms = round(self._worst_ms, 3) if self._worst_ms is not None else None

            return LiveStatsSnapshot(
                started_at=self._started_at,
                uptime_seconds=round(uptime_seconds, 3),
                checkpoints=CheckpointWindowCounts(
                    total_since_start=self._total_since_start,
                    last_5m=last_5m,
                    last_1h=last_1h,
                    last_24h=last_24h,
                ),
                latency=LatencyStats(
                    rolling_avg_ms=rolling_avg_ms,
                    rolling_window_samples=rolling_samples,
                    rolling_window_size=self._rolling_window_size,
                    last_ms=last_ms,
                    worst_ms=worst_ms,
                    worst_at=self._worst_at,
                    history_granularity=granularity,
                    history_max_points=max_points,
                    avg_history=avg_history,
                ),
            )


class ObservedBytesHandler:
    """Router-level BytesHandler wrapper that passively records handling latency and counts."""

    def __init__(self, inner: BytesHandler, stats: LiveStatsCollector) -> None:
        self._inner = inner
        self._stats = stats

    async def handle_bytes(self, raw: bytes) -> BytesResult:
        started = self._stats.monotonic_now()
        result = await self._inner.handle_bytes(raw)
        elapsed_ms = max(0.0, (self._stats.monotonic_now() - started) * 1000.0)
        self._stats.observe_result(result, elapsed_ms)
        return result
