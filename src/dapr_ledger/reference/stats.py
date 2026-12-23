from __future__ import annotations

import json
import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

from dapr_ledger.fastapi import BytesHandler, BytesResult

_SECONDS_1M = 60
_SECONDS_5M = 300
_MINUTES_1H = 60
_MINUTES_24H = 1440
_MAX_LABEL_LEN = 128

UNKNOWN_LABEL = "(unknown)"
DIRECT_SOURCE_LABEL = "(direct)"
OVERFLOW_LABEL = "(other)"

HistoryGranularity = Literal["1m", "5m", "1h"]
DeliveryOutcome = Literal["written", "duplicate", "dropped", "retried"]
_VALID_OUTCOMES = frozenset({"written", "duplicate", "dropped", "retried"})
_GRANULARITY_MINUTES: dict[HistoryGranularity, int] = {"1m": 1, "5m": 5, "1h": 60}


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _format_epoch_minute_iso(epoch_minute: int) -> str:
    return (
        datetime.fromtimestamp(epoch_minute * 60, tz=UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _cap_label(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned[:_MAX_LABEL_LEN]
    return None


def classify_result(result: Any) -> DeliveryOutcome | None:
    """Classify a handler result into a delivery outcome, or None if not tracked."""
    action = getattr(result, "action", None)
    detail = str(getattr(result, "detail", "") or "")
    if action == "SUCCESS":
        if detail == "checkpoint_created":
            return "written"
        if detail in ("duplicate_accepted", "recovered_existing_checkpoint"):
            return "duplicate"
        return None
    if action == "DROP":
        return "dropped"
    if action == "RETRY":
        return "retried"
    return None


def extract_delivery_context(raw: bytes, result: Any) -> tuple[str | None, str | None, str | None]:
    """Best-effort extract (source, app_id, ledger_id) from raw payload and handler result."""
    incident = getattr(result, "incident", None)
    app_id = _cap_label(getattr(incident, "app_id", None))
    ledger_id = _cap_label(getattr(incident, "ledger_id", None))
    source: str | None = None
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError, UnicodeDecodeError):
        body = None
    if isinstance(body, dict):
        source = _cap_label(body.get("source"))
        if app_id is None or ledger_id is None:
            data = body.get("data", body)
            if isinstance(data, dict):
                entry = data.get("entry")
                inner = entry if isinstance(entry, dict) else data.get("attestation")
                if isinstance(inner, dict):
                    if app_id is None:
                        app_id = _cap_label(inner.get("app_id"))
                    if ledger_id is None:
                        ledger_id = _cap_label(inner.get("ledger_id"))
    return source, app_id, ledger_id


class CheckpointWindowCounts(BaseModel):
    total_since_start: int
    last_1m: int
    last_5m: int
    last_1h: int
    last_24h: int


class DeliveryStats(BaseModel):
    packages: CheckpointWindowCounts
    writes: CheckpointWindowCounts
    duplicates: CheckpointWindowCounts
    dropped: CheckpointWindowCounts
    retried: CheckpointWindowCounts
    last_outcome: DeliveryOutcome | None
    last_write_happened: bool | None
    last_event_at: str | None
    last_write_at: str | None


class LatencyAveragePoint(BaseModel):
    timestamp: str
    avg_ms: float | None
    max_ms: float | None
    count: int
    writes: int
    duplicates: int
    dropped: int
    retried: int
    packages: int
    packages_per_min: float
    writes_per_min: float
    duplicates_per_min: float
    dropped_per_min: float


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


class SourceActivity(BaseModel):
    source: str
    packages: int
    writes: int
    duplicates: int
    dropped: int
    retried: int
    last_seen_at: str


class LedgerLiveStats(BaseModel):
    app_id: str
    ledger_id: str
    packages_per_min: int
    writes_per_min: int
    duplicates_per_min: int
    dropped_per_min: int
    retried_per_min: int
    packages_5m: int
    writes_5m: int
    duplicates_5m: int
    dropped_5m: int
    total_packages: int
    total_writes: int
    total_duplicates: int
    total_dropped: int
    total_retried: int
    write_avg_ms: float | None
    write_last_ms: float | None
    write_worst_ms: float | None
    last_outcome: DeliveryOutcome
    last_write_happened: bool
    last_event_at: str
    last_write_at: str | None
    sources: list[SourceActivity]


class LiveStatsSnapshot(BaseModel):
    started_at: str
    uptime_seconds: float
    checkpoints: CheckpointWindowCounts
    deliveries: DeliveryStats
    latency: LatencyStats
    ledgers: list[LedgerLiveStats]


def _bump_outcome(target: Any, outcome: DeliveryOutcome) -> None:
    if outcome == "written":
        target.writes += 1
    elif outcome == "duplicate":
        target.duplicates += 1
    elif outcome == "dropped":
        target.dropped += 1
    else:
        target.retried += 1


@dataclass(slots=True)
class _SecondBucket:
    idx: int | None = None
    writes: int = 0
    duplicates: int = 0
    dropped: int = 0
    retried: int = 0


@dataclass(slots=True)
class _HistoryBucket:
    writes: int = 0
    duplicates: int = 0
    dropped: int = 0
    retried: int = 0
    latency_sum_ms: float = 0.0
    max_latency_ms: float = 0.0


@dataclass(slots=True)
class _MinuteBucket:
    idx: int | None = None
    history: dict[int, _HistoryBucket] = field(default_factory=dict)


@dataclass(slots=True)
class _SourceState:
    writes: int = 0
    duplicates: int = 0
    dropped: int = 0
    retried: int = 0
    last_seen_at: str = ""


@dataclass(slots=True)
class _LedgerState:
    second_buckets: list[_SecondBucket]
    rolling_latencies: deque[float]
    writes: int = 0
    duplicates: int = 0
    dropped: int = 0
    retried: int = 0
    last_ms: float | None = None
    worst_ms: float | None = None
    last_outcome: DeliveryOutcome = "written"
    last_event_at: str = ""
    last_write_at: str | None = None
    sources: dict[str, _SourceState] = field(default_factory=dict)


class LiveStatsCollector:
    """Bounded in-memory rolling stats collector for reference receiver pub/sub traffic."""

    def __init__(
        self,
        *,
        rolling_window_size: int = 100,
        max_ledgers: int = 128,
        max_sources_per_ledger: int = 16,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if rolling_window_size < 1:
            raise ValueError("rolling_window_size must be >= 1")
        if max_ledgers < 1:
            raise ValueError("max_ledgers must be >= 1")
        if max_sources_per_ledger < 1:
            raise ValueError("max_sources_per_ledger must be >= 1")
        self._rolling_window_size = rolling_window_size
        self._max_ledgers = max_ledgers
        self._max_sources_per_ledger = max_sources_per_ledger
        self._monotonic = monotonic_clock
        self._wall = wall_clock
        self._lock = threading.Lock()
        self._started_mono = self._monotonic()
        self._started_at = _format_utc_iso(self._wall())
        self.writes = 0
        self.duplicates = 0
        self.dropped = 0
        self.retried = 0
        self._second_buckets = [_SecondBucket() for _ in range(_SECONDS_5M)]
        self._minute_buckets = [_MinuteBucket() for _ in range(_MINUTES_24H)]
        self._rolling_latencies: deque[float] = deque(maxlen=rolling_window_size)
        self._last_ms: float | None = None
        self._worst_ms: float | None = None
        self._worst_at: str | None = None
        self._last_outcome: DeliveryOutcome | None = None
        self._last_event_at: str | None = None
        self._last_write_at: str | None = None
        self._ledgers: dict[tuple[str, str], _LedgerState] = {}

    def monotonic_now(self) -> float:
        """Return the current monotonic clock reading in seconds."""
        return self._monotonic()

    def record(
        self,
        duration_ms: float,
        *,
        outcome: DeliveryOutcome = "written",
        app_id: str | None = None,
        ledger_id: str | None = None,
        source: str | None = None,
    ) -> None:
        """Record a classified delivery outcome; latency samples are recorded only for writes."""
        if outcome not in _VALID_OUTCOMES:
            raise ValueError(f"Unsupported delivery outcome: {outcome!r}")
        ms = max(0.0, float(duration_ms))
        mono_now = self._monotonic()
        wall_now = self._wall()
        sec_idx = math.floor(mono_now)
        min_idx = math.floor(mono_now / 60.0)
        wall_iso = _format_utc_iso(wall_now)
        wall_minute = math.floor(wall_now.timestamp() / 60.0)
        norm_app = _cap_label(app_id) or UNKNOWN_LABEL
        norm_ledger = _cap_label(ledger_id) or UNKNOWN_LABEL
        norm_source = _cap_label(source) or DIRECT_SOURCE_LABEL

        with self._lock:
            _bump_outcome(self, outcome)
            self._last_outcome = outcome
            self._last_event_at = wall_iso

            sec_slot = self._second_buckets[sec_idx % _SECONDS_5M]
            if sec_slot.idx != sec_idx:
                sec_slot.idx = sec_idx
                sec_slot.writes = 0
                sec_slot.duplicates = 0
                sec_slot.dropped = 0
                sec_slot.retried = 0
            _bump_outcome(sec_slot, outcome)

            min_slot = self._minute_buckets[min_idx % _MINUTES_24H]
            if min_slot.idx != min_idx:
                min_slot.idx = min_idx
                min_slot.history.clear()
            # Wall clock boundaries need not fall on monotonic minute boundaries.
            history_slot = min_slot.history.get(wall_minute)
            if history_slot is None:
                history_slot = min_slot.history[wall_minute] = _HistoryBucket()
            _bump_outcome(history_slot, outcome)

            if outcome == "written":
                history_slot.latency_sum_ms += ms
                if ms > history_slot.max_latency_ms:
                    history_slot.max_latency_ms = ms
                self._rolling_latencies.append(ms)
                self._last_ms = ms
                self._last_write_at = wall_iso
                if self._worst_ms is None or ms > self._worst_ms:
                    self._worst_ms = ms
                    self._worst_at = wall_iso

            ledger_key = (norm_app, norm_ledger)
            if ledger_key not in self._ledgers and len(self._ledgers) >= self._max_ledgers:
                ledger_key = (OVERFLOW_LABEL, OVERFLOW_LABEL)
            ledger = self._ledgers.get(ledger_key)
            if ledger is None:
                ledger = _LedgerState(
                    second_buckets=[_SecondBucket() for _ in range(_SECONDS_5M)],
                    rolling_latencies=deque(maxlen=self._rolling_window_size),
                )
                self._ledgers[ledger_key] = ledger

            _bump_outcome(ledger, outcome)
            ledger.last_outcome = outcome
            ledger.last_event_at = wall_iso

            l_slot = ledger.second_buckets[sec_idx % _SECONDS_5M]
            if l_slot.idx != sec_idx:
                l_slot.idx = sec_idx
                l_slot.writes = 0
                l_slot.duplicates = 0
                l_slot.dropped = 0
                l_slot.retried = 0
            _bump_outcome(l_slot, outcome)

            if outcome == "written":
                ledger.rolling_latencies.append(ms)
                ledger.last_ms = ms
                ledger.last_write_at = wall_iso
                if ledger.worst_ms is None or ms > ledger.worst_ms:
                    ledger.worst_ms = ms

            src_key = norm_source
            if (
                src_key not in ledger.sources
                and len(ledger.sources) >= self._max_sources_per_ledger
            ):
                src_key = OVERFLOW_LABEL
            src_state = ledger.sources.get(src_key)
            if src_state is None:
                src_state = _SourceState()
                ledger.sources[src_key] = src_state
            _bump_outcome(src_state, outcome)
            src_state.last_seen_at = wall_iso

    def observe_result(
        self,
        result: Any,
        duration_ms: float,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        source: str | None = None,
    ) -> bool:
        """Record a Dapr pub/sub handler result when it maps to a tracked delivery outcome."""
        outcome = classify_result(result)
        if outcome is None:
            return False
        self.record(
            duration_ms,
            outcome=outcome,
            app_id=app_id,
            ledger_id=ledger_id,
            source=source,
        )
        return True

    def snapshot(
        self,
        *,
        granularity: HistoryGranularity = "5m",
        max_points: int = 12,
    ) -> LiveStatsSnapshot:
        """Return a point-in-time snapshot of delivery counts, write latency, and ledger stats."""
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
            w_1m = d_1m = x_1m = r_1m = 0
            w_5m = d_5m = x_5m = r_5m = 0
            for slot in self._second_buckets:
                if slot.idx is not None and now_sec - _SECONDS_5M < slot.idx <= now_sec:
                    w_5m += slot.writes
                    d_5m += slot.duplicates
                    x_5m += slot.dropped
                    r_5m += slot.retried
                    if slot.idx > now_sec - _SECONDS_1M:
                        w_1m += slot.writes
                        d_1m += slot.duplicates
                        x_1m += slot.dropped
                        r_1m += slot.retried

            w_1h = d_1h = x_1h = r_1h = 0
            w_24h = d_24h = x_24h = r_24h = 0
            grouped: dict[int, list[float]] = {}
            for minute_slot in self._minute_buckets:
                if minute_slot.idx is None or not (
                    now_min - _MINUTES_24H < minute_slot.idx <= now_min
                ):
                    continue
                for wall_minute, slot in minute_slot.history.items():
                    w_24h += slot.writes
                    d_24h += slot.duplicates
                    x_24h += slot.dropped
                    r_24h += slot.retried
                    if minute_slot.idx > now_min - _MINUTES_1H:
                        w_1h += slot.writes
                        d_1h += slot.duplicates
                        x_1h += slot.dropped
                        r_1h += slot.retried
                    bucket_start = (wall_minute // step) * step
                    agg = grouped.get(bucket_start)
                    if agg is None:
                        grouped[bucket_start] = [
                            slot.writes,
                            slot.duplicates,
                            slot.dropped,
                            slot.retried,
                            slot.latency_sum_ms,
                            slot.max_latency_ms,
                        ]
                    else:
                        agg[0] += slot.writes
                        agg[1] += slot.duplicates
                        agg[2] += slot.dropped
                        agg[3] += slot.retried
                        agg[4] += slot.latency_sum_ms
                        if slot.max_latency_ms > agg[5]:
                            agg[5] = slot.max_latency_ms

            avg_history: list[LatencyAveragePoint] = []
            for bucket_min, agg in sorted(grouped.items())[-max_points:]:
                bw = int(agg[0])
                bd = int(agg[1])
                bx = int(agg[2])
                br = int(agg[3])
                bpkg = bw + bd + bx + br
                avg_history.append(
                    LatencyAveragePoint(
                        timestamp=_format_epoch_minute_iso(bucket_min),
                        avg_ms=round(agg[4] / bw, 3) if bw > 0 else None,
                        max_ms=round(agg[5], 3) if bw > 0 else None,
                        count=bw,
                        writes=bw,
                        duplicates=bd,
                        dropped=bx,
                        retried=br,
                        packages=bpkg,
                        packages_per_min=round(bpkg / step, 3),
                        writes_per_min=round(bw / step, 3),
                        duplicates_per_min=round(bd / step, 3),
                        dropped_per_min=round(bx / step, 3),
                    )
                )

            writes_win = CheckpointWindowCounts(
                total_since_start=self.writes,
                last_1m=w_1m,
                last_5m=w_5m,
                last_1h=w_1h,
                last_24h=w_24h,
            )
            dups_win = CheckpointWindowCounts(
                total_since_start=self.duplicates,
                last_1m=d_1m,
                last_5m=d_5m,
                last_1h=d_1h,
                last_24h=d_24h,
            )
            drops_win = CheckpointWindowCounts(
                total_since_start=self.dropped,
                last_1m=x_1m,
                last_5m=x_5m,
                last_1h=x_1h,
                last_24h=x_24h,
            )
            retries_win = CheckpointWindowCounts(
                total_since_start=self.retried,
                last_1m=r_1m,
                last_5m=r_5m,
                last_1h=r_1h,
                last_24h=r_24h,
            )
            pkg_win = CheckpointWindowCounts(
                total_since_start=self.writes + self.duplicates + self.dropped + self.retried,
                last_1m=w_1m + d_1m + x_1m + r_1m,
                last_5m=w_5m + d_5m + x_5m + r_5m,
                last_1h=w_1h + d_1h + x_1h + r_1h,
                last_24h=w_24h + d_24h + x_24h + r_24h,
            )

            rolling_samples = len(self._rolling_latencies)
            rolling_avg_ms = (
                round(sum(self._rolling_latencies) / rolling_samples, 3)
                if rolling_samples > 0
                else None
            )
            last_ms = round(self._last_ms, 3) if self._last_ms is not None else None
            worst_ms = round(self._worst_ms, 3) if self._worst_ms is not None else None

            ledgers_out: list[LedgerLiveStats] = []
            for (l_app, l_id), l_state in self._ledgers.items():
                lw1 = ld1 = lx1 = lr1 = 0
                lw5 = ld5 = lx5 = lr5 = 0
                for l_slot in l_state.second_buckets:
                    if l_slot.idx is not None and now_sec - _SECONDS_5M < l_slot.idx <= now_sec:
                        lw5 += l_slot.writes
                        ld5 += l_slot.duplicates
                        lx5 += l_slot.dropped
                        lr5 += l_slot.retried
                        if l_slot.idx > now_sec - _SECONDS_1M:
                            lw1 += l_slot.writes
                            ld1 += l_slot.duplicates
                            lx1 += l_slot.dropped
                            lr1 += l_slot.retried
                l_samples = len(l_state.rolling_latencies)
                l_avg = (
                    round(sum(l_state.rolling_latencies) / l_samples, 3) if l_samples > 0 else None
                )
                sources_out = [
                    SourceActivity(
                        source=src_name,
                        packages=st.writes + st.duplicates + st.dropped + st.retried,
                        writes=st.writes,
                        duplicates=st.duplicates,
                        dropped=st.dropped,
                        retried=st.retried,
                        last_seen_at=st.last_seen_at,
                    )
                    for src_name, st in l_state.sources.items()
                ]
                sources_out.sort(key=lambda s: (-s.packages, s.source))
                ledgers_out.append(
                    LedgerLiveStats(
                        app_id=l_app,
                        ledger_id=l_id,
                        packages_per_min=lw1 + ld1 + lx1 + lr1,
                        writes_per_min=lw1,
                        duplicates_per_min=ld1,
                        dropped_per_min=lx1,
                        retried_per_min=lr1,
                        packages_5m=lw5 + ld5 + lx5 + lr5,
                        writes_5m=lw5,
                        duplicates_5m=ld5,
                        dropped_5m=lx5,
                        total_packages=(
                            l_state.writes + l_state.duplicates + l_state.dropped + l_state.retried
                        ),
                        total_writes=l_state.writes,
                        total_duplicates=l_state.duplicates,
                        total_dropped=l_state.dropped,
                        total_retried=l_state.retried,
                        write_avg_ms=l_avg,
                        write_last_ms=(
                            round(l_state.last_ms, 3) if l_state.last_ms is not None else None
                        ),
                        write_worst_ms=(
                            round(l_state.worst_ms, 3) if l_state.worst_ms is not None else None
                        ),
                        last_outcome=l_state.last_outcome,
                        last_write_happened=l_state.last_outcome == "written",
                        last_event_at=l_state.last_event_at,
                        last_write_at=l_state.last_write_at,
                        sources=sources_out,
                    )
                )
            ledgers_out.sort(
                key=lambda item: (
                    -item.packages_per_min,
                    -item.total_packages,
                    item.app_id,
                    item.ledger_id,
                )
            )

            return LiveStatsSnapshot(
                started_at=self._started_at,
                uptime_seconds=round(uptime_seconds, 3),
                checkpoints=writes_win,
                deliveries=DeliveryStats(
                    packages=pkg_win,
                    writes=writes_win,
                    duplicates=dups_win,
                    dropped=drops_win,
                    retried=retries_win,
                    last_outcome=self._last_outcome,
                    last_write_happened=(
                        None if self._last_outcome is None else self._last_outcome == "written"
                    ),
                    last_event_at=self._last_event_at,
                    last_write_at=self._last_write_at,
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
                ledgers=ledgers_out,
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
        source, app_id, ledger_id = extract_delivery_context(raw, result)
        self._stats.observe_result(
            result,
            elapsed_ms,
            source=source,
            app_id=app_id,
            ledger_id=ledger_id,
        )
        return result
