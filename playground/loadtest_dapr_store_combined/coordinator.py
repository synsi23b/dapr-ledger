"""Coordinator for the scaled-out ramped Dapr State load test."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import signal
import statistics
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest.coordinator")

MAX_PRODUCER_RPS = 100_000.0
MAX_TARGET_RPS = 100_000.0
VALID_PACING = ("poisson", "constant")
MAX_REQUEST_BYTES = 2 * 1024 * 1024
DEFAULT_RAMP = "40:20,80:20,120:20"


def utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    return float(raw) if raw else default


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw else default


def validate_producer_rps(value: float) -> float:
    if not math.isfinite(value) or value <= 0 or value > MAX_PRODUCER_RPS:
        raise ValueError(f"producer_rps must be > 0 and <= {MAX_PRODUCER_RPS:g}")
    return value


def validate_pacing(value: str) -> str:
    cleaned = value.strip().lower()
    if cleaned not in VALID_PACING:
        raise ValueError(f"pacing must be one of {', '.join(VALID_PACING)}")
    return cleaned


def validate_target_rps(value: float) -> float:
    if not math.isfinite(value) or value <= 0 or value > MAX_TARGET_RPS:
        raise ValueError(f"target_rps must be > 0 and <= {MAX_TARGET_RPS:g}")
    return value


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, math.ceil(pct / 100 * len(sorted_values)) - 1))
    return sorted_values[idx]


@dataclass(frozen=True)
class RampStepSpec:
    step_index: int
    target_rps: float | None
    duration_seconds: float
    fixed_producer_rps: float | None = None


def parse_ramp(raw: str, *, fixed_producer_rps: float, fixed_duration: float) -> list[RampStepSpec]:
    cleaned = raw.strip()
    if not cleaned:
        return [
            RampStepSpec(
                step_index=0,
                target_rps=None,
                duration_seconds=fixed_duration,
                fixed_producer_rps=validate_producer_rps(fixed_producer_rps),
            )
        ]
    steps: list[RampStepSpec] = []
    for idx, part in enumerate(cleaned.split(",")):
        item = part.strip()
        if not item:
            continue
        rps_raw, sep, dur_raw = item.partition(":")
        if not sep:
            raise ValueError(f"Invalid LOADTEST_RAMP item {item!r}; expected <target_rps>:<sec>")
        target_rps = validate_target_rps(float(rps_raw.strip()))
        dur = float(dur_raw.strip())
        if not math.isfinite(dur) or dur <= 0:
            raise ValueError(f"Invalid duration in LOADTEST_RAMP item {item!r}")
        steps.append(RampStepSpec(step_index=idx, target_rps=target_rps, duration_seconds=dur))
    if not steps:
        raise ValueError("LOADTEST_RAMP produced no steps")
    return steps


@dataclass(frozen=True)
class CoordinatorConfig:
    app_id: str
    ledger_id: str
    stream_prefix: str
    expected_replicas: int
    producers_per_replica: int
    warmup_seconds: float
    warmup_rps: float
    steps: list[RampStepSpec]
    pacing: str
    p95_budget_ms: float
    min_achieved_ratio: float
    stop_on_breach: bool
    register_wait_seconds: float
    drain_timeout_seconds: float
    report_every_seconds: float
    control_host: str
    control_port: int
    results_dir: Path

    @classmethod
    def from_env(cls) -> CoordinatorConfig:
        expected_replicas = env_int("LOADTEST_EXPECTED_REPLICAS", 4)
        producers_per_replica = env_int("LOADTEST_PRODUCERS_PER_REPLICA", 5)
        if expected_replicas < 1:
            raise ValueError("LOADTEST_EXPECTED_REPLICAS must be >= 1")
        if producers_per_replica < 1:
            raise ValueError("LOADTEST_PRODUCERS_PER_REPLICA must be >= 1")
        warmup_seconds = env_float("LOADTEST_WARMUP_SECONDS", 10.0)
        if not math.isfinite(warmup_seconds) or warmup_seconds < 0:
            raise ValueError("LOADTEST_WARMUP_SECONDS must be >= 0")
        warmup_rps_raw = env_float("LOADTEST_WARMUP_RPS", 20.0)
        warmup_rps = validate_target_rps(warmup_rps_raw) if warmup_seconds > 0 else warmup_rps_raw
        raw_ramp = os.getenv("LOADTEST_RAMP", DEFAULT_RAMP)
        fixed_producer_rps = env_float("LOADTEST_PRODUCER_RPS", 1.0)
        fixed_duration = env_float("LOADTEST_DURATION_SECONDS", 60.0)
        steps = parse_ramp(
            raw_ramp, fixed_producer_rps=fixed_producer_rps, fixed_duration=fixed_duration
        )
        return cls(
            app_id=os.getenv("LOADTEST_APP_ID", "loadtest-producer"),
            ledger_id=os.getenv("LOADTEST_LEDGER_ID", "load_ledger"),
            stream_prefix=os.getenv("LOADTEST_STREAM_PREFIX", "prod-"),
            expected_replicas=expected_replicas,
            producers_per_replica=producers_per_replica,
            warmup_seconds=warmup_seconds,
            warmup_rps=warmup_rps,
            steps=steps,
            pacing=validate_pacing(os.getenv("LOADTEST_PACING", "poisson")),
            p95_budget_ms=env_float("LOADTEST_P95_BUDGET_MS", 500.0),
            min_achieved_ratio=env_float("LOADTEST_MIN_ACHIEVED_RATIO", 0.85),
            stop_on_breach=os.getenv("LOADTEST_STOP_ON_BREACH", "0").strip() in ("1", "true"),
            register_wait_seconds=env_float("LOADTEST_REGISTER_WAIT_SECONDS", 30.0),
            drain_timeout_seconds=env_float("LOADTEST_DRAIN_TIMEOUT_SECONDS", 60.0),
            report_every_seconds=env_float("LOADTEST_REPORT_EVERY_SECONDS", 5.0),
            control_host=os.getenv("LOADTEST_CONTROL_HOST", "0.0.0.0"),  # noqa: S104
            control_port=env_int("LOADTEST_CONTROL_PORT", 8093),
            results_dir=Path(os.getenv("LOADTEST_RESULTS_DIR", "/data/results")),
        )


@dataclass
class WorkerSlot:
    worker_id: str
    slot_index: int
    stream_start: int
    stream_count: int
    boot_id: str
    restarts: int = 0
    final_received: bool = False
    drain: dict[str, Any] = field(default_factory=dict)


@dataclass
class StepBucket:
    step_index: int
    target_rps: float
    producer_rps: float
    started_at: str | None = None
    ended_at: str | None = None
    t0: float = 0.0
    duration_seconds: float = 0.0
    appended: int = 0
    errors: int = 0
    conflicts: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    status: str = "PENDING"

    def to_summary(self) -> dict[str, Any]:
        lat = sorted(self.latencies_ms)
        dur = max(self.duration_seconds, 1e-9)
        achieved = round(self.appended / dur, 2)
        return {
            "step_index": self.step_index,
            "target_rps": round(self.target_rps, 2),
            "achieved_rps": achieved,
            "producer_rps": round(self.producer_rps, 4),
            "duration_seconds": round(self.duration_seconds, 2),
            "appended": self.appended,
            "errors": self.errors,
            "conflicts": self.conflicts,
            "p50_ms": round(percentile(lat, 50), 2) if lat else None,
            "p95_ms": round(percentile(lat, 95), 2) if lat else None,
            "p99_ms": round(percentile(lat, 99), 2) if lat else None,
            "max_ms": round(lat[-1], 2) if lat else None,
            "status": self.status,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
        }


@dataclass
class StreamAggregate:
    stream: str
    worker_id: str
    boot_counts: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    first_version: int | None = None
    last_version: int | None = None
    last_seq: int = 0
    last_error: str | None = None

    def update(self, boot_id: str, item: dict[str, Any]) -> None:
        self.boot_counts[boot_id] = (
            int(item.get("appended") or 0),
            int(item.get("errors") or 0),
            int(item.get("conflicts") or 0),
        )
        fv = item.get("first_version")
        if isinstance(fv, int) and (self.first_version is None or fv < self.first_version):
            self.first_version = fv
        lv = item.get("last_version")
        if isinstance(lv, int) and (self.last_version is None or lv > self.last_version):
            self.last_version = lv
        seq = int(item.get("last_seq") or 0)
        if seq > self.last_seq:
            self.last_seq = seq
        if item.get("last_error"):
            self.last_error = str(item["last_error"])

    def to_json(self, restarts: int) -> dict[str, Any]:
        return {
            "stream": self.stream,
            "worker_id": self.worker_id,
            "restarts": restarts,
            "appended": sum(v[0] for v in self.boot_counts.values()),
            "errors": sum(v[1] for v in self.boot_counts.values()),
            "conflicts": sum(v[2] for v in self.boot_counts.values()),
            "first_version": self.first_version,
            "last_version": self.last_version,
            "last_seq": self.last_seq,
            "last_error": self.last_error,
        }


class Coordinator:
    def __init__(self, cfg: CoordinatorConfig) -> None:
        self.cfg = cfg
        self.run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
        self.phase = "waiting_workers"
        self.started_at = utc_iso()
        self.ended_at: str | None = None
        self._t0 = time.monotonic()

        self.slots: dict[str, WorkerSlot] = {}
        self._seen_reports: set[tuple[str, str, int]] = set()
        self._streams: dict[str, StreamAggregate] = {}
        self._step_buckets: dict[int, StepBucket] = {}
        self._completed_steps: list[dict[str, Any]] = []

        self.rev = 0
        self.step_index = 0
        self.target_rps = 0.0
        self.producer_rps = cfg.steps[0].fixed_producer_rps or 1.0
        self.pacing = cfg.pacing
        self.rate_changes: list[dict[str, Any]] = []

        self._directive_event = asyncio.Event()
        self._register_event = asyncio.Event()
        self._final_event = asyncio.Event()
        self._stop_requested = asyncio.Event()

    def total_producers(self) -> int:
        return sum(s.stream_count for s in self.slots.values())

    def directive(self) -> dict[str, Any]:
        return {
            "rev": self.rev,
            "phase": self.phase,
            "step_index": self.step_index,
            "target_rps": round(self.target_rps, 4),
            "producer_rps": round(self.producer_rps, 6),
            "pacing": self.pacing,
        }

    def _wake_workers(self) -> None:
        self.rev += 1
        ev, self._directive_event = self._directive_event, asyncio.Event()
        ev.set()

    def _register_worker(self, worker_id: str, boot_id: str) -> dict[str, Any]:
        slot = self.slots.get(worker_id)
        if slot is None:
            idx = len(self.slots)
            slot = WorkerSlot(
                worker_id=worker_id,
                slot_index=idx,
                stream_start=idx * self.cfg.producers_per_replica + 1,
                stream_count=self.cfg.producers_per_replica,
                boot_id=boot_id,
            )
            self.slots[worker_id] = slot
            logger.info(
                "Registered worker %s (slot=%d streams=%s%d..%s%d)",
                worker_id,
                idx,
                self.cfg.stream_prefix,
                slot.stream_start,
                self.cfg.stream_prefix,
                slot.stream_start + slot.stream_count - 1,
            )
        elif slot.boot_id != boot_id:
            slot.restarts += 1
            slot.boot_id = boot_id
            slot.final_received = False
            logger.warning("Worker %s re-registered (restarts=%d)", worker_id, slot.restarts)
        self._register_event.set()
        return {
            "run_id": self.run_id,
            "slot_index": slot.slot_index,
            "stream_start": slot.stream_start,
            "stream_count": slot.stream_count,
            "stream_prefix": self.cfg.stream_prefix,
            "restarts": slot.restarts,
            "directive": self.directive(),
        }

    def _ingest_report(self, body: dict[str, Any]) -> dict[str, Any]:
        worker_id = str(body.get("worker_id") or "")
        boot_id = str(body.get("boot_id") or "")
        report_seq = int(body.get("report_seq") or 0)
        slot = self.slots.get(worker_id)
        if slot is None:
            raise ValueError(f"unknown worker_id {worker_id!r}")
        key = (worker_id, boot_id, report_seq)
        if key in self._seen_reports:
            return {"accepted": True, "duplicate": True}

        validated_deltas: list[tuple[int, int, int, int, list[float]]] = []
        for delta in body.get("step_deltas") or ():
            idx = int(delta["step_index"])
            if idx < 0:
                continue
            appended = int(delta.get("appended") or 0)
            errors = int(delta.get("errors") or 0)
            conflicts = int(delta.get("conflicts") or 0)
            raw_lats = delta.get("latencies_ms") or ()
            if not isinstance(raw_lats, list):
                raise ValueError("latencies_ms must be a list")
            parsed_lats: list[float] = []
            for x in raw_lats:
                val = float(x)
                if not math.isfinite(val) or val < 0:
                    raise ValueError("latencies_ms entries must be finite and >= 0")
                parsed_lats.append(val)
            validated_deltas.append((idx, appended, errors, conflicts, parsed_lats))

        self._seen_reports.add(key)

        for idx, appended, errors, conflicts, parsed_lats in validated_deltas:
            bucket = self._step_buckets.get(idx)
            if bucket is None:
                bucket = StepBucket(
                    step_index=idx, target_rps=self.target_rps, producer_rps=self.producer_rps
                )
                self._step_buckets[idx] = bucket
            bucket.appended += appended
            bucket.errors += errors
            bucket.conflicts += conflicts
            bucket.latencies_ms.extend(parsed_lats)

        for item in body.get("per_producer") or ():
            stream = str(item.get("stream") or "")
            if not stream:
                continue
            agg = self._streams.get(stream)
            if agg is None:
                agg = StreamAggregate(stream=stream, worker_id=worker_id)
                self._streams[stream] = agg
            agg.update(boot_id, item)

        if body.get("final"):
            slot.final_received = True
            if isinstance(body.get("drain"), dict):
                slot.drain = body["drain"]
            self._final_event.set()
        return {"accepted": True, "duplicate": False}

    def totals(self) -> dict[str, Any]:
        lat = sorted(x for b in self._step_buckets.values() for x in b.latencies_ms)
        appended = sum(b.appended for b in self._step_buckets.values())
        elapsed = max(time.monotonic() - self._t0, 1e-9)
        return {
            "appended": appended,
            "errors": sum(b.errors for b in self._step_buckets.values()),
            "conflicts": sum(b.conflicts for b in self._step_buckets.values()),
            "appends_per_second": round(appended / elapsed, 2),
            "latency_ms_p50": round(statistics.median(lat), 2) if lat else None,
            "latency_ms_p95": round(percentile(lat, 95), 2) if lat else None,
            "latency_ms_p99": round(percentile(lat, 99), 2) if lat else None,
            "latency_ms_max": round(lat[-1], 2) if lat else None,
        }

    def status(self, *, per_producer: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "run_id": self.run_id,
            "phase": self.phase,
            "app_id": self.cfg.app_id,
            "ledger_id": self.cfg.ledger_id,
            "replicas": len(self.slots),
            "total_producers": self.total_producers(),
            "step_index": self.step_index,
            "target_rps": round(self.target_rps, 2),
            "producer_rps": round(self.producer_rps, 4),
            "pacing": self.pacing,
            "elapsed_seconds": round(time.monotonic() - self._t0, 1),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "ramp_steps": self._completed_steps,
            "rate_changes": self.rate_changes,
            "totals": self.totals(),
            "workers_drain": {sid: s.drain for sid, s in sorted(self.slots.items()) if s.drain},
        }
        if per_producer:
            data["per_producer"] = [
                agg.to_json(self.slots[agg.worker_id].restarts)
                for agg in sorted(self._streams.values(), key=lambda a: a.stream)
            ]
        return data

    async def run(self) -> int:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, self._stop_requested.set)

        server = await asyncio.start_server(
            self._handle_http, host=self.cfg.control_host, port=self.cfg.control_port
        )
        logger.info(
            "Coordinator %s listening on %s:%d (expecting %d replicas x %d producers)",
            self.run_id,
            self.cfg.control_host,
            self.cfg.control_port,
            self.cfg.expected_replicas,
            self.cfg.producers_per_replica,
        )
        try:
            if not await self._wait_for_workers():
                logger.error("No workers registered within %.0fs", self.cfg.register_wait_seconds)
                return 1

            total_producers = self.total_producers()
            if self.cfg.warmup_seconds > 0 and not self._stop_requested.is_set():
                self.phase = "warmup"
                self.step_index = -1
                self.target_rps = self.cfg.warmup_rps
                self.producer_rps = validate_producer_rps(self.cfg.warmup_rps / total_producers)
                self._wake_workers()
                logger.info(
                    "Warmup: target=%.1f/s (producer=%.2f/s pacing=%s) for %.0fs "
                    "(excluded from ramp metrics)",
                    self.target_rps,
                    self.producer_rps,
                    self.pacing,
                    self.cfg.warmup_seconds,
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        self._stop_requested.wait(), timeout=self.cfg.warmup_seconds
                    )

            self._t0 = time.monotonic()
            self.phase = "running"
            for spec in self.cfg.steps:
                if self._stop_requested.is_set():
                    break
                target_rps = (
                    spec.target_rps
                    if spec.target_rps is not None
                    else total_producers * (spec.fixed_producer_rps or 1.0)
                )
                producer_rps = (
                    spec.fixed_producer_rps
                    if spec.fixed_producer_rps is not None
                    else validate_producer_rps(target_rps / total_producers)
                )
                self.step_index = spec.step_index
                self.target_rps = target_rps
                self.producer_rps = producer_rps
                bucket = StepBucket(
                    step_index=spec.step_index,
                    target_rps=target_rps,
                    producer_rps=producer_rps,
                    started_at=utc_iso(),
                    t0=time.monotonic(),
                )
                self._step_buckets[spec.step_index] = bucket
                self.rate_changes.append(
                    {
                        "at": utc_iso(),
                        "step_index": spec.step_index,
                        "target_rps": round(target_rps, 2),
                        "producer_rps": round(producer_rps, 4),
                        "pacing": self.pacing,
                    }
                )
                self._wake_workers()
                logger.info(
                    "Ramp step %d: target=%.1f/s (producer=%.2f/s pacing=%s) for %.0fs",
                    spec.step_index,
                    target_rps,
                    producer_rps,
                    self.pacing,
                    spec.duration_seconds,
                )
                await self._run_step_window(spec.duration_seconds)
                bucket.duration_seconds = time.monotonic() - bucket.t0
                bucket.ended_at = utc_iso()
                await asyncio.sleep(1.5)
                step_summary = self._finalize_step(bucket)
                self._completed_steps.append(step_summary)
                logger.info(
                    "Step %d done: target=%.1f/s achieved=%.1f/s appended=%d errors=%d "
                    "p50=%sms p95=%sms p99=%sms max=%sms [%s]",
                    bucket.step_index,
                    step_summary["target_rps"],
                    step_summary["achieved_rps"],
                    step_summary["appended"],
                    step_summary["errors"],
                    step_summary["p50_ms"],
                    step_summary["p95_ms"],
                    step_summary["p99_ms"],
                    step_summary["max_ms"],
                    step_summary["status"],
                )
                if self.cfg.stop_on_breach and step_summary["status"] != "OK":
                    logger.warning("Stopping ramp early due to %s", step_summary["status"])
                    break

            self.phase = "stopping"
            self.ended_at = utc_iso()
            self._wake_workers()
            await self._wait_for_final_reports()
            self.phase = "finished"
            summary = self.status()
            self._write_summary(summary)
            self._print_ramp_table(summary)
            return 0
        finally:
            server.close()

    async def _wait_for_workers(self) -> bool:
        deadline = time.monotonic() + self.cfg.register_wait_seconds
        while len(self.slots) < self.cfg.expected_replicas:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            self._register_event.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._register_event.wait(), timeout=min(rem, 1.0))
            if self._stop_requested.is_set():
                break
        if len(self.slots) < self.cfg.expected_replicas:
            logger.warning(
                "Proceeding with %d/%d worker replicas",
                len(self.slots),
                self.cfg.expected_replicas,
            )
        return len(self.slots) >= 1

    async def _run_step_window(self, duration: float) -> None:
        end = time.monotonic() + duration
        next_report = time.monotonic() + self.cfg.report_every_seconds
        while not self._stop_requested.is_set():
            now = time.monotonic()
            if now >= end:
                break
            wait_s = min(end - now, max(0.2, next_report - now))
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop_requested.wait(), timeout=wait_s)
            now = time.monotonic()
            if self.cfg.report_every_seconds > 0 and now >= next_report:
                b = self._step_buckets.get(self.step_index)
                if b is not None:
                    elapsed = max(now - b.t0, 1e-9)
                    lat = sorted(b.latencies_ms)
                    logger.info(
                        "step=%d elapsed=%3.0fs target=%.1f/s achieved=%.1f/s "
                        "appended=%d errors=%d p95=%sms",
                        self.step_index,
                        elapsed,
                        self.target_rps,
                        b.appended / elapsed,
                        b.appended,
                        b.errors,
                        round(percentile(lat, 95), 1) if lat else None,
                    )
                next_report = now + self.cfg.report_every_seconds

    def _finalize_step(self, bucket: StepBucket) -> dict[str, Any]:
        summary = bucket.to_summary()
        p95 = summary["p95_ms"]
        achieved = summary["achieved_rps"]
        if bucket.errors > 0:
            summary["status"] = "ERRORS"
        elif p95 is not None and p95 > self.cfg.p95_budget_ms:
            summary["status"] = "P95_BREACH"
        elif achieved < self.cfg.min_achieved_ratio * bucket.target_rps:
            summary["status"] = "SATURATED"
        else:
            summary["status"] = "OK"
        bucket.status = summary["status"]
        return summary

    async def _wait_for_final_reports(self) -> None:
        deadline = time.monotonic() + self.cfg.drain_timeout_seconds
        while any(not s.final_received for s in self.slots.values()):
            rem = deadline - time.monotonic()
            if rem <= 0:
                missing = [s.worker_id for s in self.slots.values() if not s.final_received]
                logger.warning("Timed out waiting for final report from: %s", missing)
                break
            self._final_event.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._final_event.wait(), timeout=min(rem, 1.0))

    def _write_summary(self, summary: dict[str, Any]) -> None:
        try:
            self.cfg.results_dir.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(summary, indent=2) + "\n"
            for name in (f"summary-{self.run_id}.json", "summary.json"):
                target = self.cfg.results_dir / name
                tmp = target.with_name(f".{name}.tmp")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, target)
            logger.info("Wrote %s", self.cfg.results_dir / "summary.json")
        except OSError as exc:
            logger.warning("Could not write summary: %s", exc)

    def _print_ramp_table(self, summary: dict[str, Any]) -> None:
        rows = [
            (
                "step",
                "target_rps",
                "achieved_rps",
                "producer_rps",
                "appended",
                "errors",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
                "status",
            )
        ]
        breaking: dict[str, Any] | None = None
        for st in summary["ramp_steps"]:
            if breaking is None and st["status"] != "OK":
                breaking = st
            rows.append(
                (
                    str(st["step_index"]),
                    str(st["target_rps"]),
                    str(st["achieved_rps"]),
                    str(st["producer_rps"]),
                    str(st["appended"]),
                    str(st["errors"]),
                    str(st["p50_ms"]),
                    str(st["p95_ms"]),
                    str(st["p99_ms"]),
                    str(st["max_ms"]),
                    str(st["status"]),
                )
            )
        widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
        lines = ["  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)) for r in rows]
        logger.info("Ramp Summary:\n%s", "\n".join(lines))
        if breaking is not None:
            logger.info(
                "Breaking step: step %d (target=%.1f/s achieved=%.1f/s p95=%sms status=%s)",
                breaking["step_index"],
                breaking["target_rps"],
                breaking["achieved_rps"],
                breaking["p95_ms"],
                breaking["status"],
            )
        drains = list((summary.get("workers_drain") or {}).values())
        if drains:
            bg_ticks = sum(
                (d.get("background_worker") or {}).get("outbox_ticks", 0) for d in drains
            )
            bg_errors = sum((d.get("background_worker") or {}).get("errors", 0) for d in drains)
            drained_workers = sum(1 for d in drains if d.get("drained"))
            remaining = max((d.get("remaining_unpublished", 0) for d in drains), default=0)
            logger.info(
                "Outbox Stats: bg_ticks=%d bg_errors=%d drained_workers=%d/%d max_remaining=%d",
                bg_ticks,
                bg_errors,
                drained_workers,
                len(drains),
                remaining,
            )
        logger.info("Run the gap check: docker compose run --rm check")

    # --- HTTP control & worker API -------------------------------------------------------

    async def _handle_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            try:
                status, body = await asyncio.wait_for(self._serve_request(reader), timeout=15.0)
            except (
                TimeoutError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                OSError,
            ) as exc:
                status, body = 400, {"error": str(exc) or type(exc).__name__}
            raw = (json.dumps(body, indent=2) + "\n").encode()
            reason = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed"}
            head = (
                f"HTTP/1.1 {status} {reason.get(status, 'Error')}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(raw)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            with contextlib.suppress(OSError):
                writer.write(head + raw)
                await writer.drain()
        finally:
            with contextlib.suppress(OSError):
                writer.close()

    async def _serve_request(self, reader: asyncio.StreamReader) -> tuple[int, dict[str, Any]]:
        head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > 16384:
            raise ValueError("request headers too large")
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = {
            k.strip().lower(): v.strip()
            for k, _, v in (ln.partition(":") for ln in lines[1:] if ln)
        }
        length = int(headers.get("content-length", "0") or 0)
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("request body too large")
        raw_body = await reader.readexactly(length) if length else b""
        url = urlsplit(target)
        params = {k: v[-1] for k, v in parse_qs(url.query).items()}
        parsed_body: dict[str, Any] = {}
        if raw_body.strip():
            try:
                loaded = json.loads(raw_body)
            except (ValueError, RecursionError) as exc:
                raise ValueError("invalid JSON body") from exc
            if not isinstance(loaded, dict):
                raise ValueError("JSON body must be an object")
            parsed_body = loaded

        if url.path == "/health":
            return 200, {"status": "ok", "phase": self.phase}
        if url.path == "/register":
            if method != "POST":
                return 405, {"error": "use POST"}
            worker_id = str(parsed_body.get("worker_id") or "").strip()
            boot_id = str(parsed_body.get("boot_id") or "").strip()
            if not worker_id or not boot_id:
                raise ValueError("worker_id and boot_id are required")
            return 200, self._register_worker(worker_id, boot_id)
        if url.path == "/directive":
            if method != "GET":
                return 405, {"error": "use GET"}
            since = int(params.get("since", "-1"))
            timeout = min(10.0, max(0.0, float(params.get("timeout", "5.0"))))
            if self.rev <= since and timeout > 0 and self.phase not in ("stopping", "finished"):
                ev = self._directive_event
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(ev.wait(), timeout=timeout)
            return 200, self.directive()
        if url.path == "/report":
            if method != "POST":
                return 405, {"error": "use POST"}
            return 200, self._ingest_report(parsed_body)
        if url.path in ("/", "/status"):
            if method != "GET":
                return 405, {"error": "use GET"}
            verbose = params.get("producers", "1") not in ("0", "false", "no")
            return 200, self.status(per_producer=verbose)
        if url.path == "/rate":
            return self._handle_rate(method, params, parsed_body)
        if url.path == "/stop":
            if method not in ("POST", "PUT"):
                return 405, {"error": "use POST"}
            self._stop_requested.set()
            return 200, {"stopping": True}
        return 404, {"error": f"unknown path {url.path}"}

    def _handle_rate(
        self, method: str, params: dict[str, str], body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        if method == "GET":
            return 200, {
                "target_rps": round(self.target_rps, 2),
                "producer_rps": round(self.producer_rps, 4),
                "pacing": self.pacing,
            }
        if method not in ("POST", "PUT"):
            return 405, {"error": "use GET, POST, or PUT"}
        if self.phase in ("stopping", "finished"):
            return 400, {"error": f"coordinator is {self.phase}"}
        merged = {**params, **{k: str(v) for k, v in body.items()}}
        if not any(k in merged for k in ("producer_rps", "target_rps", "pacing")):
            raise ValueError("pass producer_rps, target_rps, and/or pacing")
        if "target_rps" in merged and "producer_rps" in merged:
            raise ValueError("pass either target_rps or producer_rps, not both")
        total = max(1, self.total_producers())
        new_target_rps = self.target_rps
        new_producer_rps = self.producer_rps
        new_pacing = self.pacing
        if "target_rps" in merged:
            new_target_rps = validate_target_rps(float(merged["target_rps"]))
            new_producer_rps = validate_producer_rps(new_target_rps / total)
        elif "producer_rps" in merged:
            new_producer_rps = validate_producer_rps(float(merged["producer_rps"]))
            new_target_rps = validate_target_rps(total * new_producer_rps)
        if "pacing" in merged:
            new_pacing = validate_pacing(merged["pacing"])
        self.target_rps = new_target_rps
        self.producer_rps = new_producer_rps
        self.pacing = new_pacing
        self.rate_changes.append(
            {
                "at": utc_iso(),
                "step_index": self.step_index,
                "target_rps": round(self.target_rps, 2),
                "producer_rps": round(self.producer_rps, 4),
                "pacing": self.pacing,
            }
        )
        self._wake_workers()
        logger.info(
            "Manual rate override: target=%.1f/s producer=%.2f/s pacing=%s",
            self.target_rps,
            self.producer_rps,
            self.pacing,
        )
        return 200, {
            "target_rps": round(self.target_rps, 2),
            "producer_rps": round(self.producer_rps, 4),
            "pacing": self.pacing,
        }


def main() -> None:
    cfg = CoordinatorConfig.from_env()
    sys.exit(asyncio.run(Coordinator(cfg).run()))


if __name__ == "__main__":
    main()
