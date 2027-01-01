"""Competing writer replica for the Direct-to-WORM (Mode B) load test.

Each replica runs with no HTTP server, no Key Vault, no Pub/Sub, and no Dapr sidecar:
1. Uncontended baseline & telemetry -> ``latencystats/<replica_name>`` (zero collisions)
2. Max-contention single-stream stress -> ``stress_ledger/hot-stream`` (all replicas compete)
3. Multi-stream contention -> ``ledger_alpha`` & ``ledger_beta`` x 20 streams (all replicas compete)

Every contended write records both ``winner`` and ``attempts_to_win`` in payload and ``notes``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import random
import signal
import sys
import time
from typing import Any

from common import (
    InMemoryLatencyStats,
    LoadtestConfig,
    utc_iso,
)

from dapr_ledger import ConcurrentWriteError, Ledger, LedgerRuntime, NoopSigner
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.worm_publisher import AzureBlobWormPublisher

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest_direct_worm.writer")
logging.getLogger("httpx2").setLevel(os.getenv("HTTP_LOG_LEVEL", "WARNING").upper())
logging.getLogger("azure").setLevel(os.getenv("AZURE_LOG_LEVEL", "WARNING").upper())


class TimedWormPublisher:
    """Publisher wrapper that updates in-memory outbox-to-WORM write latency."""

    def __init__(self, inner: AzureBlobWormPublisher, stats: InMemoryLatencyStats) -> None:
        self._inner = inner
        self._stats = stats

    async def publish(self, topic: str, event: Any) -> None:
        if not hasattr(event, "entry"):
            await self._inner.publish(topic, event)
            return
        t0 = time.perf_counter()
        try:
            await self._inner.publish(topic, event)
        except Exception as exc:
            self._stats.record_worm_write_error(f"{type(exc).__name__}: {exc}")
            raise
        self._stats.record_worm_write((time.perf_counter() - t0) * 1000.0)


class DirectWormWriter:
    """Runs baseline, periodic stats, stress-stream, and multi-stream writer loops."""

    def __init__(
        self,
        cfg: LoadtestConfig,
        *,
        database: Any = None,
        blob_service_client: Any = None,
    ) -> None:
        self.cfg = cfg
        self._external_db = database
        self._external_blob_service = blob_service_client
        self._mongo_client: Any = None
        self._db: Any = None
        self._storage: MongoLedgerStorage | None = None
        self._publisher: AzureBlobWormPublisher | None = None
        self._runtime: LedgerRuntime | None = None
        self._stats_ledger: Ledger[Any] | None = None
        self._ledgers: dict[str, Ledger[Any]] = {}
        self._tasks: list[asyncio.Task[None]] = []
        self._duration_task: asyncio.Task[None] | None = None
        self._lifecycle_lock = asyncio.Lock()
        self._writing_stopped = False
        self._completed = False
        self._multi_targets: list[tuple[str, str]] = [
            (lid, sk) for lid in cfg.ledger_ids for sk in cfg.stream_keys
        ]
        self._pending_attempts: dict[tuple[str, str], int] = {}
        self._stop_event = asyncio.Event()
        self._started = False
        contended_ids = tuple(dict.fromkeys((*cfg.ledger_ids, cfg.stress_ledger_id)))
        self.stats = InMemoryLatencyStats(
            contended_ids,
            stress_ledger_id=cfg.stress_ledger_id,
        )

    @property
    def is_completed(self) -> bool:
        return self._completed

    async def start(self) -> None:
        if self._started:
            return
        if self._external_db is not None:
            self._db = self._external_db
        else:
            from pymongo import AsyncMongoClient

            self._mongo_client = AsyncMongoClient(
                self.cfg.mongo_uri, maxPoolSize=self.cfg.mongo_max_pool_size
            )
            self._db = self._mongo_client[self.cfg.mongo_db]

        try:
            self._storage = MongoLedgerStorage(
                self._db, auto_create_indexes=self.cfg.mongo_auto_create_indexes
            )
            self._publisher = AzureBlobWormPublisher(
                connection_string=self.cfg.azure_connection_string,
                account_url=self.cfg.azure_account_url,
                container_name=self.cfg.checkpoints_container,
                blob_service_client=self._external_blob_service,
            )
            if self.cfg.azure_ensure_container:
                await self._publisher.ensure_container()

            self._runtime = LedgerRuntime.create(
                app_id=self.cfg.app_id,
                storage=self._storage,
                signer=NoopSigner(),
                publisher=TimedWormPublisher(self._publisher, self.stats),
                attest_interval=None,
                outbox_interval=self.cfg.outbox_interval,
                outbox_lease_ttl=self.cfg.outbox_lease_ttl,
                background_worker=True,
            )

            self._stats_ledger = self._runtime.get_ledger(
                self.cfg.stats_ledger_id, stream_key="replica"
            )
            for lid in (*self.cfg.ledger_ids, self.cfg.stress_ledger_id):
                if lid not in self._ledgers:
                    self._ledgers[lid] = self._runtime.get_ledger(lid, stream_key="stream")

            if self.cfg.mongo_auto_create_indexes:
                for ledger in (self._stats_ledger, *self._ledgers.values()):
                    await self._ensure_indexes_safe(ledger)

            self._stop_event.clear()
            self._writing_stopped = False
            self._completed = False
            if self.cfg.baseline_writes > 0:
                await self.run_startup_baseline()
        except BaseException:
            if self._runtime is not None:
                with contextlib.suppress(Exception):
                    await self._runtime.close()
                self._runtime = None
            if self._publisher is not None:
                with contextlib.suppress(Exception):
                    await self._publisher.close()
                self._publisher = None
            if self._mongo_client is not None:
                with contextlib.suppress(Exception):
                    await self._mongo_client.close()
                self._mongo_client = None
            self._db = None
            self._storage = None
            self._stats_ledger = None
            self._ledgers.clear()
            raise

        if self.cfg.auto_start:
            if self.cfg.replica_rps > 0 and self._multi_targets:
                for i in range(self.cfg.writer_concurrency):
                    self._tasks.append(
                        asyncio.create_task(
                            self._multi_stream_loop(i),
                            name=f"multi-{self.cfg.replica_name}-{i}",
                        )
                    )
            if self.cfg.stress_rps > 0:
                self._tasks.append(
                    asyncio.create_task(
                        self._stress_loop(),
                        name=f"stress-{self.cfg.replica_name}",
                    )
                )
            self._tasks.append(
                asyncio.create_task(
                    self._stats_loop(),
                    name=f"stats-{self.cfg.replica_name}",
                )
            )
            if self.cfg.duration_seconds > 0:
                self._duration_task = asyncio.create_task(
                    self._duration_loop(),
                    name=f"duration-{self.cfg.replica_name}",
                )

        self._started = True
        duration_label = (
            f"{self.cfg.duration_seconds:.0f}s" if self.cfg.duration_seconds > 0 else "unlimited"
        )
        logger.info(
            "Writer %s started: app_id=%s multi=%s(%d) stress=%s/%s(%.2f/s) "
            "stats=%s/%s(every %.0fs) baseline=%d duration=%s worm=%s",
            self.cfg.replica_name,
            self.cfg.app_id,
            ",".join(self.cfg.ledger_ids),
            self.cfg.streams_per_ledger,
            self.cfg.stress_ledger_id,
            self.cfg.stress_stream_key,
            self.cfg.stress_rps,
            self.cfg.stats_ledger_id,
            self.cfg.replica_name,
            self.cfg.stats_interval_seconds,
            self.cfg.baseline_writes,
            duration_label,
            self.cfg.worm_target_label,
        )

    async def _ensure_indexes_safe(self, ledger: Ledger[Any]) -> None:
        for attempt in range(2):
            try:
                await ledger.ensure_indexes()
                return
            except Exception as exc:
                if attempt == 0:
                    logger.debug(
                        "Retrying ensure_indexes for %s after concurrent init: %s",
                        ledger.ledger_id,
                        exc,
                    )
                    await asyncio.sleep(0.2)
                else:
                    raise

    async def run_startup_baseline(self) -> None:
        """Measure uncontended write latency on this replica's own ``latencystats`` stream."""
        if self._stats_ledger is None:
            raise RuntimeError("DirectWormWriter is not started")
        prev_ms: float | None = None
        for idx in range(1, self.cfg.baseline_writes + 1):
            t0 = time.perf_counter()
            try:
                await self._stats_ledger.append(
                    {
                        "replica": self.cfg.replica_name,
                        "kind": "startup_baseline",
                        "sample_index": idx,
                        "total_samples": self.cfg.baseline_writes,
                        "prev_sample_ms": prev_ms,
                        "worm_write_latency_ms": self.stats.last_worm_write_ms,
                        "ts": utc_iso(),
                    },
                    actor=f"{self.cfg.replica_name}@loadtest.local",
                    notes=(
                        f"winner={self.cfg.replica_name} kind=startup_baseline "
                        f"sample={idx}/{self.cfg.baseline_writes}"
                    ),
                )
            except Exception as exc:
                logger.warning(
                    "Startup baseline sample %d failed for %s: %s",
                    idx,
                    self.cfg.replica_name,
                    exc,
                )
                return
            ms = (time.perf_counter() - t0) * 1000.0
            prev_ms = round(ms, 2)
            self.stats.record_baseline_sample(ms)
            self.stats.record_uncontended_write(ms)
        summary = self.stats.baseline_summary()
        logger.info(
            "Startup uncontended baseline for %s: samples=%d avg=%sms min=%sms max=%sms",
            self.cfg.replica_name,
            summary["samples"],
            summary["avg_ms"],
            summary["min_ms"],
            summary["max_ms"],
        )
        await self.publish_stats_snapshot(kind="periodic_stats")

    async def publish_stats_snapshot(self, *, kind: str = "periodic_stats") -> bool:
        """Append fine-grained telemetry to this replica's uncontended ``latencystats`` stream."""
        if self._stats_ledger is None:
            return False
        worker = self._runtime.background_worker if self._runtime is not None else None
        outbox_ticks = worker.stats.outbox_ticks if worker is not None else 0
        outbox_errors = worker.stats.errors if worker is not None else 0
        snap = self.stats.snapshot(
            replica_name=self.cfg.replica_name,
            outbox_ticks=outbox_ticks,
            outbox_errors=outbox_errors,
        )
        baseline_avg = snap["startup_baseline"]["avg_ms"]
        payload = {
            **snap,
            "kind": kind,
            "ts": utc_iso(),
        }
        t0 = time.perf_counter()
        try:
            await self._stats_ledger.append(
                payload,
                actor=f"{self.cfg.replica_name}@loadtest.local",
                notes=(
                    f"winner={self.cfg.replica_name} kind={kind} baseline_avg_ms={baseline_avg}"
                ),
            )
        except Exception as exc:
            logger.warning(
                "Stats snapshot write failed for %s: %s",
                self.cfg.replica_name,
                exc,
            )
            return False
        self.stats.record_uncontended_write((time.perf_counter() - t0) * 1000.0)
        return True

    async def append_contended(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        max_retries: int = 0,
        retry_jitter: bool = True,
        worker_idx: int = 0,
    ) -> bool:
        """Attempt a competing write; track consecutive attempts until winning."""
        ledger = self._ledgers[ledger_id]
        target_key = (ledger_id, stream_key)
        rng = random.Random()  # noqa: S311 - retry backoff jitter only
        max_attempts = max(1, max_retries + 1)

        for retry_idx in range(max_attempts):
            attempt_num = self._pending_attempts.get(target_key, 0) + 1
            self._pending_attempts[target_key] = attempt_num
            t0 = time.perf_counter()
            notes = (
                f"winner={self.cfg.replica_name} attempts={attempt_num} "
                f"ledger={ledger_id} stream={stream_key}"
            )
            payload = {
                "stream": stream_key,
                "winner": self.cfg.replica_name,
                "attempts_to_win": attempt_num,
                "worker": worker_idx,
                "worm_write_latency_ms": self.stats.last_worm_write_ms,
                "ts": utc_iso(),
            }
            try:
                await ledger.append(
                    payload,
                    actor=f"{self.cfg.replica_name}@loadtest.local",
                    notes=notes,
                )
            except ConcurrentWriteError:
                self.stats.record_conflict(ledger_id)
                if retry_idx + 1 >= max_attempts:
                    return False
                if retry_jitter:
                    await asyncio.sleep(rng.uniform(0.005, 0.025))
                continue
            except Exception as exc:
                self.stats.record_error(ledger_id, f"{type(exc).__name__}: {exc}")
                logger.warning(
                    "Write failed replica=%s ledger=%s stream=%s: %s",
                    self.cfg.replica_name,
                    ledger_id,
                    stream_key,
                    exc,
                )
                return False

            latency_ms = (time.perf_counter() - t0) * 1000.0
            self._pending_attempts[target_key] = 0
            self.stats.record_win(ledger_id, latency_ms, attempts_to_win=attempt_num)
            return True
        return False

    async def _sleep_or_stop(self, seconds: float) -> bool:
        if seconds <= 0:
            return self._stop_event.is_set()
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
            return True
        except TimeoutError:
            return False

    async def _multi_stream_loop(self, worker_idx: int) -> None:
        rng = random.Random()  # noqa: S311 - load distribution and jitter only
        per_worker_rps = max(self.cfg.replica_rps / self.cfg.writer_concurrency, 0.01)
        while not self._stop_event.is_set():
            if await self._sleep_or_stop(rng.expovariate(per_worker_rps)):
                break
            ledger_id, stream_key = rng.choice(self._multi_targets)
            await self.append_contended(
                ledger_id,
                stream_key,
                max_retries=self.cfg.max_conflict_retries,
                worker_idx=worker_idx,
            )

    async def _stress_loop(self) -> None:
        rng = random.Random()  # noqa: S311 - load distribution and jitter only
        rps = max(self.cfg.stress_rps, 0.01)
        while not self._stop_event.is_set():
            if await self._sleep_or_stop(rng.expovariate(rps)):
                break
            await self.append_contended(
                self.cfg.stress_ledger_id,
                self.cfg.stress_stream_key,
                max_retries=self.cfg.stress_max_retries,
                worker_idx=-1,
            )

    async def _stats_loop(self) -> None:
        while not self._stop_event.is_set():
            if await self._sleep_or_stop(self.cfg.stats_interval_seconds):
                break
            await self.publish_stats_snapshot(kind="periodic_stats")

    async def _duration_loop(self) -> None:
        if await self._sleep_or_stop(self.cfg.duration_seconds):
            return
        logger.info(
            "Writer %s reached duration %.0fs; stopping writes and draining outbox",
            self.cfg.replica_name,
            self.cfg.duration_seconds,
        )
        await self.finish_writing(drain=True, kind="completed_stats")
        logger.info(
            "Writer %s completed and drained; staying idle until shutdown",
            self.cfg.replica_name,
        )

    async def finish_writing(
        self, *, drain: bool = True, kind: str | None = "completed_stats"
    ) -> None:
        """Stop writer loops, optionally publish a final snapshot, drain outbox, and close."""
        async with self._lifecycle_lock:
            if not self._started or self._writing_stopped:
                return
            self._writing_stopped = True
            if self._tasks:
                for task in self._tasks:
                    task.cancel()
                await asyncio.gather(*self._tasks, return_exceptions=True)
                self._tasks.clear()
            if kind:
                with contextlib.suppress(Exception):
                    await self.publish_stats_snapshot(kind=kind)
            if self._runtime is not None:
                with contextlib.suppress(Exception):
                    await self._runtime.close(drain=drain)
                self._runtime = None
            if self._publisher is not None:
                with contextlib.suppress(Exception):
                    await self._publisher.close()
                self._publisher = None
            if self._mongo_client is not None:
                with contextlib.suppress(Exception):
                    await self._mongo_client.close()
                self._mongo_client = None
            self._stats_ledger = None
            self._ledgers.clear()
            if kind == "completed_stats":
                self._completed = True

    async def stop(self, *, drain: bool = True, publish_final_stats: bool = True) -> None:
        if not self._started:
            return
        self._stop_event.set()
        if self._duration_task is not None:
            self._duration_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._duration_task
            self._duration_task = None
        await self.finish_writing(
            drain=drain,
            kind="final_stats" if publish_final_stats else None,
        )
        self._started = False
        logger.info("Writer %s stopped", self.cfg.replica_name)

    async def run_forever(self) -> int:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, self._stop_event.set)
        await self.start()
        try:
            await self._stop_event.wait()
        finally:
            await self.stop(drain=True, publish_final_stats=True)
        return 0


def main() -> None:
    cfg = LoadtestConfig.from_env()
    sys.exit(asyncio.run(DirectWormWriter(cfg).run_forever()))


if __name__ == "__main__":
    main()
