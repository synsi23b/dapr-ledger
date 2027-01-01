"""Load-test-only harness helpers for ``worker.py``.

Nothing in this module is required by a normal ``dapr-ledger`` application. It isolates
test scaffolding so ``worker.py`` reads like a minimal service loop calling
``await ledger.append(...)``:

- Local ``daprd`` sidecar lifecycle inside the worker container
- Coordinator registration, rate/phase directive polling, and metrics reporting
- ``LOADTEST_OUTBOX_DRAIN_SCOPE`` benchmark toggles (``lease`` | ``owned`` | ``all``)
- Read-only ``storage.get_latest`` recovery for synthetic ``payload["seq"]`` after chaos
- Finite-run shutdown outbox flush before ``check_gaps.py`` inspects WORM
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import random
import signal
import socket
import subprocess
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx2

from dapr_ledger import DaprStateLedgerStorage, Ledger, LedgerRuntime
from dapr_ledger.models import StoredLedgerEntry

logger = logging.getLogger("playground.loadtest_dapr_store_combined.worker_harness")

VALID_PACING = ("poisson", "constant")
VALID_DRAIN_SCOPES = ("owned", "lease", "all")


def utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    return float(raw) if raw else default


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw else default


@dataclass
class RateState:
    """Latest coordinator phase/rate directive applied to this worker's pacing loops."""

    rev: int = -1
    phase: str = "waiting_workers"
    step_index: int = 0
    producer_rps: float = 1.0
    pacing: str = "poisson"
    _wake: asyncio.Event = field(default_factory=asyncio.Event)

    def apply(self, directive: dict[str, Any]) -> None:
        new_rev = int(directive.get("rev", 0))
        if new_rev <= self.rev:
            return
        self.rev = new_rev
        self.phase = str(directive.get("phase") or self.phase)
        raw_step = directive.get("step_index")
        self.step_index = int(raw_step) if raw_step is not None else 0
        raw_rps = directive.get("producer_rps")
        if raw_rps is not None:
            rps = float(raw_rps)
            if math.isfinite(rps) and rps > 0:
                self.producer_rps = rps
        raw_pacing = directive.get("pacing")
        if isinstance(raw_pacing, str) and raw_pacing in VALID_PACING:
            self.pacing = raw_pacing
        ev, self._wake = self._wake, asyncio.Event()
        ev.set()

    def wake(self) -> None:
        ev, self._wake = self._wake, asyncio.Event()
        ev.set()

    def next_delay(self, rng: random.Random) -> float:
        if self.pacing == "constant":
            return 1.0 / self.producer_rps
        return rng.expovariate(self.producer_rps)

    async def wait(self, timeout: float) -> bool:
        if timeout <= 0:
            return False
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=timeout)
        except TimeoutError:
            return False
        return True


@dataclass
class StepDelta:
    """Buffered per-ramp-step metrics shipped to the coordinator on the next report."""

    step_index: int
    appended: int = 0
    errors: int = 0
    conflicts: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "appended": self.appended,
            "errors": self.errors,
            "conflicts": self.conflicts,
            "latencies_ms": self.latencies_ms,
        }


@dataclass
class ProducerState:
    """Per-stream test counters and synthetic ``seq`` state for one producer task."""

    index: int
    stream: str
    appended: int = 0
    errors: int = 0
    conflicts: int = 0
    first_version: int | None = None
    last_version: int | None = None
    last_seq: int = 0
    last_error: str | None = None
    needs_resync: bool = True

    def to_json(self) -> dict[str, Any]:
        return {
            "stream": self.stream,
            "appended": self.appended,
            "errors": self.errors,
            "conflicts": self.conflicts,
            "first_version": self.first_version,
            "last_version": self.last_version,
            "last_seq": self.last_seq,
            "last_error": self.last_error,
        }


@dataclass(frozen=True)
class DrainConfig:
    """Benchmark-only toggles comparing ``lease``, ``owned``, and ``all`` drain modes."""

    scope: str
    batch_size: int
    stream_batch_size: int
    publish_concurrency: int
    lease_ttl_seconds: float
    drain_timeout_seconds: float

    @classmethod
    def from_env(cls) -> DrainConfig:
        scope = os.getenv("LOADTEST_OUTBOX_DRAIN_SCOPE", "lease").strip().lower()
        if scope not in VALID_DRAIN_SCOPES:
            raise ValueError(f"LOADTEST_OUTBOX_DRAIN_SCOPE must be one of {VALID_DRAIN_SCOPES}")
        return cls(
            scope=scope,
            batch_size=env_int("LOADTEST_OUTBOX_BATCH_SIZE", 200),
            stream_batch_size=env_int("LOADTEST_OUTBOX_STREAM_BATCH_SIZE", 50),
            publish_concurrency=env_int("LOADTEST_OUTBOX_PUBLISH_CONCURRENCY", 16),
            lease_ttl_seconds=env_float("LOADTEST_OUTBOX_LEASE_TTL_SECONDS", 15.0),
            drain_timeout_seconds=env_float("LOADTEST_DRAIN_TIMEOUT_SECONDS", 60.0),
        )

    def runtime_kwargs(self, owned_streams: list[str]) -> dict[str, Any]:
        """Map the benchmark drain scope onto ``LedgerRuntime.create(...)`` options."""
        return {
            "outbox_lease_ttl": None if self.scope == "all" else self.lease_ttl_seconds,
            "outbox_stream_keys": owned_streams if self.scope == "owned" else None,
        }


class LocalDaprd:
    """Manages a local ``daprd`` sidecar process inside the worker container."""

    def __init__(self, app_id: str, components_path: str, http_port: int = 3500) -> None:
        self.app_id = app_id
        self.components_path = components_path
        self.http_port = http_port
        self.proc: subprocess.Popen[bytes] | None = None

    async def start(self, timeout_seconds: float = 30.0) -> None:
        cmd = [
            "/usr/local/bin/daprd",
            "--app-id",
            self.app_id,
            "--dapr-http-port",
            str(self.http_port),
            "--dapr-grpc-port",
            "50001",
            "--resources-path",
            self.components_path,
            "--log-level",
            os.getenv("DAPR_LOG_LEVEL", "warn"),
        ]
        self.proc = subprocess.Popen(cmd)  # noqa: S603
        url = f"http://127.0.0.1:{self.http_port}/v1.0/healthz/outbound"
        deadline = time.monotonic() + timeout_seconds
        async with httpx2.AsyncClient(timeout=2.0) as client:
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"daprd exited prematurely with code {self.proc.returncode}")
                try:
                    resp = await client.get(url)
                    if 200 <= resp.status_code < 300:
                        logger.info("Local daprd ready on :%d", self.http_port)
                        return
                except Exception as exc:
                    logger.debug("Waiting for local daprd: %s", exc)
                await asyncio.sleep(0.5)
        raise RuntimeError(f"Local daprd did not become ready within {timeout_seconds}s")

    async def stop(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        with contextlib.suppress(Exception):
            async with httpx2.AsyncClient(timeout=3.0) as client:
                await client.post(f"http://127.0.0.1:{self.http_port}/v1.0/shutdown")
        try:
            await asyncio.to_thread(self.proc.wait, timeout=10.0)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                await asyncio.to_thread(self.proc.wait, timeout=5.0)
            if self.proc.poll() is None:
                self.proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    await asyncio.to_thread(self.proc.wait, timeout=5.0)


@contextlib.asynccontextmanager
async def local_daprd_sidecar(app_id: str, http_port: int) -> AsyncIterator[None]:
    """Start a container-local ``daprd`` sidecar unless ``SKIP_LOCAL_DAPRD=1``."""
    daprd: LocalDaprd | None = None
    try:
        if os.getenv("SKIP_LOCAL_DAPRD", "0") != "1":
            daprd = LocalDaprd(
                app_id=app_id,
                components_path=os.getenv("DAPR_COMPONENTS_PATH", "/components"),
                http_port=http_port,
            )
            await daprd.start()
        yield
    finally:
        if daprd is not None:
            await daprd.stop()


async def sync_producer_seq(
    storage: DaprStateLedgerStorage,
    ledger_id: str,
    run_id: str,
    state: ProducerState,
) -> None:
    """Test-only read of ``storage.get_latest`` to resume synthetic ``payload['seq']``.

    Only needed after a container restart or transient append error so the load test's
    monotonic sequence counter stays aligned with the stream head for gap verification.
    """
    latest = await storage.get_latest(ledger_id, state.stream)
    if latest is None:
        state.last_seq = 0
    else:
        data = latest.model_dump(mode="json") if isinstance(latest, StoredLedgerEntry) else latest
        payload = data.get("payload")
        if isinstance(payload, dict) and payload.get("run_id") == run_id:
            seq = payload.get("seq")
            if isinstance(seq, int):
                state.last_seq = seq
        else:
            state.last_seq = 0
    state.needs_resync = False


async def drain_outbox_before_exit(
    storage: DaprStateLedgerStorage,
    ledger: Ledger[Any],
    runtime: LedgerRuntime,
    ledger_id: str,
    owned_streams: list[str],
    cfg: DrainConfig,
) -> dict[str, Any]:
    """Test-only shutdown flush so finite load-test workers empty the outbox before exit.

    A long-running service relies on ``BackgroundWorker`` alone; ``runtime.close()`` stops
    that loop immediately, so this helper drains any trailing backlog before ``check_gaps``.
    """
    deadline = time.monotonic() + cfg.drain_timeout_seconds
    drained = False
    remaining = -1
    target_streams = owned_streams if cfg.scope == "owned" else None
    use_lease = cfg.scope != "all"
    while True:
        try:
            drained = await ledger.flush(
                batch_size=cfg.batch_size,
                stream_keys=target_streams,
                stream_batch_size=cfg.stream_batch_size,
                publish_concurrency=cfg.publish_concurrency,
                lease_ttl=cfg.lease_ttl_seconds if use_lease else None,
                use_lease=use_lease,
            )
            remaining = len(await storage.list_unpublished(ledger_id, stream_keys=target_streams))
        except Exception as exc:
            logger.warning("Outbox drain attempt failed: %s", exc)
        if remaining == 0 or time.monotonic() >= deadline:
            break
        await asyncio.sleep(1.0)
    bg_stats = runtime.background_worker.stats if runtime.background_worker else None
    return {
        "drain_scope": cfg.scope,
        "drained": drained,
        "remaining_unpublished": remaining,
        "background_worker": {
            "outbox_ticks": bg_stats.outbox_ticks if bg_stats else 0,
            "attest_ticks": bg_stats.attest_ticks if bg_stats else 0,
            "attestations_published": bg_stats.attestations_published if bg_stats else 0,
            "errors": bg_stats.errors if bg_stats else 0,
        },
    }


class WorkerHarness:
    """Coordinator protocol, signal handling, and metrics buffering for a test worker."""

    def __init__(self) -> None:
        self.coordinator_url = os.getenv("COORDINATOR_URL", "http://coordinator:8093").rstrip("/")
        self.worker_id = os.getenv("WORKER_ID") or socket.gethostname()
        self.boot_id = uuid.uuid4().hex[:8]
        self.rate = RateState()
        self.run_id = ""
        self.stream_prefix = ""
        self.stream_start = 0
        self.stream_count = 0
        self.producers: list[ProducerState] = []
        self._pending_deltas: dict[int, StepDelta] = {}
        self._report_seq = 0
        self.stop_signal = asyncio.Event()
        self._client: httpx2.AsyncClient | None = None

    async def __aenter__(self) -> WorkerHarness:
        self._client = httpx2.AsyncClient(timeout=10.0)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _require_client(self) -> httpx2.AsyncClient:
        if self._client is None:
            raise RuntimeError("WorkerHarness must be entered with 'async with'")
        return self._client

    def install_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()

        def _request_stop() -> None:
            self.stop_signal.set()
            self.rate.wake()

        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, _request_stop)

    @property
    def owned_streams(self) -> list[str]:
        return [p.stream for p in self.producers]

    @property
    def stream_range_label(self) -> str:
        end = self.stream_start + self.stream_count - 1
        return f"{self.stream_prefix}{self.stream_start}..{self.stream_prefix}{end}"

    def _delta(self, step_index: int) -> StepDelta:
        d = self._pending_deltas.get(step_index)
        if d is None:
            d = StepDelta(step_index=step_index)
            self._pending_deltas[step_index] = d
        return d

    async def register(self) -> bool:
        """Register with the coordinator and assign streams; return ``False`` if already done."""
        client = self._require_client()
        reg: dict[str, Any] | None = None
        while not self.stop_signal.is_set():
            try:
                resp = await client.post(
                    f"{self.coordinator_url}/register",
                    json={"worker_id": self.worker_id, "boot_id": self.boot_id},
                )
                resp.raise_for_status()
                reg = resp.json()
                break
            except Exception as exc:
                logger.info("Waiting for coordinator (%s)...", type(exc).__name__)
                await asyncio.sleep(1.0)
        if reg is None:
            raise RuntimeError("Worker stopped before registering")

        self.run_id = reg["run_id"]
        self.rate.apply(reg["directive"])
        if self.rate.phase in ("stopping", "finished"):
            logger.info("Coordinator already %s; exiting cleanly", self.rate.phase)
            return False

        self.stream_prefix = reg["stream_prefix"]
        self.stream_start = int(reg["stream_start"])
        self.stream_count = int(reg["stream_count"])
        self.producers = [
            ProducerState(index=i, stream=f"{self.stream_prefix}{i}")
            for i in range(self.stream_start, self.stream_start + self.stream_count)
        ]
        return True

    async def poll_directives(self) -> None:
        client = self._require_client()
        while self.rate.phase not in ("stopping", "finished") and not self.stop_signal.is_set():
            try:
                resp = await client.get(
                    f"{self.coordinator_url}/directive",
                    params={"since": self.rate.rev, "timeout": 5},
                    timeout=10.0,
                )
                resp.raise_for_status()
                self.rate.apply(resp.json())
            except Exception as exc:
                logger.warning("Directive poll error: %s", exc)
                await asyncio.sleep(1.0)

    async def send_report(
        self,
        *,
        final: bool = False,
        drain: dict[str, Any] | None = None,
    ) -> None:
        client = self._require_client()
        self._report_seq += 1
        deltas = self._pending_deltas
        self._pending_deltas = {}
        payload: dict[str, Any] = {
            "worker_id": self.worker_id,
            "boot_id": self.boot_id,
            "report_seq": self._report_seq,
            "final": final,
            "step_deltas": [d.to_json() for d in deltas.values()],
            "per_producer": [p.to_json() for p in self.producers],
        }
        if drain is not None:
            payload["drain"] = drain
        try:
            resp = await client.post(f"{self.coordinator_url}/report", json=payload, timeout=5.0)
            resp.raise_for_status()
        except Exception as exc:
            for idx, d in deltas.items():
                cur = self._delta(idx)
                cur.appended += d.appended
                cur.errors += d.errors
                cur.conflicts += d.conflicts
                cur.latencies_ms = d.latencies_ms + cur.latencies_ms
            if final:
                logger.warning("Final report failed: %s", exc)

    async def report_loop(self) -> None:
        while self.rate.phase not in ("stopping", "finished") and not self.stop_signal.is_set():
            await asyncio.sleep(2.0)
            await self.send_report()

    async def resync_seq(
        self,
        storage: DaprStateLedgerStorage,
        ledger_id: str,
        state: ProducerState,
        step_index: int,
    ) -> bool:
        """Resync synthetic ``seq`` from storage; return ``False`` and record error on failure."""
        try:
            await sync_producer_seq(storage, ledger_id, self.run_id, state)
        except Exception as exc:
            state.errors += 1
            state.last_error = f"{type(exc).__name__}: {exc}"
            self._delta(step_index).errors += 1
            return False
        return True

    def record_append(
        self,
        step_index: int,
        state: ProducerState,
        seq: int,
        version: int,
        latency_ms: float,
    ) -> None:
        d = self._delta(step_index)
        d.appended += 1
        d.latencies_ms.append(latency_ms)
        state.appended += 1
        state.last_seq = seq
        if state.first_version is None:
            state.first_version = version
        state.last_version = version

    def record_error(
        self,
        step_index: int,
        state: ProducerState,
        exc: Exception,
        *,
        conflict: bool = False,
    ) -> None:
        d = self._delta(step_index)
        if conflict:
            state.conflicts += 1
            state.last_error = f"ConcurrentWriteError: {exc}"
            d.conflicts += 1
        else:
            state.last_error = f"{type(exc).__name__}: {exc}"
        state.errors += 1
        state.needs_resync = True
        d.errors += 1

    def totals(self) -> tuple[int, int]:
        return (
            sum(p.appended for p in self.producers),
            sum(p.errors for p in self.producers),
        )
